//! Bounded ClickHouse capture, returning native samples and their proven clock and owner.
mod activity;
mod followup;
mod node;

use crate::{ClickHouseProvider, client::Client, identity};
use culprit_clickhouse_knowledge::evidence::{
    CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, CLICKHOUSE_PART_CONTEXT_US, CapturedFact,
    ClickHouseInvestigation, ClickHouseObservation, ClickHouseRequestIdentity, ClickhouseFact,
};
use culprit_clickhouse_knowledge::reads::{
    self, Availability, DeclaredRead, HISTORY_MINUTES, IDENTITY_READS, Identity, QueryFamilies, Read, Window, instant,
    scan_health_reads,
};
use culprit_model::{DatabaseIdentity, Error, Result, SharedResourceIdentity, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition, SourceShutdown};
use culprit_read::ReadApproval;

pub use activity::{ActivityFocus, ActivityFrame, ActivitySamples, FocusedSample};

pub enum CaptureSelection {
    Operational(Option<Box<ClickHouseInvestigation>>),
    Node(SharedResourceIdentity),
    Activity(Option<Box<ActivityFocus>>),
}

pub enum Capture {
    Operational(OperationalCapture),
    Activity(ActivityFrame),
}

pub struct OperationalCapture {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: &'static str,
    pub observed_from: String,
    pub observed_until: String,
    pub records: Vec<CapturedFact>,
    pub sources: Vec<StateSourceCoverage>,
}

pub struct CaptureReader {
    client: Client,
    host: String,
    port: u16,
    identity: Option<DatabaseIdentity>,
    queries: u32,
    budget: CollectionBudget,
    selection: Option<CaptureSelection>,
}

impl ClickHouseProvider {
    pub fn capture_reader(
        &self,
        selection: CaptureSelection,
        budget: &CollectionBudget,
        approval: Option<ReadApproval>,
    ) -> Result<CaptureReader> {
        budget.validate()?;
        // Identity at both ends of capture plus final recheck count against the native query budget.
        let required = match &selection {
            CaptureSelection::Operational(Some(focus)) => reads::required_queries(focus),
            _ => IDENTITY_READS + 1,
        };
        if budget.max_queries < required {
            return Err(CollectionStop::QueryLimit.error());
        }
        Ok(CaptureReader {
            client: self.client.with_budget(budget, approval)?,
            host: self.host.clone(),
            port: self.port,
            identity: None,
            queries: 0,
            budget: budget.clone(),
            selection: Some(selection),
        })
    }

    pub async fn discover_node(&self, budget: &CollectionBudget) -> Result<(SharedResourceIdentity, String)> {
        let client = self.client.with_budget(budget, None)?;
        let owner = identity::read(&client).await?;
        Ok((owner.node_identity(), instant(owner.clock()?)))
    }
}
impl CaptureReader {
    async fn owner(&mut self) -> Result<Identity> {
        self.queries += 1;
        identity::read(&self.client).await
    }
}
#[derive(Default)]
struct CapturedSamples {
    records: Vec<CapturedFact>,
    sources: Vec<StateSourceCoverage>,
}
impl CapturedSamples {
    fn add(&mut self, read: &Read, rows: Vec<ClickHouseObservation>, complete: bool) -> Result<()> {
        self.sources.push(Availability::Observed { records: rows.len() as u32, complete }.coverage(read));
        for point in rows {
            self.records.push(CapturedFact::new(read.source.name, ClickhouseFact::Observation(Box::new(point)))?);
        }
        Ok(())
    }

    fn skipped(&mut self, read: &Read, stop: CollectionStop) {
        self.sources.push(Availability::Skipped(stop).coverage(read));
    }

    fn unavailable(&mut self, client: &Client, read: &Read, error: Error) -> Result<()> {
        let availability = Availability::settled_failure(client.protocol_shutdown(), &error).ok_or(error)?;
        self.sources.push(availability.coverage(read));
        Ok(())
    }
}
impl CaptureReader {
    async fn baseline(
        &mut self,
        owner: &Identity,
        window: &Window,
        budget: &CollectionBudget,
    ) -> Result<CapturedSamples> {
        let mut out = CapturedSamples::default();
        let row_limit = budget.max_snapshot_rows;
        let reads = scan_health_reads();
        let available_reads = reads.len().min((budget.max_queries - IDENTITY_READS - 1) as usize);
        for (index, read) in reads.enumerate() {
            if index >= available_reads {
                out.skipped(read, CollectionStop::QueryLimit);
                continue;
            }
            let remaining = row_limit.saturating_sub(out.records.len() as u32);
            let limit = read.row_limit.min(remaining / (available_reads + 1 - index) as u32);
            self.queries += 1;
            match read.capture_health(&self.client, owner, window, limit).await {
                Ok(capture) => out.add(read, capture.rows, capture.complete)?,
                Err(error) => out.unavailable(&self.client, read, error)?,
            }
        }
        let families = QueryFamilies::READ;
        let remaining = families.row_limit.min(row_limit.saturating_sub(out.records.len() as u32));
        self.queries += 1;
        match QueryFamilies::capture(&self.client, owner, window, remaining, self.client.endpoint_labels()).await {
            Ok(capture) => out.add(&families, capture.rows, capture.complete)?,
            Err(error) => out.unavailable(&self.client, &families, error)?,
        }
        Ok(out)
    }
}

impl CaptureReader {
    pub async fn observe(&mut self) -> Result<Capture> {
        let selection = self.selection.take().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        let owner = self.owner().await?;
        let target = owner.target(&self.host, self.port);
        // All profiled requests on this source use the established native HTTP session.
        if self.client.profiled() && (target.incarnation.is_none() || !owner.supported_profile()) {
            return Err(CollectionStop::SourceChanged.error());
        }

        let budget = self.budget.clone();
        let focus = match selection {
            CaptureSelection::Node(node) => {
                return self.node_health(&owner, &node, &budget).await.map(Capture::Operational);
            }
            CaptureSelection::Activity(focus) => {
                return self.activity_capture(&owner, focus.as_deref(), &budget).await.map(Capture::Activity);
            }
            CaptureSelection::Operational(focus) => focus,
        };
        let started = owner.clock()?;
        let window = Window::ending(started, HISTORY_MINUTES)?;
        let CapturedSamples { records, sources } = match focus.as_deref() {
            Some(focus) => self.followup(focus, &owner, &target, &budget).await?,
            None => self.baseline(&owner, &window, &budget).await?,
        };
        let after = self.owner().await?;
        if after.target(&self.host, self.port) != target {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.identity = Some(target.clone());
        Ok(Capture::Operational(OperationalCapture {
            target: CollectionTarget::Database(target),
            partition: SourcePartition::Target,
            source: CLICKHOUSE_OPERATIONAL_SOURCE,
            observed_from: instant(started),
            observed_until: instant(after.clock()?),
            records,
            sources,
        }))
    }

    pub async fn verify(&mut self, partition: &SourcePartition) -> Result<bool> {
        let owner = self.owner().await?;
        if self.identity.as_ref() != Some(&owner.target(&self.host, self.port)) {
            return Ok(false);
        }
        match partition {
            SourcePartition::Target => Ok(true),
            scoped => culprit_clickhouse_knowledge::evidence::verifies_partition(&owner, scoped),
        }
    }

    pub fn query_count(&self) -> u32 {
        self.queries
    }

    pub async fn close(&mut self) -> SourceShutdown {
        use culprit_protocol::SettledSession;
        self.client.settle_session().await
    }
}
