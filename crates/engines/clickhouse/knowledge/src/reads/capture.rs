//! Bounded ClickHouse capture, returning native samples and their proven clock and owner.
mod activity;
mod followup;
mod node;

use crate::evidence::{
    CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, CLICKHOUSE_PART_CONTEXT_US, CapturedFact,
    ClickHouseInvestigation, ClickHouseObservation, ClickHouseRequestIdentity, ClickhouseFact,
};
use crate::reads::{
    self, Availability, CapturedRows, DeclaredRead, HISTORY_MINUTES, IDENTITY_READS, Identity, QueryFamilies, Read,
    Session, Window, instant, scan_health_reads,
};
use culprit_model::{DatabaseIdentity, Error, Result, SharedResourceIdentity, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition, SourceShutdown};

pub use activity::{ActivityFocus, ActivityFrame};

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

enum CapturePhase {
    Ready(CaptureSelection),
    Observed { target: DatabaseIdentity, partition: SourcePartition },
    Finished,
}

pub struct CaptureReader<S> {
    client: S,
    host: String,
    port: u16,
    phase: CapturePhase,
    queries: u32,
    budget: CollectionBudget,
}

impl<S: Session> CaptureReader<S> {
    /// Validate the complete query allowance before opening an HTTP session.
    pub fn new(
        open: impl FnOnce() -> Result<S>,
        host: String,
        port: u16,
        selection: CaptureSelection,
        budget: &CollectionBudget,
    ) -> Result<Self> {
        budget.validate()?;
        // Identity at both ends of capture plus final recheck count against the native query budget.
        let required = match &selection {
            CaptureSelection::Operational(Some(focus)) => reads::required_queries(focus),
            CaptureSelection::Activity(None) => IDENTITY_READS + 2,
            _ => IDENTITY_READS + 1,
        };
        if budget.max_queries < required {
            return Err(CollectionStop::QueryLimit.error());
        }
        Ok(Self {
            client: open()?,
            host,
            port,
            phase: CapturePhase::Ready(selection),
            queries: 0,
            budget: budget.clone(),
        })
    }

    fn charge_query(&mut self) -> Result<()> {
        if self.queries >= self.budget.max_queries {
            return Err(CollectionStop::QueryLimit.error());
        }
        self.queries += 1;
        Ok(())
    }

    async fn owner(&mut self) -> Result<Identity> {
        self.charge_query()?;
        Identity::read(&self.client).await
    }
}
#[derive(Default)]
struct CapturedSamples {
    records: Vec<CapturedFact>,
    sources: Vec<StateSourceCoverage>,
}
impl CapturedSamples {
    fn add(&mut self, read: &Read, capture: CapturedRows) -> Result<()> {
        let CapturedRows { rows, complete, part } = capture;
        let coverage = Availability::Observed { records: rows.len() as u32, complete }.coverage(read);
        self.sources.push(coverage.with_part(part));
        for point in rows {
            self.records.push(CapturedFact::new(read.source.name, ClickhouseFact::Observation(Box::new(point)))?);
        }
        Ok(())
    }

    fn skipped(&mut self, read: &Read, stop: CollectionStop) {
        self.sources.push(Availability::Skipped(stop).coverage(read));
    }

    fn unavailable(&mut self, client: &impl Session, read: &Read, error: Error) -> Result<()> {
        let availability = Availability::settled_failure(client.shutdown(), &error, read).ok_or(error)?;
        self.sources.push(availability.coverage(read));
        Ok(())
    }
}
impl<S: Session> CaptureReader<S> {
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
            self.charge_query()?;
            match read.capture_health(&self.client, owner, window, limit).await {
                Ok(capture) => out.add(read, capture)?,
                Err(error) => out.unavailable(&self.client, read, error)?,
            }
        }
        let families = QueryFamilies::READ;
        let remaining = families.row_limit.min(row_limit.saturating_sub(out.records.len() as u32));
        self.charge_query()?;
        match QueryFamilies::capture(&self.client, owner, window, remaining, self.client.endpoint_labels()).await {
            Ok(capture) => out.add(&families, capture)?,
            Err(error) => out.unavailable(&self.client, &families, error)?,
        }
        Ok(out)
    }
}

impl<S: Session> CaptureReader<S> {
    pub async fn observe(&mut self) -> Result<Capture> {
        let CapturePhase::Ready(selection) = std::mem::replace(&mut self.phase, CapturePhase::Finished) else {
            return Err(CollectionStop::InvalidPage.error());
        };
        let owner = self.owner().await?;
        let target = owner.target(&self.host, self.port);
        // All profiled requests on this source use the established native HTTP session.
        if self.client.profiled() && (target.incarnation.is_none() || !owner.supported_profile()) {
            return Err(CollectionStop::SourceChanged.error());
        }

        let capture = self.capture(selection, &owner, &target).await?;
        let partition = match &capture {
            Capture::Operational(observation) => &observation.partition,
            Capture::Activity(activity) => &activity.context().partition,
        };
        self.phase = CapturePhase::Observed { target, partition: partition.clone() };
        Ok(capture)
    }

    async fn capture(
        &mut self,
        selection: CaptureSelection,
        owner: &Identity,
        target: &DatabaseIdentity,
    ) -> Result<Capture> {
        let budget = self.budget.clone();
        let focus = match selection {
            CaptureSelection::Node(node) => {
                return self.node_health(owner, &node, &budget).await.map(Capture::Operational);
            }
            CaptureSelection::Activity(focus) => {
                return self.activity_capture(owner, focus.as_deref(), &budget).await.map(Capture::Activity);
            }
            CaptureSelection::Operational(focus) => focus,
        };
        let started = owner.clock()?;
        let window = Window::ending(started, HISTORY_MINUTES)?;
        let CapturedSamples { records, sources } = match focus.as_deref() {
            Some(focus) => self.followup(focus, owner, target, &budget).await?,
            None => self.baseline(owner, &window, &budget).await?,
        };
        let after = self.owner().await?;
        if &after.target(&self.host, self.port) != target {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Capture::Operational(OperationalCapture {
            target: CollectionTarget::Database(target.clone()),
            partition: SourcePartition::Target,
            source: CLICKHOUSE_OPERATIONAL_SOURCE,
            observed_from: instant(started),
            observed_until: instant(after.clock()?),
            records,
            sources,
        }))
    }

    /// Only the partition held by this reader can attest the original capture.
    pub async fn verify(&mut self) -> Result<bool> {
        let CapturePhase::Observed { target, partition } = std::mem::replace(&mut self.phase, CapturePhase::Finished)
        else {
            return Err(CollectionStop::InvalidPage.error());
        };
        let owner = self.owner().await?;
        if target != owner.target(&self.host, self.port) {
            return Ok(false);
        }
        match &partition {
            SourcePartition::Target => Ok(true),
            scoped => crate::evidence::verifies_partition(&owner, scoped),
        }
    }

    pub fn query_count(&self) -> u32 {
        self.queries
    }

    pub async fn close(&mut self) -> SourceShutdown
    where
        S: culprit_protocol::SettledSession,
    {
        self.phase = CapturePhase::Finished;
        self.client.settle_session().await
    }
}
