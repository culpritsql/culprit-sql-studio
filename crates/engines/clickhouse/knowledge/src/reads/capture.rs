//! Bounded ClickHouse capture, returning native samples and their proven clock and owner.
mod activity;
mod followup;
mod node;

use crate::evidence::{
    CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, CLICKHOUSE_PART_CONTEXT_US, CapturedFact,
    ClickHouseInvestigation, ClickHouseObservation, ClickHouseRequestIdentity, ClickhouseFact,
};
use crate::reads::{
    self, Availability, CapturedRows, DeclaredRead, Effort, HISTORY_MINUTES, IDENTITY_READS, Identity, QueryFamilies,
    Read, SendingStops, Session, Window, health::rows_that_stay, instant, node_work::NodeWorkRow, scan_health_reads,
    shown,
};
use culprit_model::{
    DatabaseIdentity, Error, Result, SharedResourceIdentity, SourceState, StateSourceCoverage, coverage::HiddenRows,
    error::Held,
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition, SourceShutdown};
use std::collections::BTreeSet;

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
    effort: Effort,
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
            effort: Effort::of(budget.max_queries),
            budget: budget.clone(),
        })
    }

    async fn owner(&mut self) -> Result<Identity> {
        self.effort.charge()?;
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
        self.sources.push(capture.coverage(read));
        for point in capture.rows {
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
/// The rows of one read, or why there are none.
type List = std::result::Result<CapturedRows, Availability>;

impl<S: Session> CaptureReader<S> {
    async fn baseline(
        &mut self,
        owner: &Identity,
        window: &Window,
        budget: &CollectionBudget,
    ) -> Result<CapturedSamples> {
        let row_limit = |read: &Read| read.row_limit.min(budget.max_snapshot_rows);
        let mut lists: Vec<(Read, List)> = Vec::new();
        let reads = scan_health_reads();
        let available_reads = reads.len().min((budget.max_queries - IDENTITY_READS - 1) as usize);
        for (index, read) in reads.enumerate() {
            if index >= available_reads {
                lists.push((read.clone(), Err(Availability::Skipped(CollectionStop::QueryLimit))));
                continue;
            }
            // The other health reads, the statements, and the two last looks at the server's identity.
            self.effort.kept = (available_reads - index) as u32 + IDENTITY_READS - 1;
            let answer = read.capture_health(&self.client, owner, window, row_limit(read), &mut self.effort).await;
            lists.push((read.clone(), self.settled(read, answer)?));
        }
        let families = QueryFamilies::READ;
        self.effort.kept = IDENTITY_READS - 1;
        let limit = row_limit(&families);
        let answer = QueryFamilies::capture(&self.client, owner, window, limit, &mut self.effort).await;
        let list = self.settled(&families, answer)?;
        lists.push((families, list));

        let lengths: Vec<_> = lists.iter().map(|(_, list)| list.as_ref().map_or(0, |list| list.rows.len())).collect();
        let mut out = CapturedSamples::default();
        for ((read, list), most) in lists.into_iter().zip(rows_that_stay(&lengths, budget.max_snapshot_rows as usize)) {
            match list {
                Ok(mut list) => {
                    list.keep(most);
                    out.add(&read, list)?;
                }
                Err(availability) => out.sources.push(availability.coverage(&read)),
            }
        }
        self.read_stops(&mut out, owner, budget.max_snapshot_rows).await?;
        Ok(out)
    }

    /// Why a list isn't there, if the capture can go on without it.
    fn settled(&self, read: &Read, answer: Result<CapturedRows>) -> Result<List> {
        match answer {
            Ok(list) => Ok(Ok(list)),
            Err(error) => Availability::settled_failure(self.client.shutdown(), &error, read).map(Err).ok_or(error),
        }
    }

    /// Who stopped the queues that don't send their rows. A database without such a queue isn't asked.
    async fn read_stops(&mut self, out: &mut CapturedSamples, owner: &Identity, row_limit: u32) -> Result<()> {
        let rows = out.records.iter().filter_map(CapturedFact::observation);
        let tables: BTreeSet<_> = rows.filter_map(ClickHouseObservation::stopped_table).map(str::to_owned).collect();
        if tables.is_empty() {
            return Ok(());
        }
        let read = SendingStops::READ;
        if !self.effort.has_a_spare(self.effort.kept) {
            out.skipped(&read, CollectionStop::QueryLimit);
        } else if out.records.len() + tables.len() > row_limit as usize {
            out.skipped(&read, CollectionStop::RowLimit);
        } else {
            match SendingStops::capture(&self.client, owner, &tables, &mut self.effort).await {
                Ok(capture) => out.add(&read, capture)?,
                Err(error) => out.unavailable(&self.client, &read, error)?,
            }
        }
        Ok(())
    }
}

impl<S: Session> CaptureReader<S> {
    /// One question for all sources whose rows the server leaves out if the login may not see their tables.
    async fn proven(&mut self, mut samples: CapturedSamples, owner: &Identity) -> Result<CapturedSamples> {
        let needs = |source: &StateSourceCoverage| {
            let read = reads::READS.iter().find(|read| read.source.name == source.source)?;
            read.source.needs.iter().any(|need| need.every_row.is_some()).then_some(read.source.needs)
        };
        if !samples.sources.iter().any(|source| source.state != SourceState::Unavailable && needs(source).is_some()) {
            return Ok(samples);
        }
        let held = if self.effort.charge_a_spare(IDENTITY_READS - 1) {
            shown::held(&self.client, owner, shown::SHOW_TABLES).await
        } else {
            Held::NotKnown
        };
        culprit_protocol::confirm_shutdown(self.client.shutdown(), Ok(()))?;
        let proven = samples.sources.into_iter().map(|source| match needs(&source) {
            Some(needs) => source.without_hidden(HiddenRows::of(needs, &[], |_| held)),
            None => source,
        });
        samples.sources = proven.collect();
        Ok(samples)
    }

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
        let samples = match focus.as_deref() {
            Some(focus) => self.followup(focus, owner, target, &budget).await?,
            None => self.baseline(owner, &window, &budget).await?,
        };
        let CapturedSamples { records, sources } = self.proven(samples, owner).await?;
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
        self.effort.sent()
    }

    pub async fn close(&mut self) -> SourceShutdown
    where
        S: culprit_protocol::SettledSession,
    {
        self.phase = CapturePhase::Finished;
        self.client.settle_session().await
    }
}
