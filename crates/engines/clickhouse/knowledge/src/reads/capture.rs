//! Bounded ClickHouse capture, returning native samples and their proven clock and owner.
mod activity;
mod followup;
mod node;

use crate::evidence::{
    CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, CapturedFact, ClickHouseInvestigation, ClickhouseFact,
};
use crate::reads::{
    self, Availability, CapturedRows, DeclaredCapture, DeclaredRead, Effort, HISTORY_MINUTES, IDENTITY_READS, Identity,
    Read, RecipeKind, SAVED_READS, SavedRead, Session, Window,
    declaration::{Asked, Question, Recorded, Turn},
    health::rows_that_stay,
    instant, shown,
};
use culprit_model::{
    DatabaseIdentity, Result, SharedResourceIdentity, SourceState, StateSourceCoverage, coverage::HiddenRows,
    error::Held,
};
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
            CaptureSelection::Operational(Some(focus)) => followup::required_queries(focus),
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

    /// Every list keeps what it has if all of them together have no more rows than `most`.
    fn add_lists(&mut self, lists: Vec<List>, most: u32) -> Result<()> {
        let lengths: Vec<_> = lists.iter().map(|list| list.rows.as_ref().map_or(0, |list| list.rows.len())).collect();
        for (List { read, rows }, most) in lists.into_iter().zip(rows_that_stay(&lengths, most as usize)) {
            match rows {
                Ok(mut rows) => {
                    rows.keep(most);
                    self.add(read, rows)?;
                }
                Err(availability) => self.sources.push(availability.coverage(read)),
            }
        }
        Ok(())
    }
}

/// What a capture has from one of its reads.
struct List {
    read: &'static Read,
    rows: RowsOrReason,
}

/// Its rows, or why it has none.
type RowsOrReason = std::result::Result<CapturedRows, Availability>;

impl<S: Session> CaptureReader<S> {
    /// Ask these reads, one after the other. A list that can't be read takes no other one with it.
    async fn lists(
        &mut self,
        reads: impl Iterator<Item = &'static SavedRead>,
        asked: &Asked<'_>,
        most: u32,
    ) -> Result<Vec<List>> {
        let questions: Vec<_> = reads
            .map(|saved| (saved, (saved.asks)(asked)))
            .filter(|(_, question)| !matches!(question, Question::NotAsked))
            .collect();
        // The two last looks at the server's identity follow these reads.
        let last = IDENTITY_READS - 1;
        let room = self.budget.max_queries.saturating_sub(self.effort.sent() + last) as usize;
        let mut lists = Vec::with_capacity(questions.len());
        let mut sent = 0;
        for (index, (saved, question)) in questions.iter().enumerate() {
            let later = &questions[index + 1..];
            let kept = later.iter().filter(|(saved, _)| saved.turn == Turn::Kept).count();
            let rows = match question {
                _ if saved.turn != Turn::Kept && sent + kept >= room => {
                    Err(Availability::Skipped(CollectionStop::QueryLimit))
                }
                // A row limit says that the log has too much, so it isn't the reason when nobody asked for an explanation.
                _ if most == 0 && saved.turn == Turn::Last => Err(Availability::Skipped(CollectionStop::QueryLimit)),
                _ if most == 0 => Err(Availability::Skipped(CollectionStop::RowLimit)),
                question => {
                    if matches!(question, Question::About { .. }) {
                        sent += 1;
                        // A second try can't take away what the later reads need.
                        self.effort.kept = later.len().min(room.saturating_sub(sent)) as u32 + last;
                    }
                    let answer = saved.ask(&self.client, asked, question, most, &mut self.effort).await;
                    match self.settled(&saved.read, answer)? {
                        Ok(None) => continue,
                        Ok(Some(answer)) => answer.map_err(Availability::Skipped),
                        Err(reason) => Err(reason),
                    }
                }
            };
            lists.push(List { read: &saved.read, rows });
        }
        Ok(lists)
    }

    /// Ask the reads that explain what the others have found.
    async fn add_explanations(&mut self, out: &mut CapturedSamples, kind: RecipeKind, asked: &Asked<'_>) -> Result<()> {
        let room = self.budget.max_snapshot_rows.saturating_sub(out.records.len() as u32);
        let reads = kind.sent().filter(|saved| saved.turn == Turn::Last);
        let lists = self.lists(reads, &Asked { records: &out.records, ..*asked }, room).await?;
        out.add_lists(lists, room)
    }

    async fn baseline(&mut self, owner: &Identity, window: &Window) -> Result<CapturedSamples> {
        let labels = self.client.endpoint_labels().to_owned();
        let asked = Asked::about(owner, window, &labels);
        let most = self.budget.max_snapshot_rows;
        let mut out = CapturedSamples::default();
        out.add_lists(self.lists(RecipeKind::Operational.sent_first(), &asked, most).await?, most)?;
        self.add_explanations(&mut out, RecipeKind::Operational, &asked).await?;
        Ok(out)
    }

    /// What the capture of a database has from this read as soon as it's approved.
    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn once_approved(
        &mut self,
        saved: &'static SavedRead,
    ) -> Result<(Vec<CapturedFact>, Vec<StateSourceCoverage>)> {
        let owner = self.owner().await?;
        let window = Window::ending(owner.clock()?, HISTORY_MINUTES)?;
        let labels = self.client.endpoint_labels().to_owned();
        let (asked, most) = (Asked::about(&owner, &window, &labels), self.budget.max_snapshot_rows);
        let mut out = CapturedSamples::default();
        out.add_lists(self.lists(std::iter::once(saved), &asked, most).await?, most)?;
        let CapturedSamples { records, sources } = self.proven(out, &owner).await?;
        Ok((records, sources))
    }

    /// Why a read has no answer, if the capture can go on without it.
    fn settled<T>(&self, read: &Read, answer: Result<T>) -> Result<std::result::Result<T, Availability>> {
        match answer {
            Ok(answer) => Ok(Ok(answer)),
            Err(error) => Availability::settled_failure(self.client.shutdown(), &error, read).map(Err).ok_or(error),
        }
    }
}

impl<S: Session> CaptureReader<S> {
    /// One question for all sources whose rows the server leaves out if the login may not see their tables.
    async fn proven(&mut self, mut samples: CapturedSamples, owner: &Identity) -> Result<CapturedSamples> {
        let needs = |source: &StateSourceCoverage| {
            let saved = SAVED_READS.iter().find(|saved| saved.read.source.name == source.source)?;
            let needs = saved.read.source.needs;
            needs.iter().any(|need| need.every_row.is_some()).then_some(needs)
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
                return self.node_health(owner, &node).await.map(Capture::Operational);
            }
            CaptureSelection::Activity(focus) => {
                return self.activity_capture(owner, focus.as_deref(), &budget).await.map(Capture::Activity);
            }
            CaptureSelection::Operational(focus) => focus,
        };
        let started = owner.clock()?;
        let window = Window::ending(started, HISTORY_MINUTES)?;
        let samples = match focus.as_deref() {
            Some(focus) => self.followup(focus, owner, &window, target).await?,
            None => self.baseline(owner, &window).await?,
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
