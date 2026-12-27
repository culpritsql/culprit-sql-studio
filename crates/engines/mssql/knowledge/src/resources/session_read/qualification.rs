//! Paid SQL Server read phases. Preparation and observation each own unqualified session work and actual SET work.
use super::{MssqlSessionReadWork, SourceSessionWork};
pub mod accounting;
use culprit_protocol::CollectionBudget;
use culprit_protocol::read_metrics::ClientReadMetrics;
use serde::Serialize;

#[derive(Serialize)]
struct WireReadMetrics<'a, W> {
    #[serde(flatten)]
    client: &'a ClientReadMetrics,
    native_session_work: Option<W>,
}

#[derive(Serialize)]
struct NativeSessionEnvelope<W> {
    profile: &'static str,
    observation: EngineEnvelope<W>,
}

#[derive(Serialize)]
struct EngineEnvelope<W> {
    engine: culprit_model::EngineId,
    fact: FactEnvelope<W>,
}

#[derive(Serialize)]
struct FactEnvelope<W> {
    kind: &'static str,
    data: W,
}

impl<W> NativeSessionEnvelope<W> {
    fn new(data: W) -> Self {
        Self {
            profile: "engine",
            observation: EngineEnvelope {
                engine: crate::ID,
                fact: FactEnvelope { kind: "mssql-session-read-work", data },
            },
        }
    }
}

#[derive(Serialize)]
struct UnqualifiedWork<'a> {
    qualification_work: Option<()>,
    settlement: super::NativeReadSettlement,
    issue: Option<super::NativeReadWorkIssue>,
    interval: Option<&'a super::MssqlSessionReadInterval>,
}

#[derive(Serialize)]
struct PhaseSession<'a> {
    session: UnqualifiedWork<'a>,
}

impl<'a> From<&'a SourceSessionWork> for UnqualifiedWork<'a> {
    fn from(work: &'a SourceSessionWork) -> Self {
        if let Some(never) = work.qualification_work.as_deref() {
            match *never {}
        }
        Self {
            qualification_work: None,
            settlement: work.settlement,
            issue: work.issue,
            interval: work.interval.as_deref(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Phase {
    pub queries: u32,
    pub client: ClientReadMetrics,
    pub session: Option<SourceSessionWork>,
    pub session_setup: ClientReadMetrics,
}

impl Serialize for Phase {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct WirePhase<'a> {
            queries: u32,
            metrics: WireReadMetrics<'a, PhaseSession<'a>>,
            session_setup: WireReadMetrics<'a, ()>,
        }
        WirePhase {
            queries: self.queries,
            metrics: WireReadMetrics {
                client: &self.client,
                native_session_work: self.session.as_ref().map(|work| PhaseSession { session: work.into() }),
            },
            session_setup: WireReadMetrics { client: &self.session_setup, native_session_work: None },
        }
        .serialize(serializer)
    }
}

impl Phase {
    /// Apply the archive's original size and preview rules before the held reader transfers to the source phase.
    pub fn admit(mut self) -> Option<Self> {
        if !self.session.as_ref().is_none_or(valid_source_session_work) {
            return None;
        }
        self.client = self.client.restricted().ok()?;
        self.session_setup = self.session_setup.restricted().ok()?;
        (self.client.is_valid() && self.session_setup.is_valid()).then_some(self)
    }

    pub fn is_valid(&self) -> bool {
        let session_valid = self.session.as_ref().is_none_or(valid_source_session_work);
        valid_phase_accounting(
            self.queries,
            self.client.is_valid() && session_valid,
            self.session_setup.is_valid(),
            self.client.task_count(),
        )
    }
}

fn valid_phase_accounting(queries: u32, metrics_valid: bool, setup_valid: bool, tasks: u64) -> bool {
    queries <= CollectionBudget::upper_limits().max_queries
        && metrics_valid
        && setup_valid
        && tasks <= u64::from(queries)
}

fn valid_qualification_accounting(
    aggregate_budget: &CollectionBudget,
    preparation_valid: bool,
    observer_valid: bool,
) -> bool {
    aggregate_budget.validate().is_ok() && preparation_valid && observer_valid
}

fn valid_source_session_work(work: &SourceSessionWork) -> bool {
    work.is_valid(|never| match *never {})
        && serde_json::to_vec(&NativeSessionEnvelope::new(UnqualifiedWork::from(work)))
            .is_ok_and(|bytes| bytes.len() <= super::MAX_NATIVE_SESSION_WORK_BYTES)
}

/// Borrowed counters for both live and recorded evidence. Only the original session supplies the interval.
struct AccountingView<'a> {
    valid: bool,
    settled: bool,
    tasks: u64,
    bytes: Option<u64>,
    settlement: Option<super::NativeReadSettlement>,
    issue: Option<super::NativeReadWorkIssue>,
    interval: Option<&'a super::MssqlSessionReadInterval>,
}

struct PhaseView<'a> {
    queries: u32,
    valid: bool,
    metrics: AccountingView<'a>,
    setup: AccountingView<'a>,
}

impl<'a> AccountingView<'a> {
    fn new<Q>(
        valid: bool,
        client_settled: bool,
        tasks: u64,
        bytes: Option<u64>,
        session: Option<&'a MssqlSessionReadWork<Q>>,
    ) -> Self {
        Self {
            valid,
            settled: client_settled && session.is_none_or(|work| !work.has_unconfirmed_work() && work.issue.is_none()),
            tasks,
            bytes,
            settlement: session.map(|work| work.settlement),
            issue: session.and_then(|work| work.issue),
            interval: session.and_then(|work| work.interval.as_deref()),
        }
    }

    fn live<Q>(client: &ClientReadMetrics, session: Option<&'a MssqlSessionReadWork<Q>>, valid: bool) -> Self {
        Self::new(valid, client.is_settled(), client.task_count(), client.charged_bytes(), session)
    }
}

impl Phase {
    fn view(&self) -> PhaseView<'_> {
        PhaseView {
            queries: self.queries,
            valid: self.is_valid(),
            metrics: AccountingView::live(&self.client, self.session.as_ref(), self.client.is_valid()),
            setup: AccountingView::live::<Qualification>(&self.session_setup, None, self.session_setup.is_valid()),
        }
    }
}

/// Numerical-window admission only. This supplies neither grant nor active-cancellation certification.
fn covers_source_window(
    aggregate_budget: &CollectionBudget,
    valid: bool,
    preparation: &PhaseView<'_>,
    observer: &PhaseView<'_>,
    source: &AccountingView<'_>,
    queries: u32,
) -> bool {
    let Some(interval) = source.interval else { return false };
    let Some(prepared) = preparation.metrics.interval else { return false };
    let Some(obs_interval) = observer.metrics.interval else { return false };
    let phase_complete = |phase: &PhaseView<'_>| {
        phase.valid
            && phase.metrics.settled
            && phase.metrics.issue.is_none()
            && phase.setup.settled
            && phase.metrics.tasks == u64::from(phase.queries)
    };
    let phase_dispatches = |phase: &PhaseView<'_>| u64::from(phase.queries) + phase.setup.tasks;
    source.valid
        && valid
        && preparation.queries > 0
        && observer.queries > 0
        && phase_complete(preparation)
        && phase_complete(observer)
        && source.settled
        && source.issue.is_none()
        && source.settlement == Some(super::NativeReadSettlement::Quiescent)
        && observer.metrics.settlement == Some(super::NativeReadSettlement::Quiescent)
        && source.tasks == u64::from(queries)
        && u64::from(queries) + phase_dispatches(preparation) + phase_dispatches(observer)
            <= u64::from(aggregate_budget.max_queries)
        && [
            source.bytes,
            preparation.metrics.bytes,
            preparation.setup.bytes,
            observer.metrics.bytes,
            observer.setup.bytes,
        ]
        .into_iter()
        .try_fold(0u64, |sum, value| sum.checked_add(value?))
        .is_some_and(|total| total <= u64::from(aggregate_budget.total_bytes))
        && interval.initial.query_ordinal == 0
        && interval.latest.as_ref().is_some_and(|point| point.query_ordinal == queries)
        && prepared.session == interval.session
        && prepared.reader_generation == interval.reader_generation
        && interval.context.matches_earlier_scope(&prepared.context)
        && obs_interval.session != interval.session
        && obs_interval.context.matches_earlier_scope(&prepared.context)
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Qualification {
    pub aggregate_budget: CollectionBudget,
    pub preparation: Phase,
    pub observer: Phase,
}

impl Qualification {
    pub fn is_valid(&self) -> bool {
        valid_qualification_accounting(&self.aggregate_budget, self.preparation.is_valid(), self.observer.is_valid())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SourceReadMetrics {
    pub client: ClientReadMetrics,
    pub session: Option<MssqlSessionReadWork<Qualification>>,
}

impl Serialize for SourceReadMetrics {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireReadMetrics {
            client: &self.client,
            native_session_work: self.session.as_ref().map(NativeSessionEnvelope::new),
        }
        .serialize(serializer)
    }
}

impl SourceReadMetrics {
    pub fn unqualified(client: ClientReadMetrics, session: Option<SourceSessionWork>) -> Self {
        Self { client, session: session.map(SourceSessionWork::into_unqualified) }
    }

    pub fn has_unconfirmed_work(&self) -> bool {
        self.client.has_unconfirmed_work()
            || self.session.as_ref().is_some_and(MssqlSessionReadWork::has_unconfirmed_work)
    }

    /// Apply the archived limits to the full live session proof before handing it to the host.
    pub fn is_valid(&self) -> bool {
        self.client.is_valid()
            && self.session.as_ref().is_none_or(|work| {
                work.is_valid(Qualification::is_valid)
                    && serde_json::to_vec(&NativeSessionEnvelope::new(work))
                        .is_ok_and(|bytes| bytes.len() <= super::MAX_NATIVE_SESSION_WORK_BYTES)
            })
    }

    /// Only qualification on this original session can cover the source's measured work.
    pub fn covers_source(&self, queries: u32) -> bool {
        let Some(paid) = self.session.as_ref().and_then(|work| work.qualification_work.as_deref()) else {
            return false;
        };
        covers_source_window(
            &paid.aggregate_budget,
            paid.is_valid(),
            &paid.preparation.view(),
            &paid.observer.view(),
            &AccountingView::live(&self.client, self.session.as_ref(), self.is_valid()),
            queries,
        )
    }

    pub fn session_work_digest(&self) -> Option<String> {
        let work = self.session.as_ref()?;
        let bytes = serde_json::to_vec(&NativeSessionEnvelope::new(work)).ok()?;
        Some(culprit_model::plan::digest(&bytes))
    }
}

/// A settled interval must identify the same native database and include the whole captured window.
pub fn measurement_interval(
    work: super::NativeSessionReadSummary,
    measured_database: &culprit_model::DatabaseIdentity,
    captured_database: &culprit_model::DatabaseIdentity,
    from: &str,
    until: &str,
) -> Option<Box<super::NativeSessionIntervalSummary>> {
    if work.state != super::NativeReadWorkState::Settled
        || measured_database.incarnation.as_ref().is_none_or(|value| value.trim().is_empty())
        || captured_database.incarnation.as_ref().is_none_or(|value| value.trim().is_empty())
        || culprit_protocol::database_resource_id(measured_database).ok()?
            != culprit_protocol::database_resource_id(captured_database).ok()?
    {
        return None;
    }
    let interval = work.interval?;
    let measured = culprit_model::ObservationBounds::new(&interval.observed_from, interval.observed_until.as_deref()?)?;
    culprit_model::ObservationBounds::new(from, until)?;
    (measured.contains(from) && measured.contains(until)).then_some(interval)
}

pub fn qualification_gaps(
    dataset: Option<crate::dataset::MssqlDataset>,
    measurement: Option<&super::NativeSessionIntervalSummary>,
    paid_window: bool,
    source_queries: u32,
) -> Vec<culprit_protocol::RecipeQualificationGap> {
    use culprit_protocol::RecipeQualificationGap;
    let mut gaps = Vec::new();
    if dataset != Some(crate::dataset::MssqlDataset::QueryCompilation) {
        gaps.push(RecipeQualificationGap::UnsupportedNativeProfile);
    }
    match measurement {
        None => gaps.push(RecipeQualificationGap::NativeMeasurementsUnavailable),
        Some(interval)
            if !paid_window
                || interval.first_query_ordinal != 0
                || interval.last_query_ordinal != Some(source_queries) =>
        {
            gaps.push(RecipeQualificationGap::PartialNativeMeasurementWindow);
        }
        Some(_) => {}
    }
    // Normal capture retains neither peak grant evidence nor an active cancellation experiment.
    gaps.push(RecipeQualificationGap::NativeGrantEvidenceUnavailable);
    gaps.push(RecipeQualificationGap::ActiveCancellationUnproved);
    gaps
}

#[allow(clippy::too_many_arguments)]
pub fn assess_captured_qualification(
    dataset: Option<crate::dataset::MssqlDataset>,
    description_matches: bool,
    has_unconfirmed_work: bool,
    work: Option<&super::MssqlSessionReadWork<accounting::MssqlQualificationReadWork>>,
    summary_work: Option<super::NativeSessionReadSummary>,
    source_database: Option<&culprit_model::DatabaseIdentity>,
    snapshot_bounds: Option<(&str, &str)>,
    request_budget: &CollectionBudget,
    source_queries: u32,
    covers_source: impl FnOnce(&accounting::MssqlQualificationReadWork) -> bool,
) -> Vec<culprit_protocol::RecipeQualificationGap> {
    let measured = if description_matches && !has_unconfirmed_work {
        work.and_then(|w| w.interval.as_ref()?.context.target.database())
            .zip(summary_work)
            .zip(source_database)
            .zip(snapshot_bounds)
            .and_then(|(((measured_db, summary), target_db), (from, until))| {
                measurement_interval(summary, measured_db, target_db, from, until)
            })
    } else {
        None
    };
    let paid_window = work
        .and_then(|w| w.qualification_work.as_ref())
        .is_some_and(|paid| &paid.aggregate_budget == request_budget && covers_source(paid));
    qualification_gaps(dataset, measured.as_deref(), paid_window, source_queries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::session_read::{
        MssqlSessionReadInterval, MssqlSessionReadPoint, NativeReadSettlement, NativeReadWorkIssue,
    };
    use culprit_model::{
        DatabaseIdentity, NativeActivityIdentity,
        plan::{DefinitionPayload, PayloadUnavailable, digest},
    };
    use culprit_protocol::{NativeReadContext, SourcePartition};

    fn context(database: &str, from: &str, until: &str) -> NativeReadContext {
        let target = DatabaseIdentity::server(crate::ID, database, "fixture.invalid", 1433, Some("incarnation".into()));
        NativeReadContext {
            target: target.into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(culprit_model::SharedResourceIdentity {
                    engine: crate::ID,
                    kind: culprit_model::SharedResourceKind::Node,
                    namespace: culprit_model::NativeIdentity::new("ns"),
                    native: culprit_model::NativeIdentity::new("member"),
                }),
                epoch: Some("epoch-1".into()),
            },
            observed_from: from.into(),
            observed_until: until.into(),
            database_writable: Some(true),
        }
    }

    fn point(ordinal: u32, cpu: u64) -> MssqlSessionReadPoint {
        MssqlSessionReadPoint {
            query_ordinal: ordinal,
            cpu_ms: Some(culprit_model::Counter::new(cpu)),
            reads: Some(culprit_model::Counter::new(10)),
            logical_reads: Some(culprit_model::Counter::new(20)),
            dirty_marks: Some(culprit_model::Counter::new(0)),
            memory_pages: Some(culprit_model::Counter::new(2)),
        }
    }

    fn interval(
        session_id: &str,
        reader_generation: &str,
        from: &str,
        until: &str,
        initial: u32,
        latest: Option<u32>,
    ) -> MssqlSessionReadInterval {
        MssqlSessionReadInterval {
            context: context("shop", from, until),
            session: NativeActivityIdentity { id: session_id.into(), generation: "2020-01-01T05:00:00".into() },
            reader_generation: reader_generation.into(),
            initial: point(initial, 10),
            latest: latest.map(|ordinal| point(ordinal, 15)),
        }
    }

    fn settled_source_session(interval: MssqlSessionReadInterval) -> SourceSessionWork {
        MssqlSessionReadWork {
            qualification_work: None,
            settlement: NativeReadSettlement::Quiescent,
            issue: None,
            interval: Some(Box::new(interval)),
        }
    }

    #[test]
    fn phase_admit_exercises_every_validation_and_restriction_branch() {
        let client = || ClientReadMetrics {
            connection_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            measured_loads: Default::default(),
            templates: vec![culprit_protocol::ReadQueryMetrics {
                template_id: digest(b"statement"),
                statement: DefinitionPayload::from_redacted_text("private-phase-canary".into()),
                completed_tasks: 1,
                failures: 0,
                timeouts: 0,
                cancellations: 0,
                unconfirmed_cancellations: 0,
                stop_causes: vec![],
                rows_decoded: culprit_model::Counter::new(1),
                charged_value_bytes: culprit_model::Counter::new(16),
                client_elapsed_ms: 2.0,
                slowest: None,
            }],
        };
        let base = |session: Option<SourceSessionWork>| Phase {
            queries: 2,
            client: client(),
            session,
            session_setup: client(),
        };

        let mut work =
            settled_source_session(interval("51", "1", "2020-01-01T06:00:00Z", "2020-01-01T06:00:01Z", 0, Some(2)));
        for session in [None, Some(work.clone())] {
            let admitted = base(session.clone()).admit().unwrap();
            assert_eq!(admitted.session, session);
            for measured in [&admitted.client, &admitted.session_setup] {
                assert!(measured.is_valid());
                assert_eq!(
                    measured.templates[0].statement,
                    DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }
                );
                assert_eq!(measured.charged_bytes(), Some(16));
            }
            assert!(!serde_json::to_string(&admitted).unwrap().contains("private-phase-canary"));
        }
        // Unavailable text must not hide an invalid original or an invalid setup receipt.
        for setup in [false, true] {
            let mut phase = base(None);
            let metrics = if setup { &mut phase.session_setup } else { &mut phase.client };
            metrics.templates[0].template_id.clear();
            assert!(metrics.restricted().is_err());
            assert!(phase.admit().is_none());

            let mut phase = base(None);
            let metrics = if setup { &mut phase.session_setup } else { &mut phase.client };
            let oversized = "a".repeat(culprit_protocol::MAX_READ_TEMPLATE_TEXT_BYTES + 1);
            metrics.templates[0].statement = DefinitionPayload::from_redacted_text(oversized);
            assert!(phase.admit().is_none());
        }
        work.interval = None;
        assert!(base(Some(work)).admit().is_none());
    }

    struct WindowFixture {
        budget: CollectionBudget,
        valid: bool,
        queries: u32,
        prep_interval: Option<MssqlSessionReadInterval>,
        obs_interval: Option<MssqlSessionReadInterval>,
        src_interval: Option<MssqlSessionReadInterval>,
        prep_queries: u32,
        prep_valid: bool,
        prep_settled: bool,
        prep_issue: Option<NativeReadWorkIssue>,
        prep_tasks: u64,
        prep_bytes: Option<u64>,
        prep_setup_settled: bool,
        prep_setup_tasks: u64,
        prep_setup_bytes: Option<u64>,
        obs_queries: u32,
        obs_valid: bool,
        obs_settled: bool,
        obs_issue: Option<NativeReadWorkIssue>,
        obs_settlement: Option<NativeReadSettlement>,
        obs_tasks: u64,
        obs_bytes: Option<u64>,
        obs_setup_settled: bool,
        obs_setup_tasks: u64,
        obs_setup_bytes: Option<u64>,
        src_valid: bool,
        src_settled: bool,
        src_issue: Option<NativeReadWorkIssue>,
        src_settlement: Option<NativeReadSettlement>,
        src_tasks: u64,
        src_bytes: Option<u64>,
    }

    impl WindowFixture {
        fn valid() -> Self {
            Self {
                // Exact boundary: queries(3) + prep(2+1) + obs(4+1) = 11; bytes = 100+20+30+40+10 = 200.
                budget: CollectionBudget { max_queries: 11, total_bytes: 200, ..CollectionBudget::default() },
                valid: true,
                queries: 3,
                prep_interval: Some(interval("51", "1", "2020-01-01T06:00:00Z", "2020-01-01T06:00:01Z", 0, Some(2))),
                obs_interval: Some(interval("52", "2", "2020-01-01T06:00:02Z", "2020-01-01T06:00:04Z", 0, Some(4))),
                src_interval: Some(interval("51", "1", "2020-01-01T06:00:01Z", "2020-01-01T06:00:03Z", 0, Some(3))),
                prep_queries: 2,
                prep_valid: true,
                prep_settled: true,
                prep_issue: None,
                prep_tasks: 2,
                prep_bytes: Some(20),
                prep_setup_settled: true,
                prep_setup_tasks: 1,
                prep_setup_bytes: Some(30),
                obs_queries: 4,
                obs_valid: true,
                obs_settled: true,
                obs_issue: None,
                obs_settlement: Some(NativeReadSettlement::Quiescent),
                obs_tasks: 4,
                obs_bytes: Some(40),
                obs_setup_settled: true,
                obs_setup_tasks: 1,
                obs_setup_bytes: Some(10),
                src_valid: true,
                src_settled: true,
                src_issue: None,
                src_settlement: Some(NativeReadSettlement::Quiescent),
                src_tasks: 3,
                src_bytes: Some(100),
            }
        }

        fn check(&self) -> bool {
            let prep = PhaseView {
                queries: self.prep_queries,
                valid: self.prep_valid,
                metrics: AccountingView {
                    valid: true,
                    settled: self.prep_settled,
                    tasks: self.prep_tasks,
                    bytes: self.prep_bytes,
                    settlement: Some(NativeReadSettlement::Quiescent),
                    issue: self.prep_issue,
                    interval: self.prep_interval.as_ref(),
                },
                setup: AccountingView {
                    valid: true,
                    settled: self.prep_setup_settled,
                    tasks: self.prep_setup_tasks,
                    bytes: self.prep_setup_bytes,
                    settlement: None,
                    issue: None,
                    interval: None,
                },
            };
            let obs = PhaseView {
                queries: self.obs_queries,
                valid: self.obs_valid,
                metrics: AccountingView {
                    valid: true,
                    settled: self.obs_settled,
                    tasks: self.obs_tasks,
                    bytes: self.obs_bytes,
                    settlement: self.obs_settlement,
                    issue: self.obs_issue,
                    interval: self.obs_interval.as_ref(),
                },
                setup: AccountingView {
                    valid: true,
                    settled: self.obs_setup_settled,
                    tasks: self.obs_setup_tasks,
                    bytes: self.obs_setup_bytes,
                    settlement: None,
                    issue: None,
                    interval: None,
                },
            };
            let src = AccountingView {
                valid: self.src_valid,
                settled: self.src_settled,
                tasks: self.src_tasks,
                bytes: self.src_bytes,
                settlement: self.src_settlement,
                issue: self.src_issue,
                interval: self.src_interval.as_ref(),
            };
            covers_source_window(&self.budget, self.valid, &prep, &obs, &src, self.queries)
        }
    }

    #[test]
    fn covers_source_window_enforces_every_interval_settlement_budget_and_owner_branch() {
        assert!(WindowFixture::valid().check(), "exact boundary baseline must pass");

        type WindowMutation = fn(&mut WindowFixture);
        let cases: Vec<(&str, WindowMutation)> = vec![
            ("missing_src_interval", |f| f.src_interval = None),
            ("missing_prep_interval", |f| f.prep_interval = None),
            ("missing_obs_interval", |f| f.obs_interval = None),
            ("src_invalid", |f| f.src_valid = false),
            ("qualification_invalid", |f| f.valid = false),
            ("prep_zero_queries", |f| {
                f.prep_queries = 0;
                f.prep_tasks = 0;
            }),
            ("obs_zero_queries", |f| {
                f.obs_queries = 0;
                f.obs_tasks = 0;
            }),
            ("prep_invalid", |f| f.prep_valid = false),
            ("prep_unsettled", |f| f.prep_settled = false),
            ("prep_issue", |f| f.prep_issue = Some(NativeReadWorkIssue::ClockChanged)),
            ("prep_setup_unsettled", |f| f.prep_setup_settled = false),
            ("prep_task_mismatch", |f| f.prep_tasks = 1),
            ("obs_invalid", |f| f.obs_valid = false),
            ("obs_unsettled", |f| f.obs_settled = false),
            ("obs_issue", |f| f.obs_issue = Some(NativeReadWorkIssue::SessionChanged)),
            ("obs_setup_unsettled", |f| f.obs_setup_settled = false),
            ("obs_task_mismatch", |f| f.obs_tasks = 3),
            ("src_unsettled", |f| f.src_settled = false),
            ("src_issue", |f| f.src_issue = Some(NativeReadWorkIssue::MissingFinalObservation)),
            ("src_not_quiescent", |f| f.src_settlement = Some(NativeReadSettlement::Pending)),
            ("obs_not_quiescent", |f| f.obs_settlement = Some(NativeReadSettlement::Unconfirmed)),
            ("src_task_mismatch", |f| f.src_tasks = 2),
            ("query_budget_exceeded", |f| f.budget.max_queries = 10),
            ("missing_src_bytes", |f| f.src_bytes = None),
            ("missing_prep_bytes", |f| f.prep_bytes = None),
            ("missing_prep_setup_bytes", |f| f.prep_setup_bytes = None),
            ("missing_obs_bytes", |f| f.obs_bytes = None),
            ("missing_obs_setup_bytes", |f| f.obs_setup_bytes = None),
            ("byte_sum_overflow", |f| f.src_bytes = Some(u64::MAX)),
            ("byte_budget_exceeded", |f| f.budget.total_bytes = 199),
            ("src_initial_ordinal_nonzero", |f| f.src_interval.as_mut().unwrap().initial.query_ordinal = 1),
            ("src_missing_latest", |f| f.src_interval.as_mut().unwrap().latest = None),
            ("src_latest_ordinal_mismatch", |f| {
                f.src_interval.as_mut().unwrap().latest.as_mut().unwrap().query_ordinal = 2;
            }),
            ("prep_and_src_different_session", |f| {
                f.src_interval.as_mut().unwrap().session.id = "99".into();
            }),
            ("prep_and_src_different_generation", |f| {
                f.src_interval.as_mut().unwrap().reader_generation = "9".into();
            }),
            ("src_does_not_match_prep_scope", |f| {
                f.src_interval.as_mut().unwrap().context =
                    context("other", "2020-01-01T06:00:01Z", "2020-01-01T06:00:03Z");
            }),
            ("obs_reused_src_session", |f| {
                f.obs_interval.as_mut().unwrap().session = f.src_interval.as_ref().unwrap().session.clone();
            }),
            ("obs_does_not_match_prep_scope", |f| {
                f.obs_interval.as_mut().unwrap().context =
                    context("other", "2020-01-01T06:00:02Z", "2020-01-01T06:00:04Z");
            }),
        ];

        for (name, mutate) in cases {
            let mut fixture = WindowFixture::valid();
            mutate(&mut fixture);
            assert!(!fixture.check(), "expected covers_source_window to reject {name}");
        }
    }
}
