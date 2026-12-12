//! Paid SQL Server read phases. Preparation and observation each own unqualified session work and actual SET work.
use super::{MssqlSessionReadWork, SourceSessionWork};
use culprit_protocol::CollectionBudget;
use serde::Serialize;

#[derive(Serialize)]
struct WireReadMetrics<'a, C, W> {
    #[serde(flatten)]
    client: &'a C,
    native_session_work: Option<NativeSessionEnvelope<W>>,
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
pub struct Phase<C> {
    pub queries: u32,
    pub client: C,
    pub session: Option<SourceSessionWork>,
    pub session_setup: C,
}

impl<C: Serialize> Serialize for Phase<C> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct WirePhase<'a, C> {
            queries: u32,
            metrics: WireReadMetrics<'a, C, UnqualifiedWork<'a>>,
            session_setup: WireReadMetrics<'a, C, ()>,
        }
        WirePhase {
            queries: self.queries,
            metrics: WireReadMetrics {
                client: &self.client,
                native_session_work: self.session.as_ref().map(|work| NativeSessionEnvelope::new(work.into())),
            },
            session_setup: WireReadMetrics { client: &self.session_setup, native_session_work: None },
        }
        .serialize(serializer)
    }
}

impl<C> Phase<C> {
    /// Apply the archive's original size and preview rules before the held reader transfers to the source phase.
    pub fn admit(
        mut self,
        valid_client: impl Fn(&C) -> bool,
        restrict_client: impl Fn(&C) -> culprit_model::Result<C>,
        valid_session: impl Fn(&SourceSessionWork) -> bool,
    ) -> Option<Self> {
        if !valid_client(&self.client)
            || !valid_client(&self.session_setup)
            || !self.session.as_ref().is_none_or(&valid_session)
        {
            return None;
        }
        self.client = restrict_client(&self.client).ok()?;
        self.session_setup = restrict_client(&self.session_setup).ok()?;
        (valid_client(&self.client) && valid_client(&self.session_setup)).then_some(self)
    }

    pub fn is_valid(&self, valid_client: impl Fn(&C) -> bool, tasks: impl Fn(&C) -> u64) -> bool {
        let session_valid = self.session.as_ref().is_none_or(valid_source_session_work);
        valid_phase_accounting(
            self.queries,
            true,
            true,
            valid_client(&self.client) && session_valid,
            valid_client(&self.session_setup),
            tasks(&self.client),
        )
    }
}

pub fn valid_phase_accounting(
    queries: u32,
    unnested: bool,
    setup_unqualified: bool,
    metrics_valid: bool,
    setup_valid: bool,
    tasks: u64,
) -> bool {
    queries <= CollectionBudget::upper_limits().max_queries
        && unnested
        && setup_unqualified
        && metrics_valid
        && setup_valid
        && tasks <= u64::from(queries)
}

pub fn valid_qualification_accounting(
    aggregate_budget: &CollectionBudget,
    preparation_valid: bool,
    observer_valid: bool,
) -> bool {
    aggregate_budget.validate().is_ok() && preparation_valid && observer_valid
}

pub fn valid_source_session_work(work: &SourceSessionWork) -> bool {
    work.is_valid(|never| match *never {})
        && serde_json::to_vec(&NativeSessionEnvelope::new(UnqualifiedWork::from(work)))
            .is_ok_and(|bytes| bytes.len() <= super::MAX_NATIVE_SESSION_WORK_BYTES)
}

/// Engine-owned qualification accounting view shared by Knowledge's `Qualification<C>` and Core's
/// `MssqlQualificationReadWork`.
pub struct AccountingView<'a> {
    pub valid: bool,
    pub settled: bool,
    pub tasks: u64,
    pub bytes: Option<u64>,
    pub settlement: Option<super::NativeReadSettlement>,
    pub issue: Option<super::NativeReadWorkIssue>,
    pub interval: Option<&'a super::MssqlSessionReadInterval>,
}

pub struct PhaseView<'a> {
    pub queries: u32,
    pub valid: bool,
    pub metrics: AccountingView<'a>,
    pub setup: AccountingView<'a>,
}

/// Numerical-window admission only. This supplies neither grant nor active-cancellation certification.
pub fn covers_source_window(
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
pub struct Qualification<C> {
    pub aggregate_budget: CollectionBudget,
    pub preparation: Phase<C>,
    pub observer: Phase<C>,
}

impl<C> Qualification<C> {
    pub fn is_valid(&self, valid_client: impl Fn(&C) -> bool, tasks: impl Fn(&C) -> u64) -> bool {
        valid_qualification_accounting(
            &self.aggregate_budget,
            self.preparation.is_valid(&valid_client, &tasks),
            self.observer.is_valid(&valid_client, &tasks),
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CapturedRead<C> {
    pub client: C,
    pub session: Option<MssqlSessionReadWork<Qualification<C>>>,
}

impl<C: Serialize> Serialize for CapturedRead<C> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireReadMetrics {
            client: &self.client,
            native_session_work: self.session.as_ref().map(NativeSessionEnvelope::new),
        }
        .serialize(serializer)
    }
}

impl<C> CapturedRead<C> {
    pub fn unqualified(client: C, session: Option<SourceSessionWork>) -> Self {
        Self { client, session: session.map(SourceSessionWork::into_unqualified) }
    }

    pub fn has_unconfirmed_work(&self, client_unconfirmed: impl FnOnce(&C) -> bool) -> bool {
        client_unconfirmed(&self.client)
            || self.session.as_ref().is_some_and(MssqlSessionReadWork::has_unconfirmed_work)
    }
}

impl<C: Serialize> CapturedRead<C> {
    /// Applies the same client, qualification and encoded session-work size checks as Core's `ReadWorkMetrics::is_valid`.
    pub fn is_valid(&self, valid_client: impl Fn(&C) -> bool, tasks: impl Fn(&C) -> u64) -> bool {
        valid_client(&self.client)
            && self.session.as_ref().is_none_or(|work| {
                work.is_valid(|paid| paid.is_valid(&valid_client, &tasks))
                    && serde_json::to_vec(&NativeSessionEnvelope::new(work))
                        .is_ok_and(|bytes| bytes.len() <= super::MAX_NATIVE_SESSION_WORK_BYTES)
            })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::session_read::{
        MssqlSessionReadInterval, MssqlSessionReadPoint, NativeReadSettlement, NativeReadWorkIssue,
    };
    use culprit_model::{DatabaseIdentity, Error, ErrorCode, NativeActivityIdentity};
    use culprit_protocol::{NativeReadContext, SourcePartition};

    #[derive(Clone, Debug, PartialEq, Serialize)]
    struct DummyClient {
        valid: bool,
        restricted: bool,
        allow_restrict: bool,
        post_restrict_valid: bool,
    }

    impl DummyClient {
        fn ok() -> Self {
            Self { valid: true, restricted: false, allow_restrict: true, post_restrict_valid: true }
        }
        fn is_valid(&self) -> bool {
            self.valid
        }
        fn restrict(&self) -> culprit_model::Result<Self> {
            if !self.allow_restrict {
                return Err(Error::new(ErrorCode::Internal, "restrict failed"));
            }
            Ok(Self { valid: self.post_restrict_valid, restricted: true, ..self.clone() })
        }
    }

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

    fn point(ordinal: u32, cpu: &str) -> MssqlSessionReadPoint {
        MssqlSessionReadPoint {
            query_ordinal: ordinal,
            cpu_ms: Some(cpu.into()),
            reads: Some("10".into()),
            logical_reads: Some("20".into()),
            dirty_marks: Some("0".into()),
            memory_pages: Some("2".into()),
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
            initial: point(initial, "10"),
            latest: latest.map(|ordinal| point(ordinal, "15")),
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
        let base = |session: Option<SourceSessionWork>| Phase {
            queries: 2,
            client: DummyClient::ok(),
            session,
            session_setup: DummyClient::ok(),
        };

        let admitted_none = base(None).admit(DummyClient::is_valid, DummyClient::restrict, |_| true).unwrap();
        assert!(admitted_none.client.restricted);
        assert!(admitted_none.session_setup.restricted);

        let work =
            settled_source_session(interval("51", "1", "2020-01-01T06:00:00Z", "2020-01-01T06:00:01Z", 0, Some(2)));
        let admitted_some = base(Some(work.clone()))
            .admit(DummyClient::is_valid, DummyClient::restrict, valid_source_session_work)
            .unwrap();
        assert!(admitted_some.client.restricted && admitted_some.session_setup.restricted);

        // Pre-restrict client invalid.
        let mut phase = base(None);
        phase.client.valid = false;
        assert!(phase.admit(DummyClient::is_valid, DummyClient::restrict, |_| true).is_none());

        // Pre-restrict session_setup invalid.
        let mut phase = base(None);
        phase.session_setup.valid = false;
        assert!(phase.admit(DummyClient::is_valid, DummyClient::restrict, |_| true).is_none());

        // Session validation fails.
        assert!(base(Some(work)).admit(DummyClient::is_valid, DummyClient::restrict, |_| false).is_none());

        // Restrict fails on client.
        let mut phase = base(None);
        phase.client.allow_restrict = false;
        assert!(phase.admit(DummyClient::is_valid, DummyClient::restrict, |_| true).is_none());

        // Restrict fails on session_setup.
        let mut phase = base(None);
        phase.session_setup.allow_restrict = false;
        assert!(phase.admit(DummyClient::is_valid, DummyClient::restrict, |_| true).is_none());

        // Post-restrict client invalid.
        let mut phase = base(None);
        phase.client.post_restrict_valid = false;
        assert!(phase.admit(DummyClient::is_valid, DummyClient::restrict, |_| true).is_none());

        // Post-restrict session_setup invalid.
        let mut phase = base(None);
        phase.session_setup.post_restrict_valid = false;
        assert!(phase.admit(DummyClient::is_valid, DummyClient::restrict, |_| true).is_none());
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
