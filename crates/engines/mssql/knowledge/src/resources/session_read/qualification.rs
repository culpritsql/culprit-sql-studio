//! Paid SQL Server read phases. Preparation and observation each own unqualified session work and actual SET work.
use super::{MAX_NATIVE_SESSION_WORK_BYTES, MssqlSessionReadWork, NativeReadOwnerBinding, SourceSessionWork};
use culprit_protocol::CollectionBudget;
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Phase<C> {
    pub queries: u32,
    pub client: C,
    #[serde(serialize_with = "serialize_source_session")]
    pub session: Option<SourceSessionWork>,
    pub session_setup: C,
}

fn serialize_source_session<S: serde::Serializer>(
    session: &Option<SourceSessionWork>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Unqualified<'a> {
        qualification_work: Option<()>,
        settlement: super::NativeReadSettlement,
        issue: Option<super::NativeReadWorkIssue>,
        interval: Option<&'a super::MssqlSessionReadInterval>,
    }
    session
        .as_ref()
        .map(|work| {
            if let Some(never) = work.qualification_work.as_deref() {
                match *never {}
            }
            Unqualified {
                qualification_work: None,
                settlement: work.settlement,
                issue: work.issue,
                interval: work.interval.as_deref(),
            }
        })
        .serialize(serializer)
}

impl<C> Phase<C> {
    pub fn is_valid(&self, valid_client: impl Fn(&C) -> bool, tasks: impl Fn(&C) -> u64) -> bool {
        self.queries <= CollectionBudget::upper_limits().max_queries
            && valid_client(&self.client)
            && self.session.as_ref().is_none_or(|work| work.is_valid(|never| match *never {}))
            && valid_client(&self.session_setup)
            && tasks(&self.client) <= u64::from(self.queries)
    }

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
        self.aggregate_budget.validate().is_ok()
            && self.preparation.is_valid(&valid_client, &tasks)
            && self.observer.is_valid(&valid_client, &tasks)
    }

    /// Numerical-window admission only. This supplies neither grant nor active-cancellation certification.
    pub fn covers_source(
        &self,
        source: &CapturedRead<C>,
        queries: u32,
        valid_client: impl Fn(&C) -> bool,
        tasks: impl Fn(&C) -> u64,
        bytes: impl Fn(&C) -> Option<u64>,
        client_settled: impl Fn(&C) -> bool,
    ) -> bool {
        let source_view = AccountingView {
            valid: source.is_valid(&valid_client, &tasks),
            settled: client_settled(&source.client)
                && source.session.as_ref().is_none_or(|work| !work.has_unconfirmed_work()),
            tasks: tasks(&source.client),
            bytes: bytes(&source.client),
            settlement: source.session.as_ref().map(|work| work.settlement),
            issue: source.session.as_ref().and_then(|work| work.issue),
            interval: source.session.as_ref().and_then(|work| work.interval.as_deref()),
        };
        covers_source_window(
            &self.aggregate_budget,
            self.is_valid(&valid_client, &tasks),
            &self.preparation.view(&valid_client, &tasks, &bytes, &client_settled),
            &self.observer.view(&valid_client, &tasks, &bytes, &client_settled),
            &source_view,
            queries,
        )
    }
}

impl<C> Phase<C> {
    fn view(
        &self,
        valid_client: &impl Fn(&C) -> bool,
        tasks: &impl Fn(&C) -> u64,
        bytes: &impl Fn(&C) -> Option<u64>,
        client_settled: &impl Fn(&C) -> bool,
    ) -> PhaseView<'_> {
        PhaseView {
            queries: self.queries,
            valid: self.is_valid(valid_client, tasks),
            metrics: AccountingView {
                valid: valid_client(&self.client),
                settled: client_settled(&self.client)
                    && self.session.as_ref().is_none_or(|work| !work.has_unconfirmed_work()),
                tasks: tasks(&self.client),
                bytes: bytes(&self.client),
                settlement: self.session.as_ref().map(|work| work.settlement),
                issue: self.session.as_ref().and_then(|work| work.issue),
                interval: self.session.as_ref().and_then(|work| work.interval.as_deref()),
            },
            setup: AccountingView {
                valid: valid_client(&self.session_setup),
                settled: client_settled(&self.session_setup),
                tasks: tasks(&self.session_setup),
                bytes: bytes(&self.session_setup),
                settlement: None,
                issue: None,
                interval: None,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CapturedRead<C> {
    pub client: C,
    pub session: Option<MssqlSessionReadWork<Qualification<C>>>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CapturedReadSummary<C> {
    pub client: C,
    pub session: Option<super::NativeSessionReadSummary>,
}

impl<C> CapturedRead<C> {
    pub fn unqualified(client: C, session: Option<SourceSessionWork>) -> Self {
        Self { client, session: session.map(SourceSessionWork::into_unqualified) }
    }

    pub fn has_unconfirmed_work(&self, client_unconfirmed: impl FnOnce(&C) -> bool) -> bool {
        client_unconfirmed(&self.client)
            || self.session.as_ref().is_some_and(MssqlSessionReadWork::has_unconfirmed_work)
    }

    pub fn is_valid(&self, valid_client: impl Fn(&C) -> bool, tasks: impl Fn(&C) -> u64) -> bool {
        valid_client(&self.client)
            && self
                .session
                .as_ref()
                .is_none_or(|session| session.is_valid(|proof| proof.is_valid(&valid_client, &tasks)))
    }

    pub fn summary(
        &self,
        valid_client: impl Fn(&C) -> bool,
        tasks: impl Fn(&C) -> u64,
        restrict_client: impl Fn(&C) -> culprit_model::Result<C>,
    ) -> culprit_model::Result<CapturedReadSummary<C>>
    where
        C: Serialize,
    {
        if !self.is_valid(&valid_client, &tasks) {
            return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
        }
        let client = restrict_client(&self.client)?;
        let session = self
            .session
            .as_ref()
            .map(|work| {
                let bytes = serde_json::to_vec(work)
                    .map_err(|_| culprit_model::error_detail::DeliveryProblem::Integrity.error())?;
                if bytes.len() > MAX_NATIVE_SESSION_WORK_BYTES {
                    return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
                }
                Ok(work.summary(culprit_model::plan::digest(&bytes), NativeReadOwnerBinding::Unverified))
            })
            .transpose()?;
        Ok(CapturedReadSummary { client, session })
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
