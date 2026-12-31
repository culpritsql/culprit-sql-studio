//! Closed per-engine fact catalogs across live scans, background captures, and warehouse storage.
//!
//! Each engine defines **one** fact enum, carried inside [`EngineFact`]. Shared code inspects portable
//! [`crate::ObservationBody`] variants and asks [`EngineFact`] through generated trait groups.

#[cfg(test)]
export_bindings!(EngineFact,);

mod ask;
pub(crate) use ask::ask;
mod failures;
pub(crate) use failures::FailureHistory;
pub use failures::NativeFailureRead;
mod lock_reads;
mod observation;
mod request_work;
pub(crate) use request_work::RequestWorkRules;
mod singleton;

use culprit_protocol::source_observation::SampleScope;
pub(crate) use singleton::validate_snapshot_facts;

use crate::analysis::jobs;
use crate::redact::SourceLabels;
#[cfg(engine_answers = "jobs")]
use culprit_check_kit::own_schedule::OwnSchedule as _;
use culprit_check_kit::{
    incident_limit::{Extent, FailureWeight},
    own_schedule::ReportScope,
    sections::failures::RecordedFailure,
};
use culprit_checks::views::jobs::ScheduleView;
use culprit_protocol::SampleHistoryHeader;
use culprit_protocol::redact::FactShareDisposition;
#[cfg(engine_answers = "every")]
use culprit_protocol::required_answers::RequiredAnswers;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::telemetry::SnapshotDataset;
use crate::{ObservationBody, SnapshotDraft as Snapshot};
use culprit_model::catalog::IndexUsageScope;
use culprit_model::resources::SpaceUsage;
use culprit_model::resources::{OperationalCounter, SequenceCapacity};
use culprit_model::workload::LoggedFailure;
use culprit_protocol::DefinitionReference;
#[cfg(engine_answers = "maintenance")]
use culprit_protocol::maintenance_progress::OwnProgress as _;

culprit_knowledge_roster::engine_facts! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
    #[serde(tag = "engine", content = "fact", rename_all = "lowercase")]
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(owner = Self::admission_owner)]
    pub enum EngineFact {
        Activity = crate::telemetry::ActivityObservation,
        BlockingFocus = crate::telemetry::ActivityBlockingFocusResult,
        CounterSet = culprit_model::native_counters::NativeCounterSet,
        FocusedRequest = crate::telemetry::FocusedRequestResult,
        MaintenanceRead = crate::telemetry::MaintenanceProgressSnapshot,
        ReplicaSample = culprit_model::replication::NativeReplicationSample,
        RequestFocus = crate::telemetry::ActivityRequestFocus,
        Row = crate::Observation,
        SnapshotRead = crate::telemetry::CapturedOperationalRead,
        Source = crate::telemetry::CollectionDescription,
    }
    kinds EngineFactKind
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum NativeSlot {
    Jobs,
    NativeFailures,
    Maintenance,
    /// A place of the engine's own. If one kind of fact fills several places, the engine names each of them.
    Own(EngineFactKind, Option<&'static str>),
}

/// Typed setters must identify their engine even when the input is a clear.
trait NativeFact: Into<EngineFact> + culprit_model::EngineOwners<culprit_model::EngineId> {
    const ENGINE: culprit_model::EngineId = Self::FIXED_OWNER.expect("a native fact must declare its engine");

    #[cfg(engine_answers = "every")]
    fn native_engine(&self) -> culprit_model::EngineId {
        Self::ENGINE
    }
}

impl<T> NativeFact for T where T: Into<EngineFact> + culprit_model::EngineOwners<culprit_model::EngineId> {}

impl crate::Observation {
    fn native_failure_fact(&self, coverage: &culprit_model::StateSourceCoverage) -> Option<&EngineFact> {
        if coverage.records == 0
            || self.source.as_str() != coverage.source
            || !self.observed_sample().is_plain()
            || !self.is_valid_sample()
        {
            return None;
        }
        self.body.engine_fact()
    }
}

#[cfg(engine_answers = "failures")]
pub(crate) fn native_failure_rows<'a, T: Clone + 'a>(
    coverage: &culprit_model::StateSourceCoverage,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    point: impl Fn(&EngineFact) -> Option<&T>,
) -> culprit_model::error::Result<Vec<T>> {
    let invalid = || culprit_protocol::CollectionStop::InvalidPage.error();
    let mut rows = Vec::new();
    for observation in observations {
        if rows.len() >= coverage.records as usize {
            return Err(invalid());
        }
        let event = observation.native_failure_fact(coverage).and_then(&point).ok_or_else(invalid)?;
        rows.push(event.clone());
    }
    Ok(rows)
}

impl EngineFact {
    /// Only a native failure point from the admitted owner can become an original incident.
    fn original_failure(
        &self,
        owner: &culprit_model::EngineId,
    ) -> Option<crate::telemetry::DiagnosticOriginalCondition> {
        use crate::telemetry::DiagnosticOriginalCondition as Condition;

        if &self.engine() != owner {
            return None;
        }
        Some(match ask!(failures, self, |fact| fact.failure_weight(), None)? {
            FailureWeight::Repeated(same) => {
                Condition::RepeatedFailure { error: same.error, statement: same.statement }
            }
            FailureWeight::Once(failed) => Condition::Engine(crate::telemetry::logged_failure(owner, failed)?),
        })
    }

    /// The failure of a server's log that this row is, as its engine describes it.
    pub(crate) fn recorded_failure(&self) -> Option<RecordedFailure<'_>> {
        ask!(failures, self, |fact| fact.recorded_failure(), None)
    }

    /// What this row adds to the trouble that it shows.
    pub(crate) fn incident_extent(&self) -> Extent {
        ask!(extents, self, |fact| fact.incident_extent(), Extent::default())
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.engine())
    }

    pub(crate) fn definition_key(&self) -> culprit_model::error::Result<String> {
        ask!(
            definitions,
            self,
            |fact| fact.definition_key(),
            Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
        )
    }

    pub(crate) fn is_valid_definition(&self) -> bool {
        ask!(definitions, self, |fact| fact.is_valid_definition(), false)
    }

    pub(crate) fn redact_definition(
        &mut self,
        _grammar: &culprit_model::GrammarProfile,
    ) -> culprit_model::error::Result<()> {
        ask!(
            definitions,
            self,
            |fact| fact.redact_definition(_grammar),
            Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
        )
    }

    pub fn engine(&self) -> culprit_model::EngineId {
        ask!(every, self, |fact| fact.native_engine())
    }

    /// Select the physical sample owner once. Engines without sample facts contribute snapshot facts only.
    pub(crate) fn sample_payload(&self) -> Option<&dyn culprit_protocol::SamplePayload> {
        ask!(samples, self, |fact| Some(fact), None)
    }

    pub(crate) fn redact_sample(&mut self, _grammar: &culprit_model::GrammarProfile) {
        ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::redact_sample(fact, _grammar))
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        let mut fields = culprit_protocol::DefinitionFields::new(prefix);
        self.record_definitions(&mut fields);
        fields.into_references()
    }

    fn record_definitions<'a>(&'a self, _fields: &mut culprit_protocol::DefinitionFields<'a, '_>) {
        ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::record_definitions(fact, _fields))
    }

    pub fn is_jobs_scope(&self) -> bool {
        ask!(jobs, self, |fact| fact.is_jobs_scope(), false)
    }

    pub(crate) fn bind_jobs(
        &self,
        _rows: culprit_protocol::scheduler::SchedulerRows<crate::Observation>,
        _read_complete: bool,
    ) -> Option<Self> {
        ask!(jobs, self, |fact| fact.bind_jobs(_rows, _read_complete).map(Self::from), None)
    }

    pub fn is_valid_jobs_read(&self) -> bool {
        ask!(jobs, self, |fact| fact.schedule().is_some_and(|read| read.is_valid()), false)
    }

    pub fn jobs_context(&self) -> Option<&culprit_protocol::NativeReadContext> {
        ask!(jobs, self, |fact| fact.schedule().map(|read| &read.snapshot.context), None)
    }

    pub fn is_valid_native_failures_read(&self) -> bool {
        self.with_native_failures(|buffer| buffer.is_valid()).unwrap_or(false)
    }

    pub fn native_failures_count(&self) -> Option<usize> {
        self.with_native_failures(|buffer| buffer.source().count)
    }

    pub fn is_jobs_fact(&self) -> bool {
        ask!(jobs, self, |fact| fact.schedule().is_some(), false)
    }

    pub fn is_native_failures_fact(&self) -> bool {
        self.native_failures_count().is_some()
    }

    pub fn maintenance_progress(&self) -> Option<&crate::telemetry::MaintenanceProgressSnapshot> {
        ask!(maintenance, self, |fact| fact.maintenance_progress(), None)
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut crate::telemetry::MaintenanceProgressSnapshot> {
        ask!(maintenance, self, |fact| fact.maintenance_progress_mut(), None)
    }

    pub fn render_messages(&mut self) {
        ask!(wording, self, |fact| fact.render_messages(), ())
    }

    pub fn clear_recorded_text(&mut self) {
        ask!(wording, self, |fact| fact.clear_recorded_text(), ())
    }

    /// Slot identity is independent of the recorded source label. Different
    /// engines can supply a schedule, failure log or maintenance read, but the
    /// snapshot has just one place for each of those assessments.
    #[cfg_attr(
        not(engine_answers = "every"),
        expect(unreachable_code, reason = "EngineFact is uninhabited in a host without native engines.")
    )]
    fn snapshot_binding(&self) -> Option<(NativeSlot, &str, culprit_model::MeasurementScope)> {
        let slot: Option<(Option<&'static str>, (&str, culprit_model::MeasurementScope))> =
            ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::snapshot_slot(fact));
        let (part, (source, scope)) = slot?;
        let slot = if self.is_jobs_fact() {
            NativeSlot::Jobs
        } else if self.is_native_failures_fact() {
            NativeSlot::NativeFailures
        } else if self.maintenance_progress().is_some() {
            NativeSlot::Maintenance
        } else {
            NativeSlot::Own(self.kind(), part)
        };
        Some((slot, source, scope))
    }

    pub fn singleton_envelope(&self) -> Option<(&str, culprit_model::MeasurementScope)> {
        self.snapshot_binding().map(|(_, source, scope)| (source, scope))
    }

    pub(crate) fn accepts_resource_sample(
        &self,
        source: &crate::telemetry::CollectionDescription,
        header: &SampleHistoryHeader,
        _row: &crate::telemetry::ResourceMeasurement,
    ) -> bool {
        self.source_history(source, header).is_some()
            && ask!(investigations, self, |own| own.history_holds(_row), false)
    }

    pub(crate) fn withdraw_for_sharing(
        &mut self,
        _hidden: &mut culprit_model::redact::HiddenValues,
    ) -> FactShareDisposition {
        ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::withdraw_for_sharing(fact, _hidden))
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        _grammar: &culprit_model::dialect::grammar::GrammarProfile,
        _database: &culprit_model::DatabaseIdentity,
        _obs_source: &mut culprit_protocol::ObservedSourceId,
        _sources: &mut SourceLabels,
    ) -> FactShareDisposition {
        ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::redact_for_sharing(
            fact,
            _grammar,
            _database,
            _obs_source,
            _sources
        ))
    }

    pub fn current_request_statement(&self) -> Option<&culprit_model::plan::DefinitionPayload> {
        ask!(request_work, self, |fact| fact.current_request_work().map(|point| &point.statement), None)
    }
    /// Whether the request works in a database that takes no writes, if the answer about its work says that itself.
    pub(crate) fn reads_from_a_secondary(&self) -> bool {
        let role = ask!(
            request_work,
            self,
            |fact| {
                // In here, because a build without engines needs it nowhere.
                use culprit_protocol::request_work::RequestWorkEvidence as _;
                fact.current_request_work().and_then(|work| work.database_writable())
            },
            None
        );
        role == Some(false)
    }
    pub(crate) fn is_current_request_work(&self) -> bool {
        self.current_request_statement().is_some()
    }

    /// Bind the native point of the admitted observation. The dataset says what was asked about the request.
    pub(crate) fn matches_request_point(
        &self,
        context: &culprit_protocol::NativeReadContext,
        dataset: SnapshotDataset,
        _source: &str,
        _result: &crate::telemetry::FocusedRequestResult,
    ) -> bool {
        if self.engine() != context.target.engine() {
            return false;
        }
        match dataset {
            SnapshotDataset::CurrentRequestWork => ask!(
                request_work,
                self,
                |own| own.current_request_work().is_some_and(|point| _result.matches_work(context, point)),
                false
            ),
            SnapshotDataset::MaintenanceProgress => ask!(
                maintenance,
                self,
                |own| own.maintenance_point_from(_source).is_some_and(|point| {
                    _result.matches_point(context, &point.actor, point.statement.as_ref(), &point.observed_at)
                }),
                false
            ),
            _ => false,
        }
    }

    pub(crate) fn redact_maintenance_statement(
        &mut self,
        _redact_fn: &dyn Fn(&mut culprit_model::identity::NativeIdentity),
    ) {
        ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::redact_maintenance_statement(fact, _redact_fn))
    }

    pub(crate) fn redact_maintenance_progress_for_sharing(
        &mut self,
        source: &str,
        grammar: &culprit_model::dialect::grammar::GrammarProfile,
        labels: &mut SourceLabels,
    ) -> culprit_model::error::Result<()> {
        let Some(read) = self.maintenance_progress_mut() else {
            return Ok(());
        };
        read.redact_for_sharing(
            source,
            labels,
            |request, statement_identity| {
                request.redact_for_grammar(grammar);
                request.hide_context_for_sharing();
                request.statement_identity = statement_identity.cloned();
            },
            |row, redact_id| {
                if let Some(fact) = row.body.engine_fact_mut() {
                    fact.redact_maintenance_statement(redact_id);
                }
            },
        )
    }
}

/// Summary of counter and file-health observations for CLI/MCP `waits` views, omitting private raw captures.
#[derive(Serialize)]
pub struct CountersSummary<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_usage_scope: Option<IndexUsageScope>,
    pub log_failures: Vec<&'a LoggedFailure>,
    pub spaces: Vec<&'a SpaceUsage>,
    pub counters: Vec<&'a OperationalCounter>,
    pub sequences: Vec<&'a SequenceCapacity>,
    /// What only the engine of the server records about its health.
    pub health: Vec<&'a EngineFact>,
}

impl Snapshot {
    /// Borrow the lightweight counter and health summary without serializing or cloning raw histories and captures.
    pub fn counters_summary(&self) -> CountersSummary<'_> {
        CountersSummary {
            index_usage_scope: self.index_usage_scope(),
            log_failures: self.log_failures().collect(),
            spaces: self.spaces().collect(),
            counters: self.counters().collect(),
            sequences: self.sequences().collect(),
            health: self
                .observations
                .iter()
                .filter_map(|obs| obs.body.engine_fact())
                .filter(|fact| fact.health_text().is_some())
                .collect(),
        }
    }

    /// Whether the snapshot recorded any operational counter, capacity, or file-health observation for the dashboard
    /// health tile when pressure signals are absent.
    pub fn has_operational_health(&self) -> bool {
        self.observations.iter().any(|obs| match &obs.body {
            ObservationBody::Space(_) | ObservationBody::Counter(_) | ObservationBody::Sequence(_) => true,
            ObservationBody::Engine(fact) => fact.health_text().is_some(),
            _ => false,
        })
    }

    pub fn render_observation_messages(&mut self) {
        for obs in &mut self.observations {
            match &mut obs.body {
                ObservationBody::Engine(fact) => fact.render_messages(),
                ObservationBody::Posture(posture) => {
                    posture.coverage_notes.iter_mut().for_each(culprit_model::LocalizedText::render)
                }
                _ => {}
            }
        }
    }

    pub fn clear_observation_recorded_text(&mut self) {
        for obs in &mut self.observations {
            match &mut obs.body {
                ObservationBody::Engine(fact) => fact.clear_recorded_text(),
                ObservationBody::Posture(posture) => {
                    posture.coverage_notes.iter_mut().for_each(culprit_model::LocalizedText::clear_rendered)
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::mssql::{self, MssqlFact};

mod questions;
mod report_projection;

impl EngineFact {
    pub(crate) fn recorded_runs(&self) -> culprit_model::Result<jobs::JobRuns<'_>> {
        ask!(jobs, self, |fact| jobs::JobRuns::of(fact), Err(culprit_model::locate_error!(jobs::invalid())))
    }

    pub(crate) fn schedule_view(&self, _scope: &ReportScope<'_>) -> culprit_model::Result<ScheduleView<'_>> {
        ask!(
            jobs,
            self,
            |fact| culprit_checks::views::jobs::view(fact, _scope),
            Err(culprit_model::locate_error!(jobs::invalid()))
        )
    }

    pub(crate) fn with_native_failures<'a, T>(
        &'a self,
        _visit: impl FnOnce(&dyn culprit_check_kit::sections::failures::NativeFailureBuffer<'a>) -> T,
    ) -> Option<T> {
        ask!(failures, self, |fact| Some(_visit(&fact.native_failure_buffer()?)), None)
    }

    fn request_work_entry(
        &self,
        _context: &culprit_protocol::NativeReadContext,
        _key: &str,
    ) -> culprit_model::Result<culprit_protocol::reports::current_request_work_report::CurrentRequestWorkEntry> {
        #[cfg(engine_answers = "request_work")]
        use culprit_checks::views::current_request_work::entry;
        let invalid = || {
            culprit_model::locate_error!(culprit_model::Error::invalid(culprit_model::t!(
                "view.current_request_work.invalid"
            )))
        };
        ask!(
            request_work,
            self,
            |fact| entry(_context, fact.current_request_work().ok_or_else(invalid)?, _key),
            Err(invalid())
        )
    }

    fn maintenance_progress_entry(
        &self,
        _limitations: &mut Vec<String>,
    ) -> culprit_model::error::Result<crate::MaintenanceProgressEntry> {
        ask!(
            maintenance,
            self,
            |fact| fact.progress_entry(_limitations),
            Err(culprit_model::locate_error!(culprit_model::error::Error::invalid(culprit_model::t!(
                "view.maintenance_progress.invalid"
            ))))
        )
    }

    pub(crate) fn secondary_recovery_context(
        &self,
        _report: &mut crate::telemetry::ReadableSecondaryRecoveryReport,
    ) -> culprit_model::error::Result<culprit_model::identity::BlockingRequestState> {
        ask!(
            recovery,
            self,
            |fact| fact.secondary_recovery_context(_report),
            Err(culprit_model::locate_error!(culprit_model::error_detail::CollectionStop::InvalidPage.error()))
        )
    }
}

mod publication;

impl EngineFact {
    /// Prepare the failures of a log file that this engine read, for a reader without a connection to its server.
    pub fn project_unowned_native_failures(
        &mut self,
        expected_engine: &culprit_model::EngineId,
        _disclosure: culprit_model::AdviceDisclosure,
    ) -> bool {
        if &self.engine() != expected_engine {
            return false;
        }
        #[cfg(engine_answers = "failure_files")]
        fn share<Own>(own: &mut Own, disclosure: culprit_model::AdviceDisclosure) -> bool
        where
            Own: culprit_protocol::own_logs::OwnLogs<crate::JobExecutionIdentity>,
        {
            own.share_log_file(disclosure)
        }
        ask!(failure_files, self, |fact| share(fact, _disclosure), false)
    }
}
