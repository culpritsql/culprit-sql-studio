//! SQL Server and Azure SQL.

use super::{DigestEventComparer, NativeDigest, NativeDigestIndexes, NativeEngineSpec, OperationalDashboard, key};
use crate::retained_synthesis::collected_evidence::catalogs;
use crate::telemetry::DiagnosticSourceKind;
use culprit_mssql::catalog::index_operations::contention::history::events::EscalationEvent;
use culprit_mssql::dataset::IncidentFamily;

pub(crate) mod suspect_pages;

pub(super) struct Mssql;

pub(crate) use culprit_mssql::analysis_policy::ANALYSIS_POLICY;

impl NativeEngineSpec for Mssql {
    fn replication(&self) -> &dyn super::NativeReplication {
        self
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        Some(self)
    }

    fn refinement_inputs(&self, snapshot: &crate::SnapshotDraft) -> culprit_checks::refine::RefinementInputs {
        culprit_checks::refine::RefinementInputs {
            matched_tuning_population: crate::analysis::tuning::plan_workload(snapshot).is_some(),
            ..Default::default()
        }
    }

    fn plan_recovery(
        &self,
        baseline: &culprit_model::reports::digest::PlanBaseline,
        current: &crate::SnapshotDraft,
    ) -> culprit_checks::views::verification::PlanRecovery {
        use culprit_checks::views::verification::PlanRecovery;
        match culprit_mssql::plan_replacement::recovery_problem(baseline, current.workload.as_ref(), &current.sources) {
            Some(reason) => PlanRecovery::Unproven(reason),
            None => PlanRecovery::Confirmed,
        }
    }

    fn explain_request_pages(&self, pages: &str) -> culprit_model::Result<crate::actual::RequestPageReport> {
        culprit_mssql::query_store::page_server_reads::report::explain_request(pages)
    }

    fn apply_native_baselines(
        &self,
        current: &mut crate::SnapshotDraft,
        previous: &mut dyn Iterator<Item = std::borrow::Cow<'_, crate::SnapshotDraft>>,
    ) {
        // Compilation counters are query-global. Use one original read, never a sum of population copies.
        if crate::facts::mssql::query_compilation(current).is_none() {
            return;
        }
        // Keep the retained baseline if the original report was pruned. The view rechecks its authority.
        for prior in previous {
            if let Some(baseline) = crate::telemetry::compilation_baseline_from_snapshot(&prior) {
                current.compilations_before = Some(baseline);
                return;
            }
        }
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_mssql::sql_lint::CONTRIBUTION
    }

    fn public_evidence_issues(&self, source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        culprit_mssql::redact::public_evidence_issues(source)
    }

    fn declares_native_source(&self, source: &str) -> bool {
        source == culprit_mssql::replication::MSSQL_REPLICATION_STATE_SOURCE
            || culprit_mssql::replication::samples::is_topology_source(source)
    }

    fn refresh_resource_signals(
        &self,
        samples: &[crate::ResourceSample],
        taken_at: &str,
        minutes: Option<u32>,
        pressure: &mut Option<crate::Pressure>,
    ) {
        if samples.is_empty() && pressure.is_none() {
            return;
        }
        let pressure = pressure.get_or_insert_with(crate::Pressure::default);
        culprit_mssql::pressure_checks::utilization::signals::refresh(
            samples,
            taken_at,
            minutes,
            &mut pressure.signals,
        );
    }

    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_mssql::analysis_policy::EVIDENCE_POLICY
    }
    fn check_plan_warnings(
        &self,
        plan: culprit_plans::insights::PlanInput<'_>,
        query: &crate::QueryStat,
        insights: &[culprit_model::plan::PlanInsight],
        statistics: &[culprit_model::catalog::StatisticsInfo],
        tables: &[culprit_model::catalog::TableStat],
    ) -> culprit_check_kit::plan_warnings::NativeWarnings {
        culprit_mssql::plan_warnings::read(
            plan.wire(),
            &query.id,
            &query.text,
            query.parameters.as_deref(),
            insights,
            statistics,
            tables,
        )
    }

    fn plain_setting_projection(&self) -> Option<super::PlainSettingProjection> {
        Some(culprit_mssql::catalog::settings::project_observation)
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_mssql::synthesis::catalog_projection::RetainedCatalog::default())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_mssql::agent_jobs::JOBS_SECTION)
    }

    fn optimizer_candidates(
        &self,
        source: crate::ResolvedSnapshot<'_>,
        plans: culprit_model::engine_access::CheckPlans<'_>,
        findings: &culprit_check_kit::index_findings::links::CatalogLinks<'_>,
    ) -> Vec<culprit_model::reports::advice::IndexCandidate> {
        crate::analysis::checks::mssql::missing_index::advisor::candidates(source, plans, findings)
    }

    fn permits_table_index_advice(&self, snapshot: &crate::SnapshotDraft, schema: &str, table: &str) -> bool {
        crate::analysis::checks::mssql::missing_index::candidates::permits_table_advice(snapshot, schema, table)
    }

    fn check_contributions(
        &self,
        source: crate::ResolvedSnapshot<'_>,
        origin: culprit_model::SectionProvenance,
    ) -> culprit_model::error::Result<Option<culprit_check_kit::Contributions>> {
        let snapshot = source.wire();
        let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
        let config_cases = crate::analysis::checks::mssql::query_store::query_store_contribution(snapshot, access)?;
        let automatic_plan_correction = snapshot
            .tuning
            .as_ref()
            .and_then(|advice| advice.automatic_plan_correction())
            .map(|enabled| culprit_check_kit::Contributed::new(origin, enabled));
        Ok(Some(culprit_check_kit::Contributions { config_cases, automatic_plan_correction, ..Default::default() }))
    }

    fn configuration_check<'s>(
        &self,
        source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        source.access().require_owner(culprit_mssql::ID)?;
        Ok(Some(Box::new(culprit_mssql::config_check::MssqlConfigDiagnosis)))
    }

    fn worker_queue(
        &self,
        snapshot: &crate::SnapshotDraft,
        access: culprit_model::engine_access::EngineAccess,
    ) -> Option<culprit_check_kit::worker_queue::WorkerQueue> {
        culprit_mssql::worker_queue::assess(
            &snapshot.server,
            &snapshot.pressure.as_ref()?.base,
            crate::analysis::support::app_queries_in(snapshot, access),
        )
    }

    fn worker_pressure_words(&self) -> culprit_checks::worker_pressure::WordsPolicy {
        culprit_checks::worker_pressure::WordsPolicy {
            idle: None,
            fix: None,
            queue: Some(culprit_mssql::worker_queue::words),
        }
    }

    fn query_family_companion<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        base: &'a culprit_model::SnapshotBase,
    ) -> Option<Box<dyn culprit_check_kit::Check + 'a>> {
        source.wire().plan_cache.as_ref().map(|cache| {
            Box::new(culprit_mssql::plan_cache::PlanCacheCheck::bind(base, cache)) as Box<dyn culprit_check_kit::Check>
        })
    }

    fn compiled_plan_statistics<'a>(
        &self,
        plan: &'a culprit_portable_roster::BuiltinPlan,
        out: &mut Vec<(&'a culprit_model::PlanRelationName, &'a culprit_model::SqlIdent)>,
    ) {
        use culprit_portable_roster::BuiltinPlanExt;
        if let Some(facts) = plan.mssql_facts() {
            out.extend(facts.statistics.iter().map(|s| (&s.relation, &s.name)));
        }
    }

    fn explain_snapshot_cleanup(
        &self,
        snapshot: &mut crate::SnapshotDraft,
        out: &mut Option<culprit_model::cleanup_report::CleanupReport>,
    ) {
        *out = crate::analysis::pipeline::mssql::cleanup::explain(snapshot);
    }

    fn commit_observation_fact(
        &self,
        body: &crate::ObservationBody,
        original: culprit_protocol::reports::commit_pipeline::CommitPipelineOriginal,
        out: &mut Option<crate::CommitPipelineFact>,
    ) {
        *out = match body {
            crate::ObservationBody::OperationalSpace(point) if culprit_mssql::commit_evidence::is_log_space(point) => {
                Some(crate::CommitPipelineFact::Allocation { original, point: Box::new(point.clone()) })
            }
            crate::ObservationBody::Engine(fact) => fact.commit_observation(original),
            _ => None,
        };
    }

    fn commit_log_increases<'a>(
        &self,
        context: &culprit_protocol::NativeReadContext,
        observed_at: &str,
        out: &mut Option<Box<dyn crate::analysis::views::commit_pipeline::CommitLogIncreases<'a> + 'a>>,
    ) {
        *out = crate::analysis::views::mssql::commit_increases::new_collector(context, observed_at);
    }

    fn digest(&self) -> &dyn NativeDigest {
        self
    }

    fn session_census(&self) -> &dyn super::NativeCensus {
        self
    }

    fn verify_retained_cleanup_capture(
        &self,
        source: &crate::telemetry::CollectionDescription,
        native: &crate::telemetry::StateSnapshotDescription,
        rows: &mut dyn Iterator<Item = &crate::Observation>,
    ) -> culprit_model::Result<()> {
        if native.dataset == crate::telemetry::SnapshotDataset::Cleanup
            && source.partition == culprit_protocol::SourcePartition::Target
        {
            return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
        }
        source.retained_cleanup(rows).map(|_| ())
    }

    fn explains_retained_cleanup_source(
        &self,
        source: &crate::telemetry::CollectionDescription,
        native: &crate::telemetry::StateSnapshotDescription,
        group_source: &str,
    ) -> bool {
        use culprit_mssql::operations::reads::cleanup::CleanupFamily;
        !(native.dataset == crate::telemetry::SnapshotDataset::Cleanup
            && source.partition == culprit_protocol::SourcePartition::Target)
            && CleanupFamily::declared(group_source).is_some_and(CleanupFamily::explains_cleanup)
    }

    fn accepts_native_plan_dataset(&self, dataset: crate::telemetry::SnapshotDataset) -> bool {
        matches!(
            dataset,
            crate::telemetry::SnapshotDataset::Native(crate::telemetry::NativeDataset::Mssql(
                culprit_mssql_portable::capture::MssqlDataset::CachedDefinitions
            ))
        )
    }

    fn explain_native_plan_statement(
        &self,
        definition: &crate::telemetry::ObjectDefinitionRecord,
        input: &crate::telemetry::catalog::BoundPlan<'_>,
        view: &culprit_checks::plan_presentation::cached::Presentation<
            '_,
            culprit_portable_roster::AnyNativePlan,
            culprit_portable_roster::ExtendedEventsBatch,
        >,
        engine_id: &culprit_model::EngineId,
        out: &mut Option<culprit_model::Result<crate::CachedPlanEntry>>,
    ) {
        let crate::telemetry::catalog::BoundPlan::Statement(native) = input else { return };
        let (context, statement) = native.statement();
        *out = Some(view.statement(
            definition,
            crate::CachedPlanIdentity::Mssql(context.identity.clone()),
            &statement.payload,
            native.plan(),
            || {
                #[cfg(any(test, feature = "native-plan-codecs"))]
                {
                    view.scope
                        .require_codec(engine_id, culprit_mssql_portable::plan::CODEC_SHOWPLAN_XML.tag)
                        .map_err(|refusal| culprit_plans::PlanReadError::from(refusal).into_error())?;
                    native.parse_for_report()?.map(crate::facts::mssql::bind_plan).transpose()
                }
                #[cfg(not(any(test, feature = "native-plan-codecs")))]
                Err(culprit_model::EngineRefusal::ParserNotInstalled { id: engine_id.clone() }.into())
            },
        ));
    }

    fn supports_native_operational_dataset(&self, dataset: crate::telemetry::NativeDataset) -> bool {
        crate::retained_synthesis::collected_evidence::mssql::operational_projection(dataset).is_some()
    }

    fn populate_native_operational(
        &self,
        dataset: crate::telemetry::NativeDataset,
        original: &crate::evidence::NativeProjection<'_>,
        snapshot: &mut crate::SnapshotDraft,
        measured: &mut culprit_evidence::original_projection::finding::OperationalEvidence,
    ) -> culprit_model::Result<()> {
        let project = crate::retained_synthesis::collected_evidence::mssql::operational_projection(dataset)
            .ok_or_else(|| {
                culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error())
            })?;
        project(original, snapshot, measured)
    }

    fn populate_operational_snapshot(
        &self,
        original: &crate::evidence::NativeProjection<'_>,
        header: &crate::telemetry::StateSnapshotDescription,
        snapshot: &mut crate::SnapshotDraft,
        measured: &mut culprit_evidence::original_projection::finding::OperationalEvidence,
    ) -> culprit_model::Result<()> {
        crate::retained_synthesis::collected_evidence::mssql::apply_operational_population(
            snapshot, original, header, measured,
        )
    }

    fn retained_page_summary(
        &self,
        rows: &[culprit_evidence::original_projection::window::history::RuntimeRow<
            '_,
            crate::telemetry::TelemetryRecord,
            culprit_mssql_portable::reports::page_reads::PageServerReadStatistics,
        >],
        limitations: &mut Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>,
    ) -> Option<Box<culprit_mssql_portable::reports::page_reads::PageServerReadSummary>> {
        culprit_mssql::query_store::page_server_reads::retained_summary(rows, limitations)
    }

    fn episode_query_history_interval(
        &self,
        episode: &crate::telemetry::DiagnosticEpisode,
        out: &mut Option<culprit_model::time::TelemetryInterval>,
    ) {
        use crate::telemetry::{
            DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticSignal, DiagnosticSourceKind,
        };
        use culprit_protocol::TelemetryRange;
        if let (
            DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::Mssql(native), .. },
            DiagnosticPopulation::Source {
                source: DiagnosticSourceKind::QueryHistory,
                range: TelemetryRange::NativeInterval { interval },
            },
        ) = (&episode.signal, &episode.scope.population)
            && native.query_history().is_some()
        {
            *out = Some(interval.clone());
        }
    }

    fn retained_job_context<'a>(
        &self,
        original: &'a crate::evidence::NativeProjection<'a>,
        out: &mut Option<
            Box<
                dyn crate::retained_synthesis::checks_synthesis::explanations::job_history::RetainedJobContext<'a> + 'a,
            >,
        >,
    ) {
        *out = crate::retained_synthesis::checks_synthesis::explanations::mssql::retained_job_context(original);
    }

    fn validate_native_incident_dataset(
        &self,
        dataset: crate::telemetry::NativeDataset,
        point: Option<&crate::Observation>,
    ) -> culprit_model::Result<()> {
        crate::retained_synthesis::checks_synthesis::explanations::mssql::incident_sample(dataset, point).map(|_| ())
    }

    fn explain_native_incident_dataset(
        &self,
        dataset: crate::telemetry::NativeDataset,
        original: &crate::evidence::NativeProjection<'_>,
        position: usize,
        engine: crate::retained_synthesis::retained_access::RetainedAccess<'_>,
        out: &mut crate::retained_synthesis::checks_synthesis::explanations::Explanation,
    ) -> culprit_model::Result<()> {
        *out = crate::retained_synthesis::checks_synthesis::explanations::mssql::explain_incident_dataset(
            dataset, original, position, engine,
        )?;
        Ok(())
    }

    fn explain_local_snapshot_report(
        &self,
        kind: crate::LocalCaptureAnalysisKind,
        read: &crate::telemetry::CapturedOperationalRead,
        context: culprit_protocol::NativeReadContext,
        access: culprit_model::engine_access::EngineAccess,
        out: &mut Option<culprit_model::Result<crate::LocalSnapshotReport>>,
    ) {
        if let crate::LocalCaptureAnalysisKind::Mssql(kind) = kind {
            *out = Some(kind.explain_retained_read(read, context, access));
        }
    }

    fn supplies_setting_evidence(
        &self,
        setting: &culprit_protocol::settings::SettingObservation,
        subject: &str,
    ) -> bool {
        culprit_mssql::catalog::settings::SettingsCatalog::recorded(setting).is_some_and(|catalog| {
            culprit_mssql::config_check::subjects::includes_field(subject, catalog, &setting.name)
        })
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_mssql::catalog::settings::recognizes_public_setting(scope, name)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_mssql_portable::PROFILE)
    }

    fn scan_sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(culprit_mssql::sources::SCAN_SOURCES)
    }

    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::mssql};
        match opt_in {
            RequestMemory => {
                snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.request_memory.is_some())
            }
            PageWaitTargets => mssql::page_waits(snapshot).is_some(),
            TaskSpace => mssql::task_space(snapshot).is_some(),
            MemoryFailures => mssql::memory_failures(snapshot).is_some(),
            NativeFailures => mssql::extended_events(snapshot).is_some() || mssql::agent_jobs(snapshot).is_some(),
            SharedResources => {
                let answers = |source: &str| self.snapshot_opt_in_sources(SharedResources).contains(&source);
                snapshot
                    .pressure
                    .as_ref()
                    .and_then(|pressure| pressure.native.instance_resources.as_deref())
                    .is_some_and(|read| answers(&read.source.source) && read.is_valid())
                    || mssql::memory_clerks(snapshot).is_some_and(|read| {
                        read.description.target.engine() == snapshot.server.engine
                            && crate::analysis::memory_clerks::captured_coverage(read)
                                .is_ok_and(|coverage| answers(&coverage.source))
                    })
            }
            SessionMemory => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_mssql::catalog::EDITOR_CATALOG)
    }

    fn operational_dashboard(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> culprit_checks::views::dashboard::health::OperationalTiles {
        let mut tiles = input.readings.replica_lag(
            &input.findings,
            Some(crate::source_id::PERFORMANCE_COUNTERS),
            culprit_model::reports::dashboard::TileStatus::Good,
            key!("view.dashboard.replication.none_mssql"),
        );
        tiles.connection_source = Some(crate::source_id::LOGINS);
        tiles.statistics_warning = culprit_mssql::query_store::settings::storage_warning(input.readings.settings);
        tiles
    }

    fn observe_request_waits(&self, observation: crate::telemetry::RequestWaitObservation<'_>) {
        use crate::telemetry::{DiagnosticSignal, MssqlDiagnosticSignal as Signal};
        let point = observation.point();
        observation.record(
            Signal::request(point).map(DiagnosticSignal::Mssql),
            Signal::pages(point).map(DiagnosticSignal::Mssql),
        );
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_mssql::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_mssql::wait_policy::WAITS
    }

    fn focused_lock_guidance(
        &self,
        head: &culprit_model::ActivityKey,
        wait_type: &str,
        lock: &crate::blocking::LockWait,
    ) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        culprit_mssql::activity::locks::focused_lock_guidance(head, wait_type, lock, |native| match native {
            crate::blocking::NativeLockEvidence::MssqlObject(point) => Some(point.as_ref()),
            _ => None,
        })
    }

    fn requires_local_catalog_owner_without_incarnation(&self) -> bool {
        true
    }

    fn accepts_operational_space_sample(&self) -> bool {
        true
    }

    fn claims_counter_set(&self, sample: &culprit_model::native_counters::NativeCounterSet, source: &str) -> bool {
        culprit_mssql::resources::counter_samples::claims_mssql_counter_set(sample, source)
    }

    fn valid_portable_counter_set(
        &self,
        sample: &culprit_model::native_counters::NativeCounterSet,
        observed: &culprit_protocol::ObservedSample<'_>,
    ) -> bool {
        culprit_mssql::resources::counter_samples::CounterReadBinding::from_observation(sample, observed).is_some()
    }

    fn unscoped_operational_sample_verdict(
        &self,
        source: &crate::telemetry::CollectionDescription,
        row: &crate::Observation,
    ) -> culprit_model::Result<Option<bool>> {
        Ok(match &row.body {
            crate::ObservationBody::CounterSet(sample) => {
                Some(source.accepts_unscoped_counter_set(sample, &row.observed_sample())?)
            }
            crate::ObservationBody::OperationalSpace(point) => Some(point.fits_source(source)),
            _ => None,
        })
    }

    fn accepts_query_history_properties(&self, history: &culprit_protocol::QueryHistoryDescription) -> bool {
        culprit_mssql::query_store::page_server_reads::declared_availability(Some(history)).is_ok()
    }

    fn runtime_page_reads_match_history(
        &self,
        row: &crate::telemetry::RuntimeMeasurement,
        history: Option<&culprit_protocol::QueryHistoryDescription>,
    ) -> bool {
        culprit_mssql::query_store::page_server_reads::matches_declaration(row, history)
    }

    fn wait_counter_fits_source(
        &self,
        row: &culprit_protocol::wait_semantics::WaitCounterObservation,
        source: &crate::telemetry::CollectionDescription,
    ) -> bool {
        crate::telemetry::mssql_wait_counter_fits_source(row, source)
    }

    fn has_positive_worker_queue(&self, row: &crate::Observation) -> bool {
        row.mssql_has_positive_worker_queue()
    }

    fn prepare_operational_publication(
        &self,
        row: &crate::Observation,
        document: &mut serde_json::Value,
    ) -> culprit_model::Result<()> {
        use culprit_model::error_detail::DeliveryProblem;
        use culprit_model::locate_error;
        use culprit_mssql::resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY;
        if let crate::ObservationBody::CounterSet(sample) = &row.body
            && culprit_mssql::publication_references::uses_database_performance_identity(
                sample.properties.get(PERFORMANCE_COUNTER_PROFILE_PROPERTY).map(String::as_str),
            )
        {
            *document.pointer_mut("/record/data/body/data/identity").ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.operational_projection.counter_identity")
            })? = culprit_mssql::publication_references::database_reference(
                &sample.identity,
                culprit_model::time::valid_local_time,
            )?;
        }
        Ok(())
    }

    fn restore_published_observation(
        &self,
        source: &crate::telemetry::CollectionDescription,
        kind: &str,
        details: &mut serde_json::Value,
    ) -> culprit_model::Result<()> {
        if culprit_mssql::publication_references::is_page_wait(kind) {
            source.restore_page_target_reference(details)?;
        }
        if kind == "counter-set" {
            source.restore_database_counter_reference(details)?;
        }
        Ok(())
    }

    fn reports_sql_agent_step(&self) -> bool {
        true
    }

    fn redact_workload_page_server_reads(&self, snapshot: &mut crate::SnapshotDraft) -> culprit_model::Result<()> {
        let mut malformed = false;
        if let Some(workload) = &mut snapshot.workload {
            for plan in workload.queries.iter_mut().flat_map(|query| &mut query.plans) {
                let Some(summary) = &mut plan.page_server_reads else { continue };
                if culprit_mssql::redact::redact_page_server_read_summary(summary).is_err() {
                    plan.page_server_reads = None;
                    malformed = true;
                }
            }
        }
        if malformed { Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()) } else { Ok(()) }
    }

    fn redact_snapshot_resource_counters(
        &self,
        counters: Vec<culprit_model::native_counters::NativeCounterSet>,
        profile: &culprit_model::Profile,
        lookup: &culprit_model::StampLookup<'_>,
    ) -> super::native::RedactedResourceCounters {
        let (withheld_clerks, redacted) =
            culprit_mssql::redact::redact_mssql_resource_counters(counters, profile, lookup);
        let clerk_gap = withheld_clerks.then(|| {
            (crate::source_id::MEMORY_CLERKS, culprit_model::message!("collected.memory_clerks.sharing_withheld"))
        });
        (
            clerk_gap,
            crate::source_id::PERFORMANCE_COUNTERS,
            culprit_model::message!("view.counter_ratios.invalid"),
            redacted,
        )
    }

    fn redact_snapshot_tuning(
        &self,
        tuning: &mut Option<culprit_mssql::workload_advice::TuningAdvice>,
        grammar: &culprit_model::GrammarProfile,
    ) {
        if let Some(tuning) = tuning {
            culprit_mssql::redact::redact_tuning_advice(
                tuning,
                grammar,
                || culprit_model::t!("core.redact.failure_omitted"),
                || culprit_model::t!("core.redact.recommendation_reason_omitted"),
            );
        }
    }

    fn redact_snapshot_statement_grants(
        &self,
        grants: &mut Vec<crate::telemetry::StatementGrantSnapshot>,
        grammar: &culprit_model::GrammarProfile,
        lookup: &culprit_model::StampLookup<'_>,
    ) {
        for read in grants {
            culprit_mssql::redact::snapshot::redact_statement_grant_fields(
                &mut read.description.target,
                &mut read.description.partition,
                &mut read.capture,
                &mut read.observations,
                grammar,
                lookup,
            );
        }
    }

    fn claims_generic_section(&self, id: &str) -> bool {
        id == culprit_mssql::suspect_pages::SOURCE
    }

    fn permits_failure_history_target(&self, target: &culprit_protocol::CollectionTarget, source: &str) -> bool {
        match target {
            culprit_protocol::CollectionTarget::Shared(_) => true,
            culprit_protocol::CollectionTarget::Database(database) => {
                culprit_mssql::native_failures::extended_events::owns_database_events(database, source)
            }
            culprit_protocol::CollectionTarget::ConfiguredConnection(_) => false,
        }
    }

    fn requires_operational_scope(&self, target: &culprit_protocol::CollectionTarget) -> bool {
        culprit_mssql::resources::pool::is_mssql_pool_shared_target(target)
    }

    fn claims_scoped_sample_history_source(&self, source: &str) -> bool {
        source == culprit_mssql::resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE
            || source == crate::telemetry::MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE
    }

    fn permits_unidentified_failure_member(
        &self,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        source: &str,
    ) -> bool {
        culprit_mssql::native_failures::extended_events::permits_unidentified_member(target, partition, source)
    }

    fn local_resource_accepts_partition(
        &self,
        snapshot: &crate::telemetry::StateSnapshotDescription,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
    ) -> bool {
        crate::telemetry::mssql_local_resource_accepts_partition(snapshot, target, partition)
    }

    fn focused_references_complete(
        &self,
        source: &crate::telemetry::CollectionDescription,
        references: &crate::telemetry::ObservationReferences,
    ) -> bool {
        references.mssql_focused_complete(source)
    }

    fn retained_plan_matches_request(
        &self,
        provenance: &culprit_mssql::plan_cache::retained::RetainedPlanProvenance,
        request: &culprit_protocol::RetainedActualPlanRequest,
    ) -> bool {
        provenance.matches_request(request)
    }

    fn diagnostic_inputs(&self) -> &dyn super::NativeDiagnosticInputs {
        self
    }
}

impl From<IncidentFamily> for DiagnosticSourceKind {
    fn from(family: IncidentFamily) -> Self {
        match family {
            IncidentFamily::WorkerQueues => DiagnosticSourceKind::WorkerQueues,
            IncidentFamily::Cleanup => DiagnosticSourceKind::Cleanup,
            IncidentFamily::MemoryFailures => DiagnosticSourceKind::MemoryFailures,
            IncidentFamily::TaskSpace => DiagnosticSourceKind::TaskSpace,
        }
    }
}

fn resource_scope(
    family: IncidentFamily,
    target: &culprit_protocol::CollectionTarget,
    partition: &culprit_protocol::SourcePartition,
) -> super::QualifiedDiagnosticInput {
    Ok((family.into(), family.qualify(target, partition)?))
}

impl super::NativeDiagnosticInputs for Mssql {
    fn snapshot(&self, source: &crate::telemetry::CollectionDescription) -> Option<super::QualifiedDiagnosticInput> {
        let dataset = source.observation.snapshot()?.dataset.try_map_native(crate::telemetry::NativeDataset::mssql)?;
        let family = IncidentFamily::for_dataset(dataset, &source.target.engine())?;
        Some(resource_scope(family, &source.target, &source.partition))
    }

    fn query_history_owner(
        &self,
        name: &str,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        owner: Option<&culprit_protocol::NativeReadContext>,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        culprit_mssql::query_store::identity::qualify_query_history_owner(name, target, partition, owner)
    }

    fn replay(
        &self,
        condition: &crate::telemetry::DiagnosticOriginalCondition,
        scope: &crate::telemetry::DiagnosticScope,
    ) -> super::QualifiedDiagnosticInput {
        use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
        use culprit_protocol::DiagnosticInputIneligibility::UnsupportedSource;

        let crate::telemetry::DiagnosticOriginalCondition::Mssql(native) = condition else {
            return Err(UnsupportedSource);
        };
        let target = &scope.target;
        let partition = &scope.partition;
        if matches!(native, MssqlOriginalCondition::QueryHistory { .. }) {
            culprit_mssql::query_store::identity::qualify_query_history_namespace(&scope.source, target, partition)?;
            return Ok((DiagnosticSourceKind::QueryHistory, culprit_model::MeasurementScope::Database));
        }
        let family = native.resource_family().ok_or(UnsupportedSource)?;
        resource_scope(family, target, partition)
    }

    fn database_failure_events(
        &self,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        source: &str,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        culprit_mssql::native_failures::extended_events::qualify_database_events(target, partition, source)
    }
}

impl super::NativeReplication for Mssql {
    fn claims_view(&self, source: &str) -> bool {
        culprit_mssql::replication::samples::view_owner(source).is_some()
    }

    fn requires_engine_fact(&self, source: &str) -> bool {
        self.claims_view(source)
    }

    fn topology_coverage_valid(
        &self,
        source: &culprit_model::coverage::StateSourceCoverage,
        has_topology: bool,
    ) -> bool {
        culprit_mssql::replication::samples::topology_coverage_valid(source, has_topology)
    }

    fn coverage_limitations(&self, sources: &[culprit_model::StateSourceCoverage]) -> Vec<String> {
        culprit_mssql::replication::coverage_limitations(sources)
    }

    fn conditions(
        &self,
        row: &crate::telemetry::ReplicationObservation,
    ) -> Vec<culprit_model::replication::ReplicationCondition> {
        row.fact.owner_sample().map(|sample| sample.conditions()).unwrap_or_default()
    }

    fn describe<'a>(&self, row: &'a crate::telemetry::ReplicationObservation) -> Option<super::ReplicationDetails<'a>> {
        row.fact.owner_sample().map(|sample| (sample.details(), None))
    }

    fn statuses(&self, role: culprit_model::resources::ReplicaRole) -> culprit_model::redact::ReplicaStatuses {
        culprit_mssql::redact::replica_statuses(role)
    }

    fn withholds_topology_source(&self, source: &str) -> bool {
        culprit_mssql::replication::samples::is_topology_source(source)
    }
}

impl NativeDigest for Mssql {
    fn event_count(&self, facts: &crate::FindingFacts, metrics: &[culprit_model::Metric]) -> Option<f64> {
        EscalationEvent::recorded(facts, metrics).map(|event| event.count())
    }

    fn event_comparer<'a>(&self, snapshot: &'a crate::SnapshotDraft) -> DigestEventComparer<'a> {
        let counters = std::cell::OnceCell::new();
        Box::new(move |finding, prior, previous| {
            let current = EscalationEvent::recorded(&finding.facts, &finding.metrics)?;
            let earlier = EscalationEvent::recorded(&prior.facts, &prior.metrics)?;
            current.increase_since(
                &earlier,
                previous,
                snapshot.escalations_before.as_ref()?,
                counters.get_or_init(|| snapshot.index_counters()),
            )
        })
    }

    fn indexes(
        &self,
        snapshot: &crate::SnapshotDraft,
        indexes: &[culprit_model::catalog::IndexStat],
        findings: &[crate::Finding],
    ) -> Option<NativeDigestIndexes> {
        let tuning = snapshot.tuning.as_ref()?;
        let (creates, drops) = tuning.digest_indexes(indexes, findings.iter().map(|finding| &finding.base));
        Some(NativeDigestIndexes { creates, drops })
    }
}

impl super::NativeCensus for Mssql {
    fn session_census_limitation(
        &self,
        frame: &crate::telemetry::ActivityFrameEvidence<'_>,
    ) -> Option<culprit_model::i18n::Message> {
        frame.index().by_key().values().find_map(|row| match row.session_context.as_deref()?.native.as_deref()? {
            crate::telemetry::SessionNativeContext::Mssql(native) => native.idle_connection_limitation(),
            _ => None,
        })
    }

    fn census_participant_databases<'a>(
        &self,
        row: &'a crate::telemetry::ActivityObservation,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        let Some(crate::telemetry::SessionNativeContext::Mssql(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        else {
            return (None, None, None);
        };
        native.census_databases()
    }

    fn append_session_census_fields(
        &self,
        row: &crate::telemetry::ActivityObservation,
        fields: &mut Vec<culprit_protocol::reports::session_census_report::SessionCensusField>,
    ) {
        if let Some(crate::telemetry::SessionNativeContext::Mssql(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        {
            native.append_census_fields(fields);
        }
    }

    fn explain_session_client_groups(
        &self,
        frame: &crate::telemetry::ActivityFrameEvidence<'_>,
    ) -> culprit_model::Result<culprit_checks::views::session_census::ClientReports> {
        use culprit_checks::views::session_census::client_groups::{
            self, ClientObservation, RecentPolicy, SessionTimes,
        };
        use culprit_mssql::activity::session_context::census::recent::{
            COMPLETION_WINDOW_MS, REPORTED_LABEL_POLICY, RecentSession,
        };
        client_groups::explain(
            frame,
            |row| {
                let context = row.session_context.as_deref()?;
                let crate::telemetry::SessionNativeContext::Mssql(native) = context.native.as_deref()? else {
                    return None;
                };
                let client = row.client.as_ref();
                Some(ClientObservation {
                    facts: crate::analysis::views::session_census::build_session_facts(
                        row,
                        context,
                        native.client_database()?,
                        SessionTimes::OffsetFree {
                            login: &native.times.login_without_offset,
                            last_end: native.times.last_request_end_without_offset.as_deref(),
                        },
                        native.elapsed_ms.as_deref(),
                    ),
                    recent: Some(native.recent_session(
                        context.last_request_end_age_ms.as_deref(),
                        client,
                        &row.session_counters,
                    )),
                })
            },
            Some(RecentPolicy {
                window_ms: COMPLETION_WINDOW_MS,
                reported_label_policy: REPORTED_LABEL_POLICY,
                combine: RecentSession::combine,
                disposition: RecentSession::disposition,
                append_fields: |fields, sessions| RecentSession::append_group_fields(fields, sessions.iter().copied()),
            }),
        )
    }
}

impl super::NativeSettings for Mssql {
    fn project(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        format.mssql_format().and_then(|_| culprit_mssql::catalog::settings::project_observation(observation))
    }

    fn product_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        version: &str,
    ) -> Option<(&'static str, String)> {
        Some((culprit_mssql_portable::PRIMARY_PRODUCT.id, format.mssql_format()?.normalize_version(version)?))
    }

    fn product_label(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        product: &culprit_model::products::ProductDescriptor,
        version: &str,
    ) -> String {
        format
            .mssql_format()
            .and_then(|local| local.deployment()?.hosted_product())
            .map_or_else(|| format!("{} {version}", product.label), str::to_owned)
    }

    fn uses_execution_partition(&self) -> bool {
        true
    }

    fn claims_source(&self, source: &str) -> bool {
        source == culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE
    }

    fn permits_source(&self, source: &str, subject: &culprit_protocol::CollectionSubject) -> bool {
        culprit_mssql::resources::pool::settings::permits_pool_source(source, subject)
    }

    fn accepts(
        &self,
        source: &crate::telemetry::CollectionDescription,
        row: &culprit_protocol::settings::SettingObservation,
    ) -> bool {
        source.mssql_accepts_setting(row)
    }
}
