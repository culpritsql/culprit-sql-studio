//! Scan inputs, checks and evidence for the native analysis pipeline.

use super::Mssql;
use crate::engines::{
    NativeCheckEvidence, NativeChecks, NativeCleanup, NativeCommitPipeline, NativePressure, NativeScan, NativeSections,
    OperationalDashboard,
};
use culprit_model::key;
use culprit_mssql_portable::capture::LabelledSection;

impl NativeScan for Mssql {
    fn sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources {
        &culprit_mssql::sources::SCAN_SOURCES
    }

    fn has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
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
                let answers = |source: &str| self.opt_in_sources(SharedResources).contains(&source);
                snapshot
                    .pressure
                    .as_ref()
                    .and_then(|pressure| pressure.native.instance_resources.as_deref())
                    .is_some_and(|read| answers(&read.source.source) && read.is_valid())
                    || mssql::saved_section(snapshot, LabelledSection::MemoryClerks).is_some_and(|read| {
                        read.description.target.engine() == snapshot.server.engine
                            && crate::analysis::labelled::captured_coverage(LabelledSection::MemoryClerks, read)
                                .is_ok_and(|coverage| answers(&coverage.source))
                    })
            }
            SessionMemory => false,
        }
    }
}

impl culprit_check_kit::evidence::requirements::EvidenceContribution<crate::SnapshotDraft> for Mssql {
    fn policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_mssql::analysis_policy::EVIDENCE_POLICY
    }
}

impl NativeCheckEvidence for Mssql {
    fn check_contributions(
        &self,
        source: crate::ResolvedSnapshot<'_>,
        origin: culprit_model::SectionProvenance,
    ) -> culprit_model::error::Result<Option<culprit_check_kit::Contributions>> {
        let snapshot = source.wire();
        let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
        let config_cases = crate::analysis::checks::mssql::query_store::query_store_contribution(snapshot, access)?;
        let automatic_plan_correction = snapshot
            .mssql()
            .and_then(|facts| facts.tuning.as_ref())
            .and_then(|advice| advice.automatic_plan_correction())
            .map(|enabled| culprit_check_kit::Contributed::new(origin, enabled));
        Ok(Some(culprit_check_kit::Contributions { config_cases, automatic_plan_correction, ..Default::default() }))
    }

    fn refinement_inputs(&self, snapshot: &crate::SnapshotDraft) -> culprit_checks::refine::RefinementInputs {
        culprit_checks::refine::RefinementInputs {
            matched_tuning_population: crate::analysis::tuning::plan_workload(snapshot).is_some(),
            ..Default::default()
        }
    }
}

impl NativeChecks for Mssql {
    fn configuration<'s>(
        &self,
        source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        source.access().require_owner(culprit_mssql::ID)?;
        Ok(Some(Box::new(culprit_mssql::config_check::MssqlConfigDiagnosis)))
    }

    fn query_family_companion<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        base: &'a culprit_model::SnapshotBase,
    ) -> Option<Box<dyn culprit_check_kit::Check + 'a>> {
        source.wire().mssql().and_then(|facts| facts.plan_cache.as_ref()).map(|cache| {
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

    fn plan_warnings(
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
}

impl NativeCommitPipeline for Mssql {
    fn log_increases<'a>(
        &self,
        context: &culprit_protocol::NativeReadContext,
        observed_at: &str,
    ) -> Option<Box<dyn crate::CommitLogIncreases<'a> + 'a>> {
        crate::analysis::views::mssql::commit_increases::new_collector(context, observed_at)
    }
}

impl NativeCleanup for Mssql {
    fn explain_snapshot(
        &self,
        snapshot: &mut crate::SnapshotDraft,
    ) -> Option<culprit_model::cleanup_report::CleanupReport> {
        crate::analysis::pipeline::mssql::cleanup::explain(snapshot)
    }

    fn verify_capture(
        &self,
        source: &crate::telemetry::CollectionDescription,
        native: &crate::telemetry::StateSnapshotDescription,
        rows: &mut dyn Iterator<Item = &crate::Observation>,
    ) -> culprit_model::Result<()> {
        if native.dataset == crate::telemetry::SnapshotDataset::Cleanup
            && source.partition == culprit_protocol::SourcePartition::Target
        {
            let error = culprit_model::error_detail::DeliveryProblem::Integrity.error();
            return Err(culprit_model::locate_error!(error, "mssql.cleanup.partition"));
        }
        source.retained_cleanup(rows).map(|_| ())
    }

    fn explains_source(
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
}

impl NativePressure for Mssql {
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

    fn waiting_for_a_worker(&self, row: &crate::Observation) -> Option<culprit_check_kit::incident_limit::Extent> {
        row.mssql_waiting_for_a_worker()
    }
}

impl NativeSections for Mssql {
    fn generic_sections(&self) -> &'static [&'static culprit_check_kit::sections::GenericDecl] {
        culprit_mssql::labelled::declarations()
    }

    fn operational_dashboard(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> culprit_checks::views::dashboard::health::OperationalTiles {
        let mut tiles = input.readings.replica_lag(
            &input.findings,
            Some(culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id),
            culprit_model::reports::dashboard::TileStatus::Good,
            key!("view.dashboard.replication.none_mssql"),
        );
        tiles.connection_source = Some(culprit_mssql::read_sources::resources::LOGINS.id);
        tiles.statistics_warning = culprit_mssql::query_store::settings::storage_warning(input.readings.settings);
        tiles
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_mssql::agent_jobs::JOBS_SECTION)
    }
}
