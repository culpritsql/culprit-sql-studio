//! Assemble concrete sections in admitted evidence order, before checks read the snapshot.

use crate::{EngineAccess, OperationalReports, SnapshotDraft as Snapshot};
use culprit_check_kit::preparation::{PreparationStep, prepare};
use culprit_model::{EngineId, EngineOwners};

pub(super) struct ReportPreparation<'a> {
    pub(super) snapshot: &'a mut Snapshot,
    pub(super) engine: EngineId,
    access: EngineAccess,
    pub(super) reports: OperationalReports,
}

impl ReportPreparation<'_> {
    fn accepts<R: EngineOwners<EngineId>>(&self) -> bool {
        R::FIXED_OWNER.is_none_or(|owner| owner == self.engine)
    }

    pub(super) fn project<R: EngineOwners<EngineId>>(
        &mut self,
        field: impl FnOnce(&mut OperationalReports) -> &mut R,
        interpret: impl FnOnce(&mut Snapshot, EngineAccess) -> R,
    ) {
        if self.accepts::<R>() {
            *field(&mut self.reports) = interpret(self.snapshot, self.access);
        }
    }

    fn native_failures(&mut self) {
        self.project(
            |reports| &mut reports.native_failures,
            |snapshot, _access| super::explained_native_failures(snapshot),
        );
    }

    fn source_acquisitions(&mut self) {
        self.project(
            |reports| &mut reports.source_acquisitions,
            |snapshot, _access| crate::analysis::source_overhead::explain_snapshot(snapshot),
        );
    }

    fn provider_acquisition(&mut self) {
        self.project(
            |reports| &mut reports.provider_acquisition,
            |snapshot, _access| crate::analysis::provider_acquisition::explain_snapshot(snapshot),
        );
    }

    fn counter_ratios(&mut self) {
        self.project(
            |reports| &mut reports.counter_ratios,
            |snapshot, _access| super::counter_ratios::explain(snapshot),
        );
    }

    fn wait_counters(&mut self) {
        self.project(|reports| &mut reports.wait_counters, |snapshot, _access| super::wait_counters::explain(snapshot));
    }

    fn maintenance_progress(&mut self) {
        self.project(
            |reports| &mut reports.maintenance_progress,
            |snapshot, _access| super::maintenance_progress::explain(snapshot),
        );
    }

    fn replication(&mut self) {
        self.project(|reports| &mut reports.replication, |snapshot, _access| super::replication::explain(snapshot));
    }

    fn connection_outcomes(&mut self) {
        self.project(
            |reports| &mut reports.connection_outcomes,
            |snapshot, _access| super::connection_outcomes::explain(snapshot),
        );
    }

    fn configured_log_rates(&mut self) {
        self.project(
            |reports| &mut reports.configured_log_rates,
            |snapshot, _access| super::configured_log_rates::explain(snapshot),
        );
    }

    fn jobs(&mut self) {
        if self.accepts::<Option<Box<crate::JobsReport>>>() {
            let (report, section) = super::jobs::explain(self.snapshot, self.access);
            self.reports.jobs = report;
            self.reports.job_section = section;
        }
    }

    fn statement_work(&mut self) {
        self.project(
            |reports| &mut reports.statement_work,
            |snapshot, access| super::statement_work::explain(snapshot, access),
        );
    }
}

fn common_steps<'a>() -> [PreparationStep<fn(&mut ReportPreparation<'a>)>; 11] {
    [
        PreparationStep::new(2, ReportPreparation::native_failures),
        PreparationStep::new(9, ReportPreparation::source_acquisitions),
        PreparationStep::new(10, ReportPreparation::provider_acquisition),
        PreparationStep::new(12, ReportPreparation::counter_ratios),
        PreparationStep::new(13, ReportPreparation::wait_counters),
        PreparationStep::new(14, ReportPreparation::maintenance_progress),
        PreparationStep::new(15, ReportPreparation::replication),
        PreparationStep::new(16, ReportPreparation::connection_outcomes),
        PreparationStep::new(17, ReportPreparation::configured_log_rates),
        PreparationStep::new(34, ReportPreparation::jobs),
        PreparationStep::new(35, ReportPreparation::statement_work),
    ]
}

pub(super) fn explain(snapshot: &mut Snapshot, access: EngineAccess) -> OperationalReports {
    let engine = snapshot.server.engine.clone();
    let mut preparation = ReportPreparation { snapshot, engine, access, reports: OperationalReports::default() };
    prepare(
        &mut preparation,
        common_steps()
            .into_iter()
            .chain(culprit_mssql::operational_sections::steps::<ReportPreparation<'_>>())
            .chain(culprit_mysql_knowledge::operational_sections::steps::<ReportPreparation<'_>>()),
    );
    preparation.reports
}

#[cfg(test)]
mod tests {
    use super::super::mssql::{database_properties, instance_resources, memory_clerks, performance_counters};
    use super::*;
    use crate::{SourceOutcome, SourceState, source_id, telemetry};
    use culprit_model::EngineId;

    fn snapshot_with_placeholders(engine: EngineId) -> Snapshot {
        let mut snapshot = crate::analysis::waits::snapshot_with(engine);
        snapshot.sources.extend(
            [
                telemetry::INSTANCE_RESOURCES_SOURCE,
                source_id::PERFORMANCE_COUNTERS,
                source_id::MEMORY_CLERKS,
                telemetry::DATABASE_PROPERTIES_SOURCE,
                source_id::SUSPECT_PAGES,
            ]
            .into_iter()
            .map(|source| SourceOutcome {
                source: source.into(),
                state: SourceState::Unavailable,
                reason: None,
            }),
        );
        snapshot
    }

    #[test]
    fn foreign_source_placeholders_do_not_compose_owned_reports() {
        let full = culprit_portable_roster::builtin_roster();
        let owner = full.require(&crate::engine_ids::POSTGRES).unwrap();
        let narrow = culprit_portable_roster::builtin_subset(&[owner.id()]).unwrap();
        let snapshot = snapshot_with_placeholders(crate::engine_ids::POSTGRES);
        for roster in [&full, &narrow] {
            let owner = roster.require(&crate::engine_ids::POSTGRES).unwrap();
            let report = super::super::Pipeline::builtin().run_admitted(snapshot.clone(), roster, owner).unwrap();
            let reports = report.operational;
            assert!(reports.instance_resources.is_none());
            assert!(reports.performance_counters.is_empty());
            assert!(reports.memory_clerks.is_none());
            assert!(reports.database_properties.is_none());
            assert!(reports.section(crate::reports::suspect_pages::SECTION_ID).is_none());
        }
    }

    #[test]
    fn independent_replication_originals_use_their_own_owner() {
        use telemetry::RecordedOperationalRead;

        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES);
        crate::facts::mysql::set_galera(
            &mut snapshot,
            vec![RecordedOperationalRead::Unavailable { reason: crate::message!("view.galera.sharing_withheld") }],
        );
        crate::facts::mysql::set_group_replication(
            &mut snapshot,
            vec![RecordedOperationalRead::Unavailable {
                reason: crate::message!("view.group_replication.sharing_withheld"),
            }],
        );
        let both =
            culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES, crate::engine_ids::MYSQL]).unwrap();
        let pipeline = super::super::Pipeline::builtin();
        let report = pipeline
            .run_admitted(snapshot.clone(), &both, both.require(&crate::engine_ids::POSTGRES).unwrap())
            .unwrap();
        assert_eq!(report.galera.as_ref().unwrap()[0].sources[0].state, SourceState::Unavailable);
        assert_eq!(report.group_replication.as_ref().unwrap()[0].sources[0].state, SourceState::Unavailable);

        let narrow = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let error = pipeline
            .run_admitted(snapshot, &narrow, narrow.require(&crate::engine_ids::POSTGRES).unwrap())
            .unwrap_err();
        let excluded = narrow.require(&crate::engine_ids::MYSQL).unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(excluded).unwrap());
    }

    #[test]
    fn owned_source_placeholders_keep_their_unavailable_reports_byte_for_byte() {
        let full = culprit_portable_roster::builtin_roster();
        let owner = full.require(&crate::engine_ids::MSSQL).unwrap();
        let narrow = culprit_portable_roster::builtin_subset(&[owner.id()]).unwrap();
        let engine = owner.id();
        let snapshot = snapshot_with_placeholders(engine.clone());
        let mut raw = snapshot.clone();
        let access = crate::EngineAccess::admitted(owner);
        let unavailable = (
            instance_resources::explain(&mut raw).unwrap(),
            performance_counters::explain(&mut raw, access),
            memory_clerks::explain(&mut raw).unwrap(),
            database_properties::explain(&mut raw, access).unwrap(),
            crate::analysis::suspect_pages::explain_snapshot(&raw).unwrap().unwrap(),
        );
        assert_eq!(unavailable.0.source_state, SourceState::Unavailable);
        assert_eq!(unavailable.1.len(), 1);
        assert_eq!(unavailable.1[0].source_state, Some(SourceState::Unavailable));
        assert_eq!(unavailable.2.source_state, Some(SourceState::Unavailable));
        assert_eq!(unavailable.3.source_state, Some(SourceState::Unavailable));
        assert_eq!(unavailable.4.header.status, culprit_model::SectionStatus::Unavailable);
        let expected = serde_json::to_vec(&unavailable).unwrap();
        for roster in [&full, &narrow] {
            let owner = roster.require(&engine).unwrap();
            let report = super::super::Pipeline::builtin().run_admitted(snapshot.clone(), roster, owner).unwrap();
            let reports = report.operational;
            let section = reports.section(crate::reports::suspect_pages::SECTION_ID).unwrap().clone();
            let actual = (
                reports.instance_resources.unwrap(),
                reports.performance_counters,
                reports.memory_clerks.unwrap(),
                reports.database_properties.unwrap(),
                section,
            );
            assert_eq!(serde_json::to_vec(&actual).unwrap(), expected);
        }
    }
}
