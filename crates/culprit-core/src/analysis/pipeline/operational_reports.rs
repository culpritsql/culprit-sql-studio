//! Assemble concrete sections in admitted evidence order, before checks read the snapshot.

use crate::{ReportSection, SectionSet, SharedDetail, SnapshotDraft as Snapshot};
use culprit_check_kit::preparation::{PreparationStep, prepare};
use culprit_model::engine_access::EngineAccess;
use culprit_model::{EngineId, EngineOwners};
use culprit_model::{Result, SectionProvenance};

pub(super) struct ReportPreparation<'a> {
    pub(super) snapshot: &'a mut Snapshot,
    pub(super) engine: EngineId,
    access: EngineAccess,
    origin: SectionProvenance,
    sections: Vec<Result<ReportSection>>,
}

impl ReportPreparation<'_> {
    fn accepts<R: EngineOwners<EngineId>>(&self) -> bool {
        R::FIXED_OWNER.is_none_or(|owner| owner == self.engine)
    }

    pub(super) fn project<R: EngineOwners<EngineId>>(
        &mut self,
        interpret: impl FnOnce(&mut Snapshot, EngineAccess) -> R,
        bind: impl FnOnce(R, SectionProvenance) -> Option<Result<ReportSection>>,
    ) {
        if self.accepts::<R>() {
            let value = interpret(self.snapshot, self.access);
            self.sections.extend(bind(value, self.origin.clone()));
        }
    }

    pub(super) fn generic(&mut self, section: culprit_model::GenericSection) {
        self.sections.push(Ok(ReportSection::Generic(Box::new(section))));
    }

    /// The original owns its engine independently of the current scan.
    pub(super) fn retained(&mut self, detail: crate::NativeDetail) {
        self.sections.push(detail.bind(self.origin.clone()));
    }

    fn native_failures(&mut self) {
        self.project(
            |snapshot, _access| super::explained_native_failures(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::NativeFailures(Box::new(value)).bind(origin)),
        );
    }

    fn source_acquisitions(&mut self) {
        self.project(
            |snapshot, _access| crate::analysis::source_overhead::explain_snapshot(snapshot),
            |values, origin| (!values.is_empty()).then(|| SharedDetail::SourceAcquisitions(values).bind(origin)),
        );
    }

    fn provider_acquisition(&mut self) {
        self.project(
            |snapshot, _access| crate::analysis::provider_acquisition::explain_snapshot(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::ProviderAcquisition(value).bind(origin)),
        );
    }

    fn counter_ratios(&mut self) {
        self.project(
            |snapshot, _access| super::counter_ratios::explain(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::CounterRatios(value).bind(origin)),
        );
    }

    fn wait_counters(&mut self) {
        self.project(
            |snapshot, _access| super::wait_counters::explain(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::WaitCounters(value).bind(origin)),
        );
    }

    fn maintenance_progress(&mut self) {
        self.project(
            |snapshot, _access| super::maintenance_progress::explain(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::MaintenanceProgress(Box::new(value)).bind(origin)),
        );
    }

    fn replication(&mut self) {
        self.project(
            |snapshot, _access| super::replication::explain(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::Replication(value).bind(origin)),
        );
    }

    fn connection_outcomes(&mut self) {
        self.project(
            |snapshot, _access| super::connection_outcomes::explain(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::ConnectionOutcomes(value).bind(origin)),
        );
    }

    fn configured_log_rates(&mut self) {
        self.project(
            |snapshot, _access| super::configured_log_rates::explain(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::ConfiguredLogRates(value).bind(origin)),
        );
    }

    fn statement_work(&mut self) {
        self.project(super::statement_work::explain, |reports, origin| {
            reports.map(|value| SharedDetail::StatementWork(value).bind(origin))
        });
    }
}

fn common_steps<'a>() -> [PreparationStep<fn(&mut ReportPreparation<'a>)>; 10] {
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
        PreparationStep::new(35, ReportPreparation::statement_work),
    ]
}

pub(super) fn explain(snapshot: &mut Snapshot, access: EngineAccess) -> Result<SectionSet> {
    let engine = snapshot.server.engine.clone();
    let origin = snapshot.section_origin()?;
    let mut preparation = ReportPreparation { snapshot, engine, access, origin, sections: Vec::new() };
    prepare(
        &mut preparation,
        common_steps()
            .into_iter()
            .chain(culprit_mssql::operational_sections::steps::<ReportPreparation<'_>>())
            .chain(culprit_mysql_knowledge::operational_sections::steps::<ReportPreparation<'_>>()),
    );
    SectionSet::collect(preparation.sections)
}

#[cfg(test)]
mod tests {
    use super::super::mssql::{database_properties, instance_resources, memory_clerks, performance_counters};
    use super::Snapshot;
    use crate::{source_id, telemetry};
    use culprit_model::EngineId;
    use culprit_model::coverage::{SourceOutcome, SourceState};

    fn snapshot_with_placeholders(engine: EngineId) -> Snapshot {
        let mut snapshot = crate::analysis::waits::snapshot_with(engine);
        snapshot.sources.extend(
            [
                culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE,
                source_id::PERFORMANCE_COUNTERS,
                source_id::MEMORY_CLERKS,
                culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
                source_id::SUSPECT_PAGES,
            ]
            .into_iter()
            .map(|source| SourceOutcome {
                source: culprit_model::SourceId::parse(source).unwrap(),
                state: SourceState::Unavailable,
                reason: None,
            }),
        );
        snapshot
    }

    #[test]
    fn foreign_source_placeholders_do_not_compose_owned_reports() {
        let full = culprit_portable_roster::builtin_roster();
        let owner = full.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let narrow = culprit_portable_roster::builtin_subset(&[owner.id()]).unwrap();
        let snapshot = snapshot_with_placeholders(culprit_portable_roster::engine_ids::POSTGRES);
        for roster in [&full, &narrow] {
            let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
            let report = super::super::Pipeline::builtin().run_admitted(snapshot.clone(), roster, owner).unwrap();
            let reports = report.sections;
            assert!(reports.instance_resources().is_none());
            assert!(reports.performance_counters().unwrap_or_default().is_empty());
            assert!(reports.memory_clerks().is_none());
            assert!(reports.database_properties().is_none());
            assert!(reports.section(culprit_mssql::suspect_pages::SOURCE).is_none());
        }
    }

    #[test]
    fn independent_replication_originals_use_their_own_owner() {
        use telemetry::RecordedOperationalRead;

        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        crate::facts::mysql::GALERA.replace_for_test(
            &mut snapshot,
            vec![RecordedOperationalRead::Unavailable {
                reason: culprit_model::message!("view.galera.sharing_withheld"),
            }],
        );
        crate::facts::mysql::GROUP_REPLICATION.replace_for_test(
            &mut snapshot,
            vec![RecordedOperationalRead::Unavailable {
                reason: culprit_model::message!("view.group_replication.sharing_withheld"),
            }],
        );
        let both = culprit_portable_roster::builtin_subset(&[
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::MYSQL,
        ])
        .unwrap();
        let pipeline = super::super::Pipeline::builtin();
        let report = pipeline
            .run_admitted(
                snapshot.clone(),
                &both,
                both.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
            )
            .unwrap();
        assert_eq!(report.sections.galera().unwrap()[0].sources[0].state, SourceState::Unavailable);
        assert_eq!(report.sections.group_replication().unwrap()[0].sources[0].state, SourceState::Unavailable);

        let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let error = pipeline
            .run_admitted(snapshot, &narrow, narrow.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap())
            .unwrap_err();
        let excluded = narrow.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(excluded).unwrap());
    }

    #[test]
    fn saved_sections_bind_identity_coverage_and_cardinality_before_admission() {
        let roster = &culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let snapshot = snapshot_with_placeholders(owner.id());
        let report = super::super::Pipeline::builtin().run_admitted(snapshot, roster, owner).unwrap();
        let wire = serde_json::to_value(report).unwrap();
        let decode = |value| serde_json::from_value::<crate::Report>(value).unwrap();
        crate::ResolvedReport::resolve(&decode(wire.clone()), roster).unwrap();
        let sections = wire["sections"].as_array().unwrap();
        let index = sections.iter().position(|s| s["header"]["id"] == "instance_resources").unwrap();
        assert_eq!(sections[index]["header"]["status"], "unavailable");
        assert!(sections[index]["header"]["observed_rows"].is_null());
        for (field, invalid) in [
            ("/header/id", serde_json::json!("storage")),
            ("/header/status", serde_json::json!("collected")),
            ("/header/observed_rows", serde_json::json!(0)),
            ("/header/provenance/scan_id", serde_json::json!("another scan")),
            ("/header/sources", serde_json::json!([])),
        ] {
            let mut altered = wire.clone();
            *altered["sections"][index].pointer_mut(field).unwrap() = invalid;
            assert!(crate::ResolvedReport::resolve(&decode(altered), roster).is_err(), "{field}");
        }
        let mut duplicate = wire.clone();
        duplicate["sections"].as_array_mut().unwrap().push(sections[index].clone());
        assert!(crate::ResolvedReport::resolve(&decode(duplicate), roster).is_err());
        let mut missing = wire.clone();
        missing.as_object_mut().unwrap().remove("sections");
        assert!(serde_json::from_value::<crate::Report>(missing).is_err());
        let mut unknown = wire;
        unknown["sections"][index]["detail"]["kind"] = serde_json::json!("unknown-native-detail");
        assert!(serde_json::from_value::<crate::Report>(unknown).is_err());
    }

    #[test]
    fn owned_source_placeholders_keep_their_unavailable_reports_byte_for_byte() {
        let full = culprit_portable_roster::builtin_roster();
        let owner = full.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let narrow = culprit_portable_roster::builtin_subset(&[owner.id()]).unwrap();
        let engine = owner.id();
        let snapshot = snapshot_with_placeholders(engine.clone());
        let mut raw = snapshot.clone();
        let access = culprit_model::engine_access::EngineAccess::admitted(owner);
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
            let reports = report.sections;
            let section = reports.section(culprit_mssql::suspect_pages::SOURCE).unwrap().clone();
            let actual = (
                reports.instance_resources().unwrap(),
                reports.performance_counters().unwrap_or_default(),
                reports.memory_clerks().unwrap(),
                reports.database_properties().unwrap(),
                section,
            );
            assert_eq!(serde_json::to_vec(&actual).unwrap(), expected);
        }
    }
}
