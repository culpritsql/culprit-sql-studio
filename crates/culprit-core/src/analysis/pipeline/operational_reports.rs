//! Assemble concrete sections in admitted evidence order, before checks read the snapshot.

use crate::facts::EngineFact;
use crate::{
    EngineReport, JobsReport, NativeDetail, ReportSection, ResolvedSnapshot, SectionSet, SharedDetail,
    SnapshotDraft as Snapshot,
};
use culprit_check_kit::own_reports::{ReportContext, ReportRun};
use culprit_check_kit::preparation::{PreparationSlot, PreparationStep, ordered};
use culprit_check_kit::sections::GenericDecl;
use culprit_model::engine_access::EngineAccess;
use culprit_model::{
    Engine, EngineId, EngineOwners, EngineRefusal, GenericSection, JobEntryRow, JobsSection, Result, Roster,
    SectionProvenance,
};
use std::sync::{Arc, LazyLock};

pub(super) struct ReportPreparation<'a> {
    pub(super) snapshot: &'a mut Snapshot,
    pub(super) engine: EngineId,
    access: EngineAccess,
    origin: SectionProvenance,
    sections: Vec<Result<ReportSection>>,
}

pub(super) trait Contribution {
    fn section(self, origin: SectionProvenance) -> Result<ReportSection>;
}

impl Contribution for SharedDetail {
    fn section(self, origin: SectionProvenance) -> Result<ReportSection> {
        self.bind(origin)
    }
}

impl Contribution for NativeDetail {
    fn section(self, origin: SectionProvenance) -> Result<ReportSection> {
        self.bind(origin)
    }
}

impl ReportPreparation<'_> {
    pub(super) fn project<R: EngineOwners<EngineId>, Body: From<R>, D: Contribution>(
        &mut self,
        interpret: impl FnOnce(&mut Snapshot, EngineAccess) -> Option<R>,
        detail: fn(Body) -> D,
    ) {
        if R::FIXED_OWNER.is_none_or(|owner| owner == self.engine)
            && let Some(value) = interpret(self.snapshot, self.access)
        {
            self.sections.push(detail(value.into()).section(self.origin.clone()));
        }
    }

    /// A report that only this engine has. The engine computes it from its own facts, and the result is written here.
    fn own(&mut self, explain: &ReportRun<EngineFact, EngineReport>) {
        let snapshot = &*self.snapshot;
        let context = ReportContext {
            server: &snapshot.server,
            identity: snapshot.identity.as_ref(),
            taken_at: &snapshot.taken_at,
            sources: &snapshot.sources,
        };
        let facts: Vec<_> = snapshot.observations.iter().filter_map(|row| row.body.engine_fact()).collect();
        match explain(&context, &facts) {
            Some(Ok(report)) => self.sections.push(report.bind(self.origin.clone())),
            Some(Err(refused)) => self.snapshot.record_unavailable_evidence(&refused.source, refused.reason),
            None => {}
        }
    }

    /// The interpreter returned a list of independent reports with no observation for an empty list.
    pub(super) fn group<R: EngineOwners<EngineId>, D: Contribution>(
        &mut self,
        interpret: impl FnOnce(&mut Snapshot, EngineAccess) -> Vec<R>,
        detail: fn(Vec<R>) -> D,
    ) {
        self.project(
            |snapshot, access| {
                let items = interpret(snapshot, access);
                (!items.is_empty()).then_some(items)
            },
            detail,
        );
    }

    /// A section of labels and values. When its read doesn't hold up, or left only a source outcome, it says that.
    pub(super) fn labelled(
        &mut self,
        declared: &GenericDecl,
        explain: impl FnOnce(&Snapshot) -> Result<Option<GenericSection>>,
    ) {
        if !crate::engines::owns_generic_section(crate::own_policies(&self.engine), declared.id) {
            return;
        }
        let explained =
            super::admit_explanation(self.snapshot, declared.source.into(), declared.invalid(), explain(self.snapshot));
        let section = explained.flatten().or_else(|| {
            let outcome = self.snapshot.sources.iter().find(|outcome| outcome.source == declared.source)?;
            Some(declared.without_read(self.origin.clone(), outcome))
        });
        self.sections.extend(section.map(|mut section| {
            section.header.provenance = self.origin.clone();
            Ok(ReportSection::Generic(Box::new(section)))
        }));
    }
}

pub(super) type Contribute = Arc<dyn Fn(&mut ReportPreparation<'_>) + Send + Sync>;
pub(super) type Step = PreparationStep<fn(&mut ReportPreparation<'_>)>;

const SHARED: &[Step] = &[
    PreparationSlot::new(2).bind(|report| {
        report.project(|snapshot, _| super::explained_native_failures(snapshot), SharedDetail::NativeFailures)
    }),
    PreparationSlot::new(9).bind(|report| {
        report.group(
            |snapshot, _| crate::analysis::source_overhead::explain_snapshot(snapshot),
            SharedDetail::SourceAcquisitions,
        )
    }),
    PreparationSlot::new(10).bind(|report| {
        report.project(
            |snapshot, _| crate::analysis::provider_acquisition::explain_snapshot(snapshot),
            SharedDetail::ProviderAcquisition,
        )
    }),
    PreparationSlot::new(13).bind(|report| {
        report.project(|snapshot, _| super::wait_counters::explain(snapshot), SharedDetail::WaitCounters)
    }),
    PreparationSlot::new(14).bind(|report| {
        report.project(|snapshot, _| super::maintenance_progress::explain(snapshot), SharedDetail::MaintenanceProgress)
    }),
    PreparationSlot::new(15)
        .bind(|report| report.project(|snapshot, _| super::replication::explain(snapshot), SharedDetail::Replication)),
    PreparationSlot::new(16).bind(|report| {
        report.project(|snapshot, _| super::connection_outcomes::explain(snapshot), SharedDetail::ConnectionOutcomes)
    }),
    PreparationSlot::new(35).bind(|report| report.project(super::statement_work::explain, SharedDetail::StatementWork)),
    PreparationSlot::new(40).bind(|report| {
        report.project(
            |snapshot, access| crate::native_spec(access.resolved()).cleanup().explain_snapshot(snapshot),
            SharedDetail::Cleanup,
        )
    }),
];

static STEPS: LazyLock<Vec<PreparationStep<Contribute>>> = LazyLock::new(|| {
    SHARED
        .iter()
        .chain(super::mssql::operational_sections::STEPS)
        .chain(super::mysql::operational_sections::STEPS)
        .map(|step| step.map(|run| Arc::new(run) as Contribute))
        .chain(super::mssql::operational_sections::LABELLED.iter().cloned())
        .collect()
});

/// The shared sections and the engine's own ones, each in the place that its owner chose.
fn steps(engine: &EngineId) -> std::result::Result<Vec<Contribute>, EngineRefusal> {
    let own = EngineReport::scanned(engine).into_iter().map(|step| {
        step.map(|explain| Arc::new(move |report: &mut ReportPreparation<'_>| report.own(&explain)) as Contribute)
    });
    ordered(STEPS.iter().cloned().chain(own))
}

pub(super) fn explain(snapshot: &mut Snapshot, access: EngineAccess) -> Result<SectionSet> {
    let engine = snapshot.server.engine.clone();
    let steps = steps(&engine)?;
    let origin = snapshot.section_origin()?;
    let mut preparation = ReportPreparation { snapshot, engine, access, origin, sections: Vec::new() };
    for step in steps {
        step(&mut preparation);
    }
    SectionSet::collect(preparation.sections)
}

/// The history of the jobs, and then their rows.
pub(super) fn add_jobs(
    sections: &mut SectionSet,
    snapshot: &Snapshot,
    history: Option<JobsReport>,
    rows: Option<JobsSection<JobEntryRow>>,
) -> Result<()> {
    if let Some(history) = history {
        sections.insert(SharedDetail::JobHistory(Box::new(history)).bind(snapshot.section_origin()?)?)?;
    }
    if let Some(rows) = rows {
        sections.insert(ReportSection::Jobs(Box::new(rows)))?;
    }
    Ok(())
}

/// The sections of a shared report. They are read from the shared snapshot, so what is hidden there is hidden here too.
/// A section that an extension supplied isn't in a snapshot, and the caller adds it.
pub fn shared_sections(shared: &mut Snapshot, owner: Engine, roster: &Roster) -> Result<SectionSet> {
    let access = EngineAccess::admitted(owner);
    let mut sections = explain(shared, access)?;
    let history = super::jobs::explain(shared, access, roster)?;
    let rows =
        crate::analysis::jobs::project_snapshot(ResolvedSnapshot::open(shared, roster, owner)?, history.as_ref())?;
    add_jobs(&mut sections, shared, history, rows)?;
    Ok(sections)
}

#[cfg(test)]
mod tests {
    use super::super::mssql::{database_properties, instance_resources, performance_counters};
    use super::Snapshot;
    use crate::analysis::labelled::explain_scan;
    use crate::telemetry;
    use culprit_model::EngineId;
    use culprit_model::coverage::{SourceOutcome, SourceState};
    use culprit_mssql_portable::capture::LabelledSection;

    fn snapshot_with_placeholders(engine: EngineId) -> Snapshot {
        let mut snapshot = crate::analysis::waits::snapshot_with(engine);
        snapshot.sources.extend(
            [
                culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE,
                culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
                culprit_mssql::read_sources::resources::MEMORY_CLERKS.id,
                culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
                culprit_mssql::suspect_pages::SOURCE,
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
            assert!(reports.section("memory_clerks").is_none());
            assert!(reports.database_properties().is_none());
            assert!(reports.section(culprit_mssql::suspect_pages::SOURCE).is_none());
        }
    }

    #[test]
    fn independent_replication_originals_require_the_same_engine_as_the_scan() {
        use crate::facts::MysqlFact;
        use culprit_model::MeasurementScope;
        use culprit_mysql_knowledge::{
            group_replication::MYSQL_GROUP_REPLICATION_SOURCE, own_reports::MysqlReport, reads::sources::CLUSTER_HEALTH,
        };
        use culprit_portable_roster::engine_ids::{MYSQL, POSTGRES};
        use culprit_protocol::own_scan::ScanFacts;
        use telemetry::RecordedOperationalRead;

        let attach = |snapshot: &mut Snapshot| {
            let galera =
                RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.galera.invalid") };
            snapshot.add(CLUSTER_HEALTH.name, MeasurementScope::Server, MysqlFact::Galera(galera));
            let group = RecordedOperationalRead::Unavailable {
                reason: culprit_model::message!("view.group_replication.invalid"),
            };
            snapshot.add(MYSQL_GROUP_REPLICATION_SOURCE, MeasurementScope::Server, MysqlFact::GroupReplication(group));
        };
        let both = culprit_portable_roster::builtin_subset(&[POSTGRES, MYSQL]).unwrap();
        let pipeline = super::super::Pipeline::builtin();
        let mut snapshot = crate::analysis::waits::snapshot_with(MYSQL);
        attach(&mut snapshot);
        let report = pipeline.run_admitted(snapshot.clone(), &both, both.require(&MYSQL).unwrap()).unwrap();
        let [
            crate::EngineReport::Mysql(MysqlReport::GroupReplication(group)),
            crate::EngineReport::Mysql(MysqlReport::Galera(galera)),
        ] = report.sections.engine_reports().collect::<Vec<_>>()[..]
        else {
            panic!("both reports of MySQL, in the order that it chose")
        };
        assert_eq!(galera[0].sources[0].state, SourceState::Unavailable);
        assert_eq!(group[0].sources[0].state, SourceState::Unavailable);

        let narrow = culprit_portable_roster::builtin_subset(&[POSTGRES]).unwrap();
        assert_eq!(
            crate::ResolvedSnapshot::resolve(&snapshot, &narrow).err(),
            Some(narrow.resolve(&MYSQL).unwrap_err())
        );

        let mut foreign = crate::analysis::waits::snapshot_with(POSTGRES);
        attach(&mut foreign);
        assert!(foreign.checked_pair().is_err());
        assert!(pipeline.run_admitted(foreign, &both, both.require(&POSTGRES).unwrap()).is_err());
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
            explain_scan(LabelledSection::MemoryClerks, &raw).unwrap().unwrap(),
            database_properties::explain(&mut raw, access).unwrap(),
            explain_scan(LabelledSection::SuspectPages, &raw).unwrap().unwrap(),
        );
        assert_eq!(unavailable.0.source_state, SourceState::Unavailable);
        assert_eq!(unavailable.1.len(), 1);
        assert_eq!(unavailable.1[0].source_state, Some(SourceState::Unavailable));
        assert_eq!(unavailable.2.header.status, culprit_model::SectionStatus::Unavailable);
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
                reports.section("memory_clerks").unwrap(),
                reports.database_properties().unwrap(),
                section,
            );
            assert_eq!(serde_json::to_vec(&actual).unwrap(), expected);
        }
    }
}
