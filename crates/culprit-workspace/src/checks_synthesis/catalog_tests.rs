use super::*;
use crate::collected_evidence::{RetainedEvidenceFixture as Fixture, catalogs::CatalogContext};
use culprit_core::SnapshotDraft;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_model::Counter;
use culprit_model::{
    Capability, MeasurementScope,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    coverage::{SourcePart, StateSourceCoverage},
    derived_diagnosis::{
        DerivedCatalogTime, DerivedContextIssue, DerivedGuidance, DerivedInputRole, DerivedOutputCoverage,
    },
    error::ErrorCode,
    error_detail::DeliveryProblem,
    events::EventSource,
    finding::CheckInfo,
    identity::{DatabaseIdentity, NativeIdentity},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    time::{SourceContinuity, canonical_time},
};
#[cfg(test)]
use culprit_portable_roster::engine_ids;
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
#[cfg(feature = "collector")]
use culprit_protocol::{CollectionStatus, DiagnosticCaptureRef, TelemetryStream};
use culprit_protocol::{
    CollectionTarget, SourcePartition,
    derived_diagnosis::{DerivedChangeEvaluation, DerivedFindingScope},
};

use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use std::sync::atomic::{AtomicBool, Ordering};

mod fixture;
mod local_owner;
mod saved_state;
mod schema;
use fixture::*;

#[tokio::test]
async fn conflicting_same_id_findings_cannot_choose_or_pool_independent_population_verdicts() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_check_in(
        Arc::new(PopulationDependentFinding),
        culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
    );
    let policy = ChecksSynthesizer::new_in(
        Arc::new(pipeline),
        "conflicting-population-policy-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let result = policy.analyze_originals(&[&primary], "2020-01-01T12:02:00Z", &display(), vec![]);
    assert!(matches!(
        result.unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity))
    ));
}

struct PopulationDependentFinding;
impl Check for PopulationDependentFinding {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        Check::info_in(&super::test_support::CaptureFinding { many: false }, engines)
    }
    fn run_in(
        &self,
        snapshot: &SnapshotDraft,
        engine: culprit_model::engine_access::EngineAccess,
        plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        let mut findings = Check::run_in(&super::test_support::CaptureFinding { many: false }, snapshot, engine, plans);
        findings[0].summary = format!(
            "Independent native population: {:?}",
            snapshot.workload.as_ref().map(|workload| &workload.population)
        );
        findings
    }
}

struct CatalogLinkWitness {
    declare_table: bool,
}

impl Check for CatalogLinkWitness {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            category: culprit_model::finding::Category::Indexes,
            ..Check::info_in(&super::test_support::CaptureFinding { many: false }, engines)
        }
    }

    fn run_in(
        &self,
        snapshot: &SnapshotDraft,
        engine: culprit_model::engine_access::EngineAccess,
        plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        use culprit_model::finding::{CatalogObjectRef, Category, Subject, SubjectKind};
        let [table] = snapshot.tables.as_slice() else { return Vec::new() };
        let mut findings = Check::run_in(&super::test_support::CaptureFinding { many: false }, snapshot, engine, plans);
        let finding = &mut findings[0];
        finding.category = Category::Indexes;
        finding.subject = Subject { kind: SubjectKind::Table, name: format!("{}.{}", table.schema, table.name) };
        if self.declare_table {
            finding
                .facts
                .catalog_refs
                .push(CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() });
        }
        findings
    }
}

#[tokio::test]
async fn a_catalog_display_subject_cannot_supply_a_native_row_receipt() {
    let source = query().await;
    let anchor = source.verified_original().unwrap();
    let tables = table(&anchor, "2020-01-01T10:00:00Z", 301, false).await;
    let table_row = tables.verified_original().unwrap().reference(0).unwrap();
    for declare_table in [true, false] {
        let pipeline = culprit_core::analysis::Pipeline::builtin().with_check_in(
            Arc::new(CatalogLinkWitness { declare_table }),
            culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
        );
        let policy = ChecksSynthesizer::new_in(
            Arc::new(pipeline),
            "catalog-links-1",
            Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let result = policy.synthesize_captures(&tables, &[], "2020-01-01T12:02:00Z", &display()).unwrap();
        result.validate().unwrap();
        let row = result.findings.iter().find(|row| row.finding.check == "controlled-capture").unwrap();
        let expected = if declare_table { std::slice::from_ref(&table_row) } else { &[] };
        assert_eq!(row.inputs.as_slice(), expected, "declare_table={declare_table}");

        let mixed = policy.synthesize_captures(&source, &[&tables], "2020-01-01T12:02:00Z", &display()).unwrap();
        mixed.validate().unwrap();
        assert!(mixed.description.finding_evaluations.assessments.iter().any(|entry| entry.catalog_inputs == [1]));
        let companion = mixed.findings.iter().find(|row| row.finding.check == "controlled-capture").unwrap();
        assert_eq!(companion.inputs.as_slice(), expected, "companion declare_table={declare_table}");
    }
}

#[tokio::test]
async fn heap_and_large_value_findings_link_the_measured_table_even_with_dots_in_its_name() {
    let source = query().await;
    let anchor = source.verified_original().unwrap();
    let (description, mut rows) = table_rows(&anchor, "2020-01-01T10:00:00Z", false);
    let TelemetryRecord::Operational(point) = &mut rows[0] else { panic!("table point") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlTable(table),
    )) = &mut point.body
    else {
        panic!("SQL Server table")
    };
    table.schema = "owned.schema".into();
    table.name = "orders.archive".into();
    table.estimated_rows = Some(Counter::new(100_000));
    table.is_heap = Some(true);
    table.size_source = culprit_mssql::catalog::tables::MssqlTableSizeSource::PartitionStatistics;
    table.in_row_bytes = Some(Counter::new(104_857_600));
    table.lob_bytes = Some(Counter::new(2_147_483_648));
    table.data_bytes = Some(Counter::new(2_252_341_248));
    let tables = capture(description, rows, 308, "2020-01-01T10:00:00Z", EvidenceFamily::OperationalSamples).await;
    let result = policy().synthesize_captures(&tables, &[], "2020-01-01T12:02:00Z", &display()).unwrap();
    result.validate().unwrap();
    let receipt = tables.verified_original().unwrap().reference(0).unwrap();
    for check in ["heap-table", "large-rows"] {
        let row = result.findings.iter().find(|row| row.finding.check == check).unwrap_or_else(|| panic!("{check}"));
        assert_eq!(row.inputs.as_slice(), std::slice::from_ref(&receipt), "{check}");
    }
}

#[tokio::test]
async fn retained_catalogs_feed_the_installed_pipeline_once_without_current_schema_or_executable_authority() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let table = table(&primary, "2020-01-01T10:00:00Z", 10, false).await;
    let index = index(&primary, "2020-01-01T10:01:00Z", 11, false, false).await;
    let columns = columns(&primary, "2020-01-01T10:02:00Z", 12).await;
    let stats = statistics(&primary, "2020-01-01T10:03:00Z", 13).await;
    let settings = settings(&primary, "2020-01-01T10:04:00Z", 14, Some("8"), false).await;
    let catalogs = [&table, &index, &columns, &stats, &settings].map(|capture| capture.verified_original().unwrap());
    let mut originals: Vec<&NativeProjection<'_>> = vec![&primary];
    originals.extend(catalogs.iter());
    let entered = Arc::new(AtomicBool::new(false));
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(CatalogWitness(entered.clone())));
    let policy = ChecksSynthesizer::new_in(
        Arc::new(pipeline),
        "retained-catalog-policy-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let raw = originals.iter().map(|original| serde_json::to_vec(original.source()).unwrap()).collect::<Vec<_>>();
    let output = policy.analyze_originals(&originals, "2020-01-01T12:02:00Z", &display(), vec![]).unwrap();
    assert!(entered.load(Ordering::SeqCst));
    assert!(output.description.finding_evaluations.assessments.iter().all(|population| {
        population.catalog_inputs == [1, 2, 3, 4, 5]
            && population.limitations.contains(&culprit_model::derived_diagnosis::CollectedAnalysisLimit::MissingSchema)
            && population
                .limitations
                .contains(&culprit_model::derived_diagnosis::CollectedAnalysisLimit::MissingCurrentServerMetadata)
            && !population
                .limitations
                .contains(&culprit_model::derived_diagnosis::CollectedAnalysisLimit::MissingSettings)
    }));
    assert!(output.description.context_issues.contains(&DerivedContextIssue::AcquisitionCatalogOnly));
    assert!(output.description.inputs.iter().skip(1).all(|input| input.role == DerivedInputRole::Catalog));
    let provenance = output.description.inputs[4].catalog.as_ref().unwrap();
    assert_eq!(provenance.observed_from, catalogs[3].collected_from());
    let native = catalogs[3].source().observation.snapshot().unwrap();
    assert_ne!(provenance.observed_from, native.observed_from);
    assert!(matches!(&provenance.native_time, Some(DerivedCatalogTime::Utc {at})
        if *at == canonical_time(&native.observed_until).unwrap()));
    assert!(output.findings.iter().all(|finding| finding.finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none())));
    assert_eq!(
        originals.iter().map(|original| serde_json::to_vec(original.source()).unwrap()).collect::<Vec<_>>(),
        raw
    );
    assert!(!serde_json::to_string(&output).unwrap().contains("private-catalog-canary"));
    output.validate().unwrap();
}
struct CatalogWitness(Arc<AtomicBool>);
impl culprit_core::analysis::pipeline::Prepare for CatalogWitness {
    fn name(&self) -> &str {
        "retained catalog contract witness"
    }
    fn prepare_in_roster(
        &self,
        snapshot: &mut SnapshotDraft,
        _: culprit_core::analysis::PrepareContext<'_>,
    ) -> culprit_model::error::Result<()> {
        self.0.store(true, Ordering::SeqCst);
        assert_eq!(snapshot.tables.len(), 1);
        assert_eq!(snapshot.indexes.len(), 1);
        assert_eq!(snapshot.columns.len(), 1);
        assert_eq!(snapshot.statistics.len(), 1);
        assert_eq!(snapshot.setting("MAXDOP").unwrap().value, "8");
        assert_eq!(snapshot.columns[0].data_type, "int");
        assert!(!snapshot.server.has(Capability::TableStats));
        assert!(snapshot.indexes[0].last_read.is_none());
        assert!(snapshot.statistics[0].last_updated.is_none());
        Ok(())
    }
}
#[tokio::test]
async fn foreign_scope_future_partial_and_changed_generation_catalogs_remain_raw_and_cannot_fill_the_snapshot() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    for case in ["foreign-incarnation", "future", "partial", "changed-generation"] {
        let (mut source, mut records) = table_rows(&primary, "2020-01-01T10:00:00Z", false);
        match case {
            "foreign-incarnation" => {
                let CollectionTarget::Database(database) = &mut source.target else { panic!() };
                database.incarnation = Some("foreign-original-database".into());
            }
            "future" => set_native_clock(&mut source, "2020-01-01T13:00:00Z"),
            "partial" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                header.sources[0] =
                    StateSourceCoverage::observed(culprit_model::coverage::sources::TABLES.into(), 1, false);
            }
            "changed-generation" => {
                let TelemetryRecord::Operational(row) = &mut records[0] else { panic!() };
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlTable(table),
                )) = &mut row.body
                else {
                    panic!()
                };
                table.identity.created_without_offset = "2020-01-01T09:00:00.007".into();
                row.key = table.identity.key().unwrap();
            }
            _ => unreachable!(),
        }
        let at = if case == "future" { "2020-01-01T13:00:00Z" } else { "2020-01-01T10:00:00Z" };
        let table = capture(source, records, 20, at, EvidenceFamily::OperationalSamples).await;
        let table = table.verified_original().unwrap();
        let index = index(&primary, "2020-01-01T10:01:00Z", 21, false, false).await;
        let index = index.verified_original().unwrap();
        let originals: Vec<&NativeProjection<'_>> = vec![&primary, &table, &index];
        let context =
            CatalogContext::from_originals_in(&primary, &originals, crate::fixture_admission::fixture_roster())
                .unwrap();
        let mut snapshot = crate::collected_evidence::settings_snapshot_in(
            &primary,
            vec![],
            primary.collected_until(),
            &culprit_core::analysis::Pipeline::builtin(),
            crate::fixture_admission::fixture_roster(),
        )
        .unwrap();
        context.apply(&mut snapshot);
        assert!(snapshot.tables.is_empty(), "{case}");
        if case == "changed-generation" {
            assert!(snapshot.indexes.is_empty());
        }
        assert!(!context.issues().is_empty(), "{case}");
    }
}
#[tokio::test]
async fn native_filter_versions_are_distinct_after_redaction_and_unavailable_filter_is_never_unfiltered() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let first = index(&primary, "2020-01-01T10:00:00Z", 30, false, false).await;
    let second = index(&primary, "2020-01-01T10:00:00Z", 31, true, false).await;
    let unavailable = index(&primary, "2020-01-01T10:00:00Z", 32, false, true).await;
    let mut projected = Vec::new();
    for capture in [&first, &second, &unavailable] {
        let original = capture.verified_original().unwrap();
        let context = CatalogContext::from_originals_in(
            &primary,
            &[&primary, &original],
            crate::fixture_admission::fixture_roster(),
        )
        .unwrap();
        let mut snapshot = crate::collected_evidence::settings_snapshot_in(
            &primary,
            vec![],
            primary.collected_until(),
            &culprit_core::analysis::Pipeline::builtin(),
            crate::fixture_admission::fixture_roster(),
        )
        .unwrap();
        context.apply(&mut snapshot);
        projected.push(snapshot.indexes);
    }
    assert_eq!(projected[0][0].filter, projected[1][0].filter);
    assert_ne!(
        projected[0][0].filter_facts.as_ref().unwrap().fingerprint,
        projected[1][0].filter_facts.as_ref().unwrap().fingerprint
    );
    assert!(projected[2].is_empty());
}
#[tokio::test]
async fn two_configuration_reads_in_one_millisecond_keep_the_change_and_both_exact_originals() {
    async fn read(
        primary: &NativeProjection<'_>,
        from: &str,
        until: &str,
        sequence: u64,
        value: &str,
    ) -> EvidenceCapture {
        let (mut source, rows) = settings_rows(primary, from, Some(value), false);
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.observed_until = until.into();
        let fixture = Fixture::with_collector_bounds_and_sequence(source, rows, sequence, from, until).await.unwrap();
        fixture
            .read_families_with_recovery(&[EvidenceFamily::SettingObservations], RecoveryPayloadBudget::default())
            .await
    }

    let query = query().await;
    let primary = query.verified_original().unwrap();
    let from = "2020-01-01T10:00:00.000001000Z";
    let boundary = "2020-01-01T10:00:00.000002000Z";
    let until = "2020-01-01T10:00:00.000003000Z";
    let first = read(&primary, from, boundary, 7040, "0").await;
    let next = read(&primary, boundary, until, 7041, "8").await;
    let before = first.verified_original().unwrap();
    let after = next.verified_original().unwrap();
    let diagnosis =
        policy().analyze_originals(&[&primary, &after, &before], "2020-01-01T12:02:00Z", &display(), vec![]).unwrap();
    diagnosis.validate().unwrap();
    assert_eq!(
        diagnosis.description.change_evaluations,
        vec![DerivedChangeEvaluation::Settings {
            previous_input: 2,
            current_input: 1,
            observed_after: from.into(),
            observed_until: until.into(),
        }]
    );
    assert_eq!(diagnosis.changes.len(), 1);
    let change = &diagnosis.changes[0];
    assert_eq!(change.change.object.as_deref(), Some("MAXDOP"));
    assert_eq!(change.change.after.as_deref(), Some(from));
    assert_eq!(change.change.at, until);
    assert_eq!(change.inputs, [before.reference(0).unwrap(), after.reference(0).unwrap()]);
}

#[tokio::test]
async fn archived_configuration_comparisons_obey_the_installed_measurement_policy() {
    use culprit_check_kit::engine_policy::{AnalysisPolicies, EngineAnalysisPolicy};

    static OWNER: culprit_model::EngineId = engine_ids::MSSQL;
    static EXCLUDING: EngineAnalysisPolicy =
        EngineAnalysisPolicy { non_config_settings: &["maxdop"], ..EngineAnalysisPolicy::default_for(&OWNER) };
    let policies = AnalysisPolicies::new([&EXCLUDING]).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_policies(Arc::new(policies));
    let configured = ChecksSynthesizer::new_in(
        Arc::new(pipeline),
        "controlled-measurement-policy-1",
        Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let first = settings(&primary, "2020-01-01T10:00:00Z", 7050, Some("0"), false).await;
    let next = settings(&primary, "2020-01-01T11:00:00Z", 7051, Some("8"), false).await;
    let compare = |synthesis: &ChecksSynthesizer| {
        synthesis.synthesize_captures(&next, &[&first], "2020-01-01T12:02:00Z", &display()).unwrap()
    };
    let baseline = compare(&policy());
    assert_eq!(baseline.changes.len(), 1);
    assert_eq!(baseline.changes[0].change.object.as_deref(), Some("MAXDOP"));
    let excluded = compare(&configured);
    excluded.validate().unwrap();
    assert_eq!(baseline.description.change_evaluations, excluded.description.change_evaluations);
    assert_eq!(excluded.description.output_coverage.changes, DerivedOutputCoverage::Evaluated);
    assert!(excluded.changes.is_empty());
}

#[tokio::test]
async fn actual_settings_comparison_uses_existing_events_and_keeps_zero_rows_scoped_to_the_same_known_roster() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let before = settings(&primary, "2020-01-01T10:00:00Z", 40, Some("0"), false).await;
    let before = before.verified_original().unwrap();
    for (value, expected) in [("8", 1), ("0", 0)] {
        let after = settings(&primary, "2020-01-01T11:00:00Z", 41, Some(value), false).await;
        let after = after.verified_original().unwrap();
        let output = policy()
            .analyze_originals(&[&primary, &before, &after], "2020-01-01T12:02:00Z", &display(), vec![])
            .unwrap();
        assert_eq!(output.changes.len(), expected);
        assert_eq!(output.description.change_evaluations.len(), 1);
        let DerivedChangeEvaluation::Settings { previous_input, current_input, observed_after, observed_until } =
            &output.description.change_evaluations[0]
        else {
            panic!("Settings assessment");
        };
        assert_eq!((*previous_input, *current_input), (1, 2));
        assert_eq!(output.description.output_coverage.changes, DerivedOutputCoverage::Evaluated);
        assert!(!output.description.limitations().is_empty());
        if let Some(change) = output.changes.first() {
            assert_eq!(change.change.source, EventSource::Scans);
            assert_eq!(change.change.object.as_deref(), Some("MAXDOP"));
            assert_eq!(change.change.after.as_deref(), Some(observed_after.as_str()));
            assert_eq!(change.change.at, *observed_until);
            assert_eq!(change.inputs.len(), 2);
            assert!(change.change.title.source().is_some());
        }
        output.validate().unwrap();
    }
}
#[tokio::test]
async fn null_denied_partial_ambiguous_or_changed_scope_settings_do_not_mean_no_changes() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let before = settings(&primary, "2020-01-01T10:00:00Z", 50, Some("0"), false).await;
    let before = before.verified_original().unwrap();
    for case in [
        "null",
        "denied",
        "partial",
        "cut",
        "ambiguous",
        "scope",
        "unknown-nature",
        "clock-regression",
        "not-applicable",
    ] {
        let value = (case != "null").then_some("8");
        let (mut source, mut rows) = settings_rows(&primary, "2020-01-01T11:00:00Z", value, false);
        match case {
            "not-applicable" => {
                rows.clear();
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                header.records = 0;
                header.sources[0] = StateSourceCoverage::not_applicable(
                    culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
                );
            }
            "denied" => {
                rows.clear();
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                header.records = 0;
                header.sources[0] = StateSourceCoverage::unavailable(
                    culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
                    ErrorCode::PermissionDenied,
                    None,
                );
            }
            "partial" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                header.sources[0] = StateSourceCoverage::observed(
                    culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
                    1,
                    false,
                );
            }
            "cut" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                header.sources[0] = header.sources[0].clone().with_part(Some(SourcePart::FirstRows));
            }
            "ambiguous" => {
                let TelemetryRecord::Setting(setting) = &rows[0] else { panic!() };
                let mut peer = setting.clone();
                peer.source = culprit_mssql::read_sources::catalog::DATABASE_SETTINGS.id.into();
                peer.namespace = "sys.databases".into();
                rows.push(TelemetryRecord::Setting(peer));
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                header.records = 2;
                header.sources.push(StateSourceCoverage::collected(
                    culprit_mssql::read_sources::catalog::DATABASE_SETTINGS.id.into(),
                    1,
                ));
            }
            "scope" => {
                let CollectionTarget::Database(database) = &mut source.target else { panic!() };
                database.incarnation = Some("another-native-database".into());
            }
            "clock-regression" => set_native_clock(&mut source, "2020-01-01T09:00:00Z"),
            "unknown-nature" => {
                let TelemetryRecord::Setting(setting) = &mut rows[0] else { panic!() };
                setting.nature = SettingNature::Unknown;
            }
            _ => {}
        }
        let after = capture(source, rows, 51, "2020-01-01T11:00:00Z", EvidenceFamily::SettingObservations).await;
        let after = after.verified_original().unwrap();
        let output = policy()
            .analyze_originals(&[&primary, &before, &after], "2020-01-01T12:02:00Z", &display(), vec![])
            .unwrap();
        assert!(output.changes.is_empty(), "{case}");
        assert!(output.description.change_evaluations.is_empty(), "{case}");
        assert!(
            matches!(output.description.output_coverage.changes, DerivedOutputCoverage::ContextUnavailable { .. }),
            "{case}"
        );
        assert!(!output.description.context_issues.is_empty(), "{case}");
    }
}

/// SQL Server's settings come from several views, and each of them can fail alone.
#[tokio::test]
async fn a_group_of_settings_that_was_not_read_does_not_hide_a_change_in_another() {
    use culprit_mssql::read_sources::catalog::DATABASE_SETTINGS;

    let query = query().await;
    let primary = query.verified_original().unwrap();
    let read = async |at: &str, sequence, maxdop: &str, group: StateSourceCoverage, level: &str| {
        let (mut source, mut rows) = settings_rows(&primary, at, Some(maxdop), false);
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        if group.records > 0 {
            let TelemetryRecord::Setting(mut setting) = rows[0].clone() else { panic!() };
            setting.source = DATABASE_SETTINGS.id.into();
            setting.namespace = "sys.databases".into();
            setting.name = "compatibility_level".into();
            setting.value = Some(level.into());
            rows.push(TelemetryRecord::Setting(setting));
        }
        snapshot.records = rows.len() as u32;
        snapshot.sources.push(group);
        capture(source, rows, sequence, at, EvidenceFamily::SettingObservations).await
    };
    let level = || StateSourceCoverage::collected(DATABASE_SETTINGS.id.into(), 1);
    let denied = StateSourceCoverage::unavailable(DATABASE_SETTINGS.id.into(), ErrorCode::PermissionDenied, None);
    let before = read("2020-01-01T10:00:00Z", 7060, "0", level(), "160").await;
    let before = before.verified_original().unwrap();
    for (case, group, left_out) in [
        ("read", level(), false),
        ("denied", denied, true),
        ("cut", level().with_part(Some(SourcePart::FirstRows)), true),
    ] {
        let after = read("2020-01-01T11:00:00Z", 7061, "8", group, "150").await;
        let after = after.verified_original().unwrap();
        let output = policy()
            .analyze_originals(&[&primary, &before, &after], "2020-01-01T12:02:00Z", &display(), vec![])
            .unwrap();
        output.validate().unwrap();
        let mut changed: Vec<_> = output.changes.iter().filter_map(|row| row.change.object.as_deref()).collect();
        changed.sort();
        let expected = if left_out { vec!["MAXDOP"] } else { vec!["MAXDOP", "compatibility_level"] };
        assert_eq!(changed, expected, "{case}");
        let open = output.description.context_issues.contains(&DerivedContextIssue::PartialCatalog);
        assert_eq!(open, left_out, "{case}");
    }
}

#[tokio::test]
async fn retained_mssql_catalog_identity_cannot_bypass_server_partition_qualification() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let (mut source, mut rows) = settings_rows(&primary, "2020-01-01T10:00:00Z", Some("5"), false);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.sources[0] =
        StateSourceCoverage::collected(culprit_mssql::read_sources::catalog::SERVER_SETTINGS.id.into(), 1);
    let TelemetryRecord::Setting(setting) = &mut rows[0] else { panic!() };
    setting.source = culprit_mssql::read_sources::catalog::SERVER_SETTINGS.id.into();
    setting.namespace = "sys.configurations".into();
    setting.name = "cost threshold for parallelism".into();
    setting.value_in_use = Some("5".into());
    assert_eq!(setting.scope, MeasurementScope::Database);
    let capture = capture(source, rows, 63, "2020-01-01T10:00:00Z", EvidenceFamily::SettingObservations).await;
    let supplied = capture.verified_original().unwrap();
    let context =
        CatalogContext::from_originals_in(&primary, &[&primary, &supplied], crate::fixture_admission::fixture_roster())
            .unwrap();
    assert!(!context.settings_complete());
    assert!(context.issues().contains(&DerivedContextIssue::PartialCatalog));
}

#[tokio::test]
async fn a_foreign_engine_original_and_hidden_server_settings_never_supply_database_catalog_context() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let table = table(&primary, "2020-01-01T10:00:00Z", 60, false).await;
    let table = table.verified_original().unwrap();
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    assert_ne!(source.target.engine(), engine_ids::MSSQL);
    let fixture = Fixture::with_collector_bounds_and_sequence(
        source,
        records,
        61,
        "2020-01-01T12:01:00Z",
        "2020-01-01T12:01:01Z",
    )
    .await
    .unwrap();
    let foreign_capture = fixture.read().await;
    let foreign = foreign_capture.verified_original().unwrap();
    let context =
        CatalogContext::from_originals_in(&foreign, &[&foreign, &table], crate::fixture_admission::fixture_roster())
            .unwrap();
    assert!(context.inputs().is_empty());
    assert!(context.issues().contains(&DerivedContextIssue::UnqualifiedCatalogScope));
    let (source, mut rows) = settings_rows(&primary, "2020-01-01T10:00:00Z", Some("8"), false);
    let TelemetryRecord::Setting(setting) = &mut rows[0] else { panic!() };
    setting.scope = MeasurementScope::Server;
    let hidden = capture(source, rows, 62, "2020-01-01T10:00:00Z", EvidenceFamily::SettingObservations).await;
    let hidden = hidden.verified_original().unwrap();
    let context =
        CatalogContext::from_originals_in(&primary, &[&primary, &hidden], crate::fixture_admission::fixture_roster())
            .unwrap();
    assert!(!context.settings_complete());
    assert!(context.issues().contains(&DerivedContextIssue::UnqualifiedCatalogScope));
}

#[tokio::test]
async fn identical_native_ticks_with_different_precision_join_but_one_changed_tick_or_column_identity_does_not() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let index = index(&primary, "2020-01-01T10:01:00Z", 70, false, false).await;
    let index = index.verified_original().unwrap();
    for (created, expected) in [("2020-01-01T09:00:00.0030000", true), ("2020-01-01T09:00:00.0030001", false)] {
        let (source, mut rows) = table_rows(&primary, "2020-01-01T10:00:00Z", false);
        let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlTable(table),
        )) = &mut row.body
        else {
            panic!()
        };
        table.identity.created_without_offset = created.into();
        row.key = table.identity.key().unwrap();
        let table = capture(source, rows, 71, "2020-01-01T10:00:00Z", EvidenceFamily::OperationalSamples).await;
        let table = table.verified_original().unwrap();
        let context = CatalogContext::from_originals_in(
            &primary,
            &[&primary, &table, &index],
            crate::fixture_admission::fixture_roster(),
        )
        .unwrap();
        assert_eq!(!context.inputs().is_empty(), expected);
    }
    let (source, mut rows) = column_rows(&primary, "2020-01-01T10:02:00Z");
    let TelemetryRecord::ObjectDefinition(row) = &rows[0] else { panic!() };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlColumn(column),
    )) = &row.fact
    else {
        panic!()
    };
    let mut changed = column.clone();
    changed.name = "another_native_column".into();
    rows[0] = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            culprit_model::coverage::sources::COLUMNS.into(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlColumn(changed),
            )),
        )
        .unwrap(),
    );
    let columns = capture(source, rows, 72, "2020-01-01T10:02:00Z", EvidenceFamily::ObjectDefinitions).await;
    let columns = columns.verified_original().unwrap();
    let context = CatalogContext::from_originals_in(
        &primary,
        &[&primary, &columns, &index],
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();
    assert!(context.inputs().is_empty());
    assert!(context.issues().contains(&DerivedContextIssue::ChangedCatalogSubject));
}

#[cfg(feature = "collector")]
#[tokio::test]
async fn real_local_originals_pass_writer_provenance_checks_and_seal_settings_changes_with_zero_native_work() {
    use culprit_model::limits::OperationGuard;
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture, synthesis::SynthesisRequest,
    };
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let (source, records) = settings_rows(&primary, "2020-01-01T10:00:00Z", Some("0"), false);
    let mut fixture = Box::pin(LocalCaptureFixture::snapshot(source, records)).await;
    assert_eq!(fixture.manifest.status, CollectionStatus::Complete, "initial Settings original");
    let before = fixture.original_reference();
    let (source, records) = settings_rows(&primary, "2020-01-01T11:00:00Z", Some("8"), false);
    let after = Box::pin(fixture.append_original(source, records)).await;
    let query = crate::capture_fixtures::query_compilation_followup::query_compilation_followup_original();
    let original_source = query.source.clone();
    assert!(original_source.query_history().unwrap().acquisition_owner.is_some());
    let primary = Box::pin(fixture.append_original(query.source, query.records)).await;
    assert_eq!(fixture.manifest.description.as_ref(), Some(&original_source));
    assert!(fixture.manifest.references.complete);
    let guard = OperationGuard::new(std::time::Duration::from_secs(10)).unwrap();
    let outbox = fixture.outbox.as_mut().unwrap();
    let reference = outbox
        .delivery()
        .synthesize(
            SynthesisRequest { primary, context: vec![before.clone(), after.clone()], budget: Default::default() },
            guard.handle(),
            (),
            Arc::new(policy()),
        )
        .await
        .unwrap();
    let sealed = outbox.verify(&reference.capture.observation_id).await.unwrap();
    assert_eq!(sealed.source_queries, 0);
    assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 0);
    let SourceObservation::DerivedDiagnosis(header) = sealed.description.as_ref().unwrap().observation.clone() else {
        panic!()
    };
    assert_eq!(header.change_evaluations.len(), 1);
    assert_eq!(header.counts.changes, 1);
    assert_eq!(header.output_coverage.changes, DerivedOutputCoverage::Evaluated);
    let selected =
        |capture: &DiagnosticCaptureRef| header.inputs.iter().find(|input| input.capture == *capture).unwrap();
    assert!(selected(&before).catalog.as_ref().unwrap().native_time.is_some());
    assert!(selected(&after).catalog.as_ref().unwrap().native_time.is_some());
    assert!(sealed.files.iter().any(|file| file.stream == TelemetryStream::DerivedChanges && file.rows == 1));
}

/// A sealed table capture of one PostgreSQL database that holds this table alone.
async fn postgres_table(table: NativeCounterSet) -> EvidenceCapture {
    let mut pg_db = DatabaseIdentity::server(engine_ids::POSTGRES, "orders_db", "pg.internal", 5432, None);
    pg_db.incarnation = Some("16384".into());
    let pg_source = CollectionDescription {
        target: CollectionTarget::Database(pg_db),
        partition: SourcePartition::Target,
        source: "pg_stat_user_tables".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Tables,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected("pg_stat_user_tables".into(), 1)],
        }),
    };
    let pg_row = TelemetryRecord::Operational(culprit_core::Observation::sample(
        "pg_stat_user_tables",
        table.key().unwrap(),
        culprit_core::ObservationBody::CounterSet(Box::new(table)),
    ));
    capture(pg_source, vec![pg_row], 240, "2020-01-01T10:00:00Z", EvidenceFamily::OperationalSamples).await
}

/// The collector's own decoder reads the row, so this covers the way from the statement's columns to the finding.
#[tokio::test]
async fn a_collected_postgres_table_with_autovacuum_off_reports_high() {
    use culprit_model::Severity;
    for (options, severity) in
        [(Some("autovacuum_enabled=off"), Severity::High), (Some(""), Severity::Low), (None, Severity::Low)]
    {
        let row = culprit_protocol::text_query::Row::from_fields(
            [
                ("relation_id", Some("24576")),
                ("native_stats", Some(r#"{"n_dead_tup":150000}"#)),
                ("rows", Some("100000")),
                ("schema_name", Some("public")),
                ("table_name", Some("events")),
                ("options", options),
            ]
            .map(|(name, value)| (name.to_owned(), value.map(str::to_owned))),
        );
        let table = culprit_postgres_knowledge::reads::native::relations::table(&row, "16384").unwrap();
        let captured = postgres_table(table).await;
        let synthesized = policy().synthesize_captures(&captured, &[], "2020-01-01T12:02:00Z", &display()).unwrap();
        let found = synthesized.findings.iter().find(|row| row.finding.check == "dead-rows").unwrap();
        assert_eq!(found.finding.severity, severity, "{options:?}");
    }
}

#[tokio::test]
async fn standalone_mssql_postgres_and_mysql_catalog_captures_synthesize_schema_findings_without_query_history() {
    // 1. Standalone SQL Server catalog sweep (primary = CheckConstraints, context = Tables + Columns + ForeignKeys)
    //    synthesizes `untrusted-constraint` directly into CulpritFindingsV1 with zero QueryHistory input.
    let query = query().await;
    let anchor = query.verified_original().unwrap();
    let tbl = table(&anchor, "2020-01-01T10:00:00Z", 210, false).await;
    let cols = columns(&anchor, "2020-01-01T10:01:00Z", 211).await;
    let mut schema_frames = Vec::new();
    for (pos, (mut src, rows)) in crate::capture_fixtures::mssql_schema_catalogs::mssql_schema_catalog_evidence(
        crate::capture_fixtures::mssql_schema_catalogs::MssqlSchemaCatalogCase::Exact,
    )
    .into_iter()
    .enumerate()
    {
        src.target = anchor.source().target.clone();
        schema_frames.push(
            capture(src, rows, 220 + pos as u64, "2020-01-01T10:05:00Z", EvidenceFamily::ObjectDefinitions).await,
        );
    }
    let primary_idx = schema_frames
        .iter()
        .position(|c| {
            c.verified_original()
                .unwrap()
                .source()
                .observation
                .snapshot()
                .is_some_and(|s| s.dataset == SnapshotDataset::CheckConstraints)
        })
        .unwrap();
    let primary_capture = schema_frames.remove(primary_idx);
    let mut context_captures: Vec<&EvidenceCapture> = vec![&tbl, &cols];
    context_captures.extend(schema_frames.iter());
    let mssql_gold =
        policy().synthesize_captures(&primary_capture, &context_captures, "2020-01-01T12:02:00Z", &display()).unwrap();
    mssql_gold.validate().unwrap();
    assert_eq!(mssql_gold.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert_eq!(mssql_gold.description.finding_evaluations.assessments[0].scope, DerivedFindingScope::Catalog);
    assert!(!mssql_gold.description.finding_evaluations.assessments[0].catalog_inputs.is_empty());
    let untrusted = mssql_gold
        .findings
        .iter()
        .find(|row| row.finding.check == "untrusted-constraint")
        .expect("untrusted-constraint synthesized from standalone catalog captures without QueryHistory");
    assert!(!untrusted.inputs.is_empty(), "catalog finding retains authenticated object-definition row references");
    assert!(untrusted.finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none()));
    assert_eq!(untrusted.guidance, DerivedGuidance::HistoricalRequiresFreshVerification);

    //    Beside a query history the same catalogs only explain its statements. The history doesn't publish the constraint
    //    again, and it doesn't say that it judged constraints or settings.
    let judged = |output: &super::DerivedDiagnosis| {
        output.description.finding_evaluations.checks.iter().map(|state| state.check.clone()).collect::<Vec<_>>()
    };
    let beside: Vec<_> = context_captures.iter().copied().chain([&primary_capture]).collect();
    let history = policy().synthesize_captures(&query, &beside, "2020-01-01T12:02:00Z", &display()).unwrap();
    assert!(history.description.finding_evaluations.assessments.iter().all(|entry| !entry.catalog_inputs.is_empty()));
    let about_catalogs = ["untrusted-constraint", "unused-index", "heap-table", "stale-stats", "config"];
    for check in about_catalogs {
        assert!(!judged(&history).iter().any(|id| id == check), "{check}");
        assert!(!history.findings.iter().any(|row| row.finding.check == check), "{check}");
    }
    assert!(judged(&history).iter().any(|id| id == "heavy-query"));
    assert!(judged(&mssql_gold).iter().any(|id| id == "untrusted-constraint"));
    assert!(!judged(&mssql_gold).iter().any(|id| id == "heavy-query" || id == "config"));

    // 2. Standalone PostgreSQL `Tables` capture with severe dead-tuple bloat synthesizes `dead-rows`
    //    without requiring pg_stat_statements.
    let pg_set = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: NativeIdentity::new("24576").qualified("database_oid", "16384"),
        scope: MeasurementScope::Database,
        counters: vec![
            NativeCounterSample::gauge(
                "rows",
                100_000,
                CounterUnit::Count,
                MeasurementScope::Database,
                "pg_class",
                "rows",
            ),
            NativeCounterSample::gauge(
                "n_dead_tup",
                150_000,
                CounterUnit::Count,
                MeasurementScope::Database,
                "pg_stat_user_tables",
                "n_dead_tup",
            ),
            NativeCounterSample::gauge(
                "total_bytes",
                268_435_456,
                CounterUnit::Bytes,
                MeasurementScope::Database,
                "pg_class",
                "total_bytes",
            ),
            NativeCounterSample::gauge(
                "data_bytes",
                201_326_592,
                CounterUnit::Bytes,
                MeasurementScope::Database,
                "pg_class",
                "data_bytes",
            ),
        ],
        properties: std::collections::BTreeMap::from([
            ("schema_name".into(), "public".into()),
            ("table_name".into(), "events".into()),
            ("relation_kind".into(), "r".into()),
            ("has_pk".into(), "true".into()),
            ("size_basis".into(), "catalog-estimate".into()),
        ]),
    };
    let pg_capture = postgres_table(pg_set).await;
    let pg_gold = policy().synthesize_captures(&pg_capture, &[], "2020-01-01T12:02:00Z", &display()).unwrap();
    pg_gold.validate().unwrap();
    assert_eq!(pg_gold.description.finding_evaluations.assessments[0].scope, DerivedFindingScope::Catalog);
    assert!(pg_gold.description.context_issues.is_empty(), "{:?}", pg_gold.description.context_issues);
    let dead = pg_gold
        .findings
        .iter()
        .find(|row| row.finding.check == "dead-rows")
        .expect("dead-rows synthesized from standalone Postgres Tables capture");
    assert_eq!(dead.inputs, vec![pg_capture.verified_original().unwrap().reference(0).unwrap()]);

    // 3. Standalone MySQL catalog sweep (`Indexes` + `Tables` + `Columns` + `ForeignKeys`) synthesizes
    //    `duplicate-index` without requiring performance_schema statement digests.
    let mysql_db = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.internal", 3306, None);
    let mysql_snap = |dataset: SnapshotDataset, src_name: &str, records: u32| CollectionDescription {
        target: CollectionTarget::Database(mysql_db.clone()),
        partition: SourcePartition::Target,
        source: src_name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records,
            sources: vec![StateSourceCoverage::collected(src_name.into(), records)],
        }),
    };
    let mysql_table_id = NativeIdentity::new("[\"audit_events\"]").qualified("schema", "shop");
    let mysql_table = NativeCatalogCounters {
        catalog: NativeCatalogDefinition {
            identity: mysql_table_id.clone(),
            object_type: "table".into(),
            properties: std::collections::BTreeMap::from([
                ("name".into(), "audit_events".into()),
                ("engine".into(), "InnoDB".into()),
                ("table_type".into(), "BASE TABLE".into()),
                ("has_pk".into(), "1".into()),
            ]),
            definition: None,
            predicate: None,
        },
        counters: NativeCounterSet {
            ratios: vec![],
            ratio_gaps: vec![],
            identity: mysql_table_id,
            scope: MeasurementScope::Database,
            counters: vec![NativeCounterSample::gauge(
                "row_estimate",
                250_000,
                CounterUnit::Count,
                MeasurementScope::Database,
                "information_schema.tables",
                "row_estimate",
            )],
            properties: std::collections::BTreeMap::from([("object_type".into(), "table".into())]),
        },
    };
    let mysql_tbl_cap = capture(
        mysql_snap(SnapshotDataset::Tables, "information_schema.tables", 1),
        vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            "information_schema.tables",
            mysql_table.catalog.key().unwrap(),
            culprit_core::ObservationBody::CatalogCounters(Box::new(mysql_table)),
        ))],
        241,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::OperationalSamples,
    )
    .await;

    let mysql_col = |name: &str, ord: &str| {
        let def = NativeCatalogDefinition {
            identity: NativeIdentity::new(format!("[\"audit_events\",\"{name}\"]")).qualified("schema", "shop"),
            object_type: "column".into(),
            properties: std::collections::BTreeMap::from([
                ("table_name".into(), "audit_events".into()),
                ("name".into(), name.into()),
                ("data_type".into(), "bigint".into()),
                ("nullable".into(), "NO".into()),
                ("extra".into(), String::new()),
                ("ordinal".into(), ord.into()),
            ]),
            definition: None,
            predicate: None,
        };
        TelemetryRecord::ObjectDefinition(
            ObjectDefinitionRecord::new(
                "information_schema.columns".into(),
                ObjectDefinitionFact::NativeCatalog(Box::new(def)),
            )
            .unwrap(),
        )
    };
    let mysql_col_cap = capture(
        mysql_snap(SnapshotDataset::Columns, "information_schema.columns", 2),
        vec![mysql_col("customer_id", "1"), mysql_col("created_at", "2")],
        242,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let mysql_fk_cap = capture(
        mysql_snap(SnapshotDataset::ForeignKeys, "information_schema.key_column_usage", 0),
        vec![],
        243,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let mysql_idx_part = |idx_name: &str, seq: &str, col: &str| {
        let id =
            NativeIdentity::new(format!("[\"audit_events\",\"{idx_name}\",\"{seq}\"]")).qualified("schema", "shop");
        let rec = NativeCatalogCounters {
            catalog: NativeCatalogDefinition {
                identity: id.clone(),
                object_type: "index-column".into(),
                properties: std::collections::BTreeMap::from([
                    ("table_name".into(), "audit_events".into()),
                    ("index_name".into(), idx_name.into()),
                    ("non_unique".into(), "1".into()),
                    ("seq".into(), seq.into()),
                    ("column_name".into(), col.into()),
                    ("collation".into(), "A".into()),
                    ("index_type".into(), "BTREE".into()),
                    ("visible".into(), "YES".into()),
                ]),
                definition: None,
                predicate: None,
            },
            counters: NativeCounterSet {
                ratios: vec![],
                ratio_gaps: vec![],
                identity: id,
                scope: MeasurementScope::Database,
                counters: vec![],
                properties: std::collections::BTreeMap::from([("object_type".into(), "index-column".into())]),
            },
        };
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            "information_schema.statistics",
            rec.catalog.key().unwrap(),
            culprit_core::ObservationBody::CatalogCounters(Box::new(rec)),
        ))
    };
    let mysql_idx_cap = capture(
        mysql_snap(SnapshotDataset::Indexes, "information_schema.statistics", 3),
        vec![
            mysql_idx_part("ix_customer", "1", "customer_id"),
            mysql_idx_part("ix_customer_created", "1", "customer_id"),
            mysql_idx_part("ix_customer_created", "2", "created_at"),
        ],
        244,
        "2020-01-01T10:01:00Z",
        EvidenceFamily::OperationalSamples,
    )
    .await;

    let mysql_gold = policy()
        .synthesize_captures(
            &mysql_idx_cap,
            &[&mysql_tbl_cap, &mysql_col_cap, &mysql_fk_cap],
            "2020-01-01T12:02:00Z",
            &display(),
        )
        .unwrap();
    mysql_gold.validate().unwrap();
    assert_eq!(mysql_gold.description.finding_evaluations.assessments[0].catalog_inputs, vec![1, 2, 3]);
    let dup = mysql_gold
        .findings
        .iter()
        .find(|row| row.finding.check == "duplicate-index")
        .expect("duplicate-index synthesized from standalone MySQL catalog captures");
    assert!(!dup.inputs.is_empty());
    assert!(dup.finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none()));
}

#[tokio::test]
async fn postgres_archive_index_synthesis_preserves_opclasses_and_isolates_sibling_index_evidence() {
    let mut pg_db = DatabaseIdentity::server(engine_ids::POSTGRES, "shop", "pg.internal", 5432, None);
    pg_db.incarnation = Some("16384".into());
    let pg_snap = |dataset: SnapshotDataset, src_name: &str, records: u32| CollectionDescription {
        target: CollectionTarget::Database(pg_db.clone()),
        partition: SourcePartition::Target,
        source: src_name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records,
            sources: vec![StateSourceCoverage::collected(src_name.into(), records)],
        }),
    };

    let tbl_set = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: NativeIdentity::new("50000").qualified("database_oid", "16384"),
        scope: MeasurementScope::Database,
        counters: vec![NativeCounterSample::gauge(
            "rows",
            250_000,
            CounterUnit::Count,
            MeasurementScope::Database,
            "pg_class",
            "rows",
        )],
        properties: std::collections::BTreeMap::from([
            ("schema_name".into(), "public".into()),
            ("table_name".into(), "users".into()),
            ("relation_kind".into(), "r".into()),
            ("has_pk".into(), "true".into()),
            ("size_basis".into(), "catalog-estimate".into()),
        ]),
    };
    let tbl_cap = capture(
        pg_snap(SnapshotDataset::Tables, "pg_stat_user_tables", 1),
        vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            "pg_stat_user_tables",
            tbl_set.key().unwrap(),
            culprit_core::ObservationBody::CounterSet(Box::new(tbl_set)),
        ))],
        310,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::OperationalSamples,
    )
    .await;

    use culprit_postgres_knowledge::family::catalog::{CatalogRow, DefinitionIdentity};
    let columns = culprit_protocol::CatalogDefinitionKind::Columns;
    let pg_col = |name: &str, ord: &str| {
        let raw = CatalogRow {
            native_id: format!("50000:{ord}"),
            properties: std::collections::BTreeMap::from([
                ("relation_oid".into(), "50000".into()),
                ("schema_name".into(), "public".into()),
                ("table_name".into(), "users".into()),
                ("column_name".into(), name.into()),
                ("data_type".into(), "text".into()),
                ("nullable".into(), "false".into()),
                ("ordinal".into(), ord.into()),
            ]),
            definition: None,
            has_definition: false,
        };
        let def = raw.bind(columns, "16384").unwrap();
        TelemetryRecord::ObjectDefinition(
            ObjectDefinitionRecord::new(columns.source().into(), ObjectDefinitionFact::NativeCatalog(Box::new(def)))
                .unwrap(),
        )
    };
    let col_cap = capture(
        pg_snap(SnapshotDataset::Columns, columns.source(), 2),
        vec![pg_col("email", "1"), pg_col("tenant", "2")],
        311,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let pg_idx = |oid: &str, name: &str, keys: &str, opc_oids: &str, key_opc: Option<&str>, expr_md5: Option<&str>| {
        let id = NativeIdentity::new(oid).qualified("table_oid", "50000").qualified("database_oid", "16384");
        let mut props = std::collections::BTreeMap::from([
            ("schema_name".into(), "public".into()),
            ("table_name".into(), "users".into()),
            ("index_name".into(), name.into()),
            ("kind".into(), "btree".into()),
            ("indisunique".into(), "false".into()),
            ("indisprimary".into(), "false".into()),
            ("indisexclusion".into(), "false".into()),
            ("indisready".into(), "true".into()),
            ("native_valid".into(), "true".into()),
            ("native_live".into(), "true".into()),
            ("native_keys".into(), keys.into()),
            ("native_key_count".into(), "1".into()),
            ("native_opclasses".into(), opc_oids.into()),
            ("native_collations".into(), "100".into()),
            ("native_options".into(), "0".into()),
        ]);
        if let Some(v) = key_opc {
            props.insert("key_opclasses".into(), v.into());
        }
        if let Some(md5) = expr_md5 {
            props.insert("expressions_md5".into(), md5.into());
        }
        let rec = NativeCatalogCounters {
            catalog: NativeCatalogDefinition {
                identity: id.clone(),
                object_type: "pg_index".into(),
                properties: props,
                definition: None,
                predicate: None,
            },
            counters: NativeCounterSet {
                ratios: vec![],
                ratio_gaps: vec![],
                identity: id,
                scope: MeasurementScope::Database,
                counters: vec![NativeCounterSample::gauge(
                    "estimated_bytes",
                    8 * 1024 * 1024,
                    CounterUnit::Bytes,
                    MeasurementScope::Database,
                    "pg_stat_user_indexes",
                    "estimated_bytes",
                )],
                properties: std::collections::BTreeMap::from([
                    ("index_name".into(), name.into()),
                    ("size_basis".into(), "catalog-estimate".into()),
                ]),
            },
        };
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            "pg_stat_user_indexes",
            rec.catalog.key().unwrap(),
            culprit_core::ObservationBody::CatalogCounters(Box::new(rec)),
        ))
    };

    // Row 0: default opclass index on `email`
    // Row 1: `text_pattern_ops` index on `email` — MUST NOT be flagged as duplicate of Row 0!
    // Row 2: actual duplicate default opclass index on `email` (`users_email_idx_dup` > `users_email_idx`) — MUST be flagged!
    // Row 3: unrelated sibling index on `tenant` — MUST NOT be cited in `dup.inputs`!
    // Row 4: expression index (`attnum == 0`) — MUST NOT poison `SnapshotDataset::Indexes`!
    let idx_cap = capture(
        pg_snap(SnapshotDataset::Indexes, "pg_stat_user_indexes", 5),
        vec![
            pg_idx("50001", "users_email_idx", "1", "3126", Some(""), None),
            pg_idx("50002", "users_email_pattern_idx", "1", "10064", Some("text_pattern_ops"), None),
            pg_idx("50003", "users_email_idx_dup", "1", "3126", Some(""), None),
            pg_idx("50004", "users_tenant_idx", "2", "3126", Some(""), None),
            pg_idx("50005", "users_lower_email_idx", "0", "3126", Some(""), Some("d41d8cd98f00b204e9800998ecf8427e")),
        ],
        312,
        "2020-01-01T10:01:00Z",
        EvidenceFamily::OperationalSamples,
    )
    .await;

    let fk_cap = capture(
        pg_snap(SnapshotDataset::ForeignKeys, "pg_constraint", 0),
        vec![],
        313,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let gold = policy()
        .synthesize_captures(&idx_cap, &[&tbl_cap, &col_cap, &fk_cap], "2020-01-01T12:02:00Z", &display())
        .unwrap();
    gold.validate().unwrap();
    let dups: Vec<_> = gold.findings.iter().filter(|row| row.finding.check == "duplicate-index").collect();
    assert_eq!(
        dups.len(),
        1,
        "only users_email_idx_dup duplicates users_email_idx; text_pattern_ops and expression index must not be flagged: {dups:#?}"
    );
    let dup = dups[0];
    assert_eq!(dup.finding.subject.name, "public.users.users_email_idx_dup");

    // Live vs archived parity: feeding the reconstructed snapshot's indexes to the concrete analysis pipeline yields the
    // exact same duplicate-index finding set.
    let tbl_orig = tbl_cap.verified_original().unwrap();
    let col_orig = col_cap.verified_original().unwrap();
    let fk_orig = fk_cap.verified_original().unwrap();
    let idx_orig = idx_cap.verified_original().unwrap();
    let retained = crate::collected_evidence::analyze_catalog_originals_in(
        &idx_orig,
        &[&idx_orig, &tbl_orig, &col_orig, &fk_orig],
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
        crate::fixture_admission::fixture_engine(idx_orig.source().target.engine()),
    )
    .unwrap();
    assert!(retained.issues.is_empty(), "expression index must not mark Indexes partial: {:?}", retained.issues);
    let live_equiv = crate::fixture_admission::analyze_fixture(retained.report.snapshot.clone());
    assert_eq!(
        retained.report.findings.iter().map(|f| &f.id).collect::<Vec<_>>(),
        live_equiv.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );

    // Exact source-row evidence isolation: only Row 0 (`users_email_idx`), Row 2 (`users_email_dup_idx`), and the
    // parent table row are cited — never Row 1 (`users_email_pattern_idx`), Row 3 (`users_tenant_idx`), Row 4, or columns.
    let expected_refs =
        vec![idx_orig.reference(0).unwrap(), idx_orig.reference(2).unwrap(), tbl_orig.reference(0).unwrap()];
    assert_eq!(dup.inputs, expected_refs);
}

#[tokio::test]
async fn mysql_archive_preserves_mixed_collations_delete_rules_functional_indexes_and_exact_fk_refs() {
    use culprit_core::telemetry::*;
    use culprit_model::{
        catalog::{NativeCatalogCounters, NativeCatalogDefinition},
        coverage::StateSourceCoverage,
        identity::NativeIdentity,
        native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
        time::SourceContinuity,
    };
    use culprit_protocol::{CollectionTarget, SourcePartition};
    let db = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.example.invalid", 3306, None);
    let my_snap = |dataset: SnapshotDataset, src: &str, records: u32| CollectionDescription {
        target: CollectionTarget::Database(db.clone()),
        partition: SourcePartition::Target,
        source: src.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records,
            sources: vec![StateSourceCoverage::collected(src.into(), records)],
        }),
    };

    let my_tbl = |name: &str, rows: u64| {
        let id = NativeIdentity::new(format!("[\"{name}\"]")).qualified("schema", "shop");
        let rec = NativeCatalogCounters {
            catalog: NativeCatalogDefinition {
                identity: id.clone(),
                object_type: "table".into(),
                properties: std::collections::BTreeMap::from([
                    ("name".into(), name.into()),
                    ("engine".into(), "InnoDB".into()),
                    ("table_type".into(), "BASE TABLE".into()),
                    ("has_pk".into(), "1".into()),
                ]),
                definition: None,
                predicate: None,
            },
            counters: NativeCounterSet {
                ratios: vec![],
                ratio_gaps: vec![],
                identity: id,
                scope: MeasurementScope::Database,
                counters: vec![NativeCounterSample::gauge(
                    "row_estimate",
                    rows,
                    CounterUnit::Count,
                    MeasurementScope::Database,
                    "information_schema.tables",
                    "row_estimate",
                )],
                properties: std::collections::BTreeMap::from([("object_type".into(), "table".into())]),
            },
        };
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            "information_schema.tables",
            rec.catalog.key().unwrap(),
            culprit_core::ObservationBody::CatalogCounters(Box::new(rec)),
        ))
    };
    let tbl_cap = capture(
        my_snap(SnapshotDataset::Tables, "information_schema.tables", 2),
        vec![my_tbl("accounts", 10_000), my_tbl("orders", 200_000)],
        320,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::OperationalSamples,
    )
    .await;

    let my_col = |table: &str, name: &str, dtype: &str, ord: &str, coll: Option<&str>| {
        let mut props = std::collections::BTreeMap::from([
            ("table_name".into(), table.into()),
            ("name".into(), name.into()),
            ("data_type".into(), dtype.into()),
            ("nullable".into(), "NO".into()),
            ("extra".into(), "".into()),
            ("ordinal".into(), ord.into()),
        ]);
        if let Some(c) = coll {
            props.insert("collation_name".into(), c.into());
        }
        let def = NativeCatalogDefinition {
            identity: NativeIdentity::new(format!("[\"{table}\",\"{name}\"]")).qualified("schema", "shop"),
            object_type: "column".into(),
            properties: props,
            definition: None,
            predicate: None,
        };
        TelemetryRecord::ObjectDefinition(
            ObjectDefinitionRecord::new(
                "information_schema.columns".into(),
                ObjectDefinitionFact::NativeCatalog(Box::new(def)),
            )
            .unwrap(),
        )
    };
    // Dominant collation is `utf8mb4_0900_ai_ci` (3 columns); `orders.account_code` uses `utf8mb4_bin`.
    let col_cap = capture(
        my_snap(SnapshotDataset::Columns, "information_schema.columns", 4),
        vec![
            my_col("accounts", "code", "varchar(64)", "1", Some("utf8mb4_0900_ai_ci")),
            my_col("accounts", "label", "varchar(120)", "2", Some("utf8mb4_0900_ai_ci")),
            my_col("orders", "account_code", "varchar(64)", "1", Some("utf8mb4_bin")),
            my_col("orders", "email", "varchar(120)", "2", Some("utf8mb4_0900_ai_ci")),
        ],
        321,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let fk_def = NativeCatalogDefinition {
        identity: NativeIdentity::new("[\"orders\",\"orders_account_fk\",\"account_code\"]")
            .qualified("schema", "shop"),
        object_type: "foreign-key-column".into(),
        properties: std::collections::BTreeMap::from([
            ("table_name".into(), "orders".into()),
            ("name".into(), "orders_account_fk".into()),
            ("column_name".into(), "account_code".into()),
            ("ref_schema".into(), "shop".into()),
            ("ref_table".into(), "accounts".into()),
            ("ref_column".into(), "code".into()),
            ("delete_rule".into(), "NO ACTION".into()),
            ("ordinal".into(), "1".into()),
        ]),
        definition: None,
        predicate: None,
    };
    let fk_cap = capture(
        my_snap(SnapshotDataset::ForeignKeys, "information_schema.key_column_usage", 1),
        vec![TelemetryRecord::ObjectDefinition(
            ObjectDefinitionRecord::new(
                "information_schema.key_column_usage".into(),
                ObjectDefinitionFact::NativeCatalog(Box::new(fk_def)),
            )
            .unwrap(),
        )],
        322,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let my_idx = |table: &str, name: &str, col: Option<&str>| {
        let id = NativeIdentity::new(format!("[\"{table}\",\"{name}\",\"1\"]")).qualified("schema", "shop");
        let mut props = std::collections::BTreeMap::from([
            ("table_name".into(), table.into()),
            ("index_name".into(), name.into()),
            ("non_unique".into(), "1".into()),
            ("seq".into(), "1".into()),
            ("collation".into(), "A".into()),
            ("index_type".into(), "BTREE".into()),
            ("visible".into(), "YES".into()),
        ]);
        if let Some(c) = col {
            props.insert("column_name".into(), c.into());
        }
        let rec = NativeCatalogCounters {
            catalog: NativeCatalogDefinition {
                identity: id.clone(),
                object_type: "index-column".into(),
                properties: props,
                definition: None,
                predicate: None,
            },
            counters: NativeCounterSet {
                ratios: vec![],
                ratio_gaps: vec![],
                identity: id,
                scope: MeasurementScope::Database,
                counters: vec![],
                properties: std::collections::BTreeMap::from([("object_type".into(), "index-column".into())]),
            },
        };
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            "information_schema.statistics",
            rec.catalog.key().unwrap(),
            culprit_core::ObservationBody::CatalogCounters(Box::new(rec)),
        ))
    };
    // Includes both an index backing `account_code` AND a functional index (`column_name` absent).
    let idx_cap = capture(
        my_snap(SnapshotDataset::Indexes, "information_schema.statistics", 2),
        vec![
            my_idx("orders", "orders_account_idx", Some("account_code")),
            my_idx("orders", "orders_lower_email_idx", None),
        ],
        323,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::OperationalSamples,
    )
    .await;

    let gold = policy()
        .synthesize_captures(&fk_cap, &[&tbl_cap, &col_cap, &idx_cap], "2020-01-01T12:02:00Z", &display())
        .unwrap();
    gold.validate().unwrap();
    let mismatches: Vec<_> =
        gold.findings.iter().filter(|f| f.finding.id.starts_with("unindexed-fk:type-mismatch:")).collect();
    assert_eq!(mismatches.len(), 1, "mixed MySQL collation must trigger FK type mismatch: {:#?}", gold.findings);

    let fk_orig = fk_cap.verified_original().unwrap();
    let tbl_orig = tbl_cap.verified_original().unwrap();
    let col_orig = col_cap.verified_original().unwrap();
    let idx_orig = idx_cap.verified_original().unwrap();
    let retained = crate::collected_evidence::analyze_catalog_originals_in(
        &fk_orig,
        &[&fk_orig, &tbl_orig, &col_orig, &idx_orig],
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
        crate::fixture_admission::fixture_engine(fk_orig.source().target.engine()),
    )
    .unwrap();
    assert!(retained.issues.is_empty(), "functional MySQL index must not poison Indexes: {:?}", retained.issues);
    assert_eq!(retained.report.snapshot.foreign_keys[0].delete_rule, None, "NO ACTION normalizes to None");
    let live_equiv = crate::fixture_admission::analyze_fixture(retained.report.snapshot.clone());
    assert_eq!(
        retained.report.findings.iter().map(|f| &f.id).collect::<Vec<_>>(),
        live_equiv.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );

    // Supporting refs cite the FK, both tables, and ONLY the two participating FK columns (rows 0 and 2 of col_cap),
    // never unrelated columns `accounts.label` (row 1) or `orders.email` (row 3).
    let expected_refs = vec![
        fk_orig.reference(0).unwrap(),
        tbl_orig.reference(0).unwrap(),
        tbl_orig.reference(1).unwrap(),
        col_orig.reference(0).unwrap(),
        col_orig.reference(2).unwrap(),
    ];
    assert_eq!(mismatches[0].inputs, expected_refs);
}

#[tokio::test]
async fn yugabyte_archive_projects_docdb_tables_indexes_and_deduplicates_unvalidated_constraints() {
    use culprit_core::telemetry::*;
    use culprit_model::{
        catalog::{NativeCatalogCounters, NativeCatalogDefinition},
        coverage::StateSourceCoverage,
        identity::NativeIdentity,
        native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
        runtime_measurement::MeasurementValue,
        time::SourceContinuity,
    };
    use culprit_protocol::{CollectionTarget, SourcePartition};
    let db = DatabaseIdentity::server(engine_ids::YUGABYTE, "shop", "yb.example.invalid", 5433, None);
    let yb_snap = |dataset: SnapshotDataset, src: &str, records: u32| CollectionDescription {
        target: CollectionTarget::Database(db.clone()),
        partition: SourcePartition::Target,
        source: src.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records,
            sources: vec![StateSourceCoverage::collected(src.into(), records)],
        }),
    };

    let tbl_id = NativeIdentity::new("60000").qualified("database_oid", "16384").qualified("node", "yb-1:5433");
    let tbl_rec = NativeCatalogCounters {
        catalog: NativeCatalogDefinition {
            identity: tbl_id.clone(),
            object_type: "docdb-table".into(),
            properties: std::collections::BTreeMap::from([
                ("schema_name".into(), "public".into()),
                ("name".into(), "orders".into()),
                ("kind".into(), "r".into()),
                ("has_pk".into(), "true".into()),
            ]),
            definition: None,
            predicate: None,
        },
        counters: NativeCounterSet {
            ratios: vec![],
            ratio_gaps: vec![],
            identity: tbl_id,
            scope: MeasurementScope::Node,
            counters: vec![NativeCounterSample {
                value: MeasurementValue::Real(250_000.0),
                ..NativeCounterSample::gauge(
                    "estimated-rows",
                    0,
                    CounterUnit::Count,
                    MeasurementScope::Node,
                    "pg_class",
                    "reltuples",
                )
            }],
            properties: std::collections::BTreeMap::from([("object_type".into(), "docdb-table".into())]),
        },
    };
    let tbl_cap = capture(
        yb_snap(SnapshotDataset::Tables, "pg_class", 1),
        vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            "pg_class",
            tbl_rec.catalog.key().unwrap(),
            culprit_core::ObservationBody::CatalogCounters(Box::new(tbl_rec)),
        ))],
        330,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::OperationalSamples,
    )
    .await;

    let yb_col = |name: &str, dtype: &str, ord: &str| {
        let def = NativeCatalogDefinition {
            identity: NativeIdentity::new(format!("60000:{ord}"))
                .qualified("database_oid", "16384")
                .qualified("node", "yb-1:5433"),
            object_type: "column".into(),
            properties: std::collections::BTreeMap::from([
                ("relation_oid".into(), "60000".into()),
                ("schema_name".into(), "public".into()),
                ("table_name".into(), "orders".into()),
                ("column_name".into(), name.into()),
                ("data_type".into(), dtype.into()),
                ("nullable".into(), "false".into()),
                ("ordinal".into(), ord.into()),
            ]),
            definition: None,
            predicate: None,
        };
        TelemetryRecord::ObjectDefinition(
            ObjectDefinitionRecord::new("pg_attribute".into(), ObjectDefinitionFact::NativeCatalog(Box::new(def)))
                .unwrap(),
        )
    };
    let col_cap = capture(
        yb_snap(SnapshotDataset::Columns, "pg_attribute", 2),
        vec![yb_col("id", "bigint", "1"), yb_col("account_id", "integer", "2")],
        331,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let yb_idx = |oid: &str, name: &str, primary: &str, keys: &str, key_opc: Option<&str>| {
        let id = NativeIdentity::new(oid).qualified("database_oid", "16384").qualified("node", "yb-1:5433");
        let mut props = std::collections::BTreeMap::from([
            ("schema_name".into(), "public".into()),
            ("name".into(), name.into()),
            ("table_name".into(), "orders".into()),
            ("relation_oid".into(), "60000".into()),
            ("access_method".into(), "lsm".into()),
            ("primary".into(), primary.into()),
            ("unique".into(), primary.into()),
            ("ready".into(), "true".into()),
            ("valid".into(), "true".into()),
            ("key_numbers".into(), keys.into()),
            ("key_count".into(), "1".into()),
            ("attribute_count".into(), "1".into()),
            ("options".into(), "0".into()),
        ]);
        if let Some(opc) = key_opc {
            props.insert("key_opclasses".into(), opc.into());
        }
        let rec = NativeCatalogCounters {
            catalog: NativeCatalogDefinition {
                identity: id.clone(),
                object_type: "docdb-index".into(),
                properties: props,
                definition: None,
                predicate: None,
            },
            counters: NativeCounterSet {
                ratios: vec![],
                ratio_gaps: vec![],
                identity: id,
                scope: MeasurementScope::Node,
                counters: vec![],
                properties: std::collections::BTreeMap::from([("object_type".into(), "docdb-index".into())]),
            },
        };
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            "pg_index",
            rec.catalog.key().unwrap(),
            culprit_core::ObservationBody::CatalogCounters(Box::new(rec)),
        ))
    };
    let idx_cap = capture(
        yb_snap(SnapshotDataset::Indexes, "pg_index", 3),
        vec![
            yb_idx("60001", "orders_pkey", "true", "1", Some("")),
            yb_idx("60002", "orders_acct_idx", "false", "2", Some("")),
            yb_idx("60003", "orders_acct_dup_idx", "false", "2", Some("")),
        ],
        332,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::OperationalSamples,
    )
    .await;

    let fk_def = NativeCatalogDefinition {
        identity: NativeIdentity::new("60010").qualified("database_oid", "16384").qualified("node", "yb-1:5433"),
        object_type: "foreign-key".into(),
        properties: std::collections::BTreeMap::from([
            ("name".into(), "orders_account_fk".into()),
            ("schema_name".into(), "public".into()),
            ("table_name".into(), "orders".into()),
            ("ref_schema".into(), "public".into()),
            ("ref_table".into(), "orders".into()),
            ("columns".into(), "[\"account_id\"]".into()),
            ("ref_columns".into(), "[\"id\"]".into()),
            ("validated".into(), "false".into()),
        ]),
        definition: None,
        predicate: None,
    };
    let fk_cap = capture(
        yb_snap(SnapshotDataset::ForeignKeys, "pg_constraint", 1),
        vec![TelemetryRecord::ObjectDefinition(
            ObjectDefinitionRecord::new("pg_constraint".into(), ObjectDefinitionFact::NativeCatalog(Box::new(fk_def)))
                .unwrap(),
        )],
        333,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let ck_def = NativeCatalogDefinition {
        identity: NativeIdentity::new("60010").qualified("database_oid", "16384").qualified("node", "yb-1:5433"),
        object_type: "constraint".into(),
        properties: std::collections::BTreeMap::from([
            ("name".into(), "orders_account_fk".into()),
            ("schema_name".into(), "public".into()),
            ("table_name".into(), "orders".into()),
            ("constraint_type".into(), "f".into()),
            ("validated".into(), "false".into()),
            ("inheritance_child".into(), "true".into()),
        ]),
        definition: None,
        predicate: None,
    };
    let ck_cap = capture(
        yb_snap(SnapshotDataset::CheckConstraints, "pg_constraint", 1),
        vec![TelemetryRecord::ObjectDefinition(
            ObjectDefinitionRecord::new("pg_constraint".into(), ObjectDefinitionFact::NativeCatalog(Box::new(ck_def)))
                .unwrap(),
        )],
        334,
        "2020-01-01T10:00:00Z",
        EvidenceFamily::ObjectDefinitions,
    )
    .await;

    let idx_orig = idx_cap.verified_original().unwrap();
    let tbl_orig = tbl_cap.verified_original().unwrap();
    let col_orig = col_cap.verified_original().unwrap();
    let fk_orig = fk_cap.verified_original().unwrap();
    let ck_orig = ck_cap.verified_original().unwrap();
    let retained = crate::collected_evidence::analyze_catalog_originals_in(
        &idx_orig,
        &[&idx_orig, &tbl_orig, &col_orig, &fk_orig, &ck_orig],
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
        crate::fixture_admission::fixture_engine(idx_orig.source().target.engine()),
    )
    .unwrap();
    assert!(retained.issues.is_empty(), "{:?}", retained.issues);
    assert_eq!(retained.report.snapshot.tables.len(), 1);
    assert_eq!(retained.report.snapshot.tables[0].kind.as_deref(), Some("docdb"));
    assert_eq!(retained.report.snapshot.indexes.len(), 3);
    assert!(retained.report.snapshot.indexes[0].is_clustered, "YSQL primary key is clustered");
    assert_eq!(
        retained.report.snapshot.constraints.len(),
        1,
        "same NOT VALID FK in ForeignKeys and CheckConstraints must not be emitted twice"
    );
    assert!(!retained.report.snapshot.constraints[0].inheritance_child);
    assert!(
        !retained.report.findings.iter().any(|f| f.check == "duplicate-index" || f.check == "unindexed-fk"),
        "LSM indexes without docdb hash sharding metadata must never be assumed redundant or unindexed"
    );
    assert_eq!(
        retained.report.assessments.iter().find(|a| a.check == "duplicate-index").unwrap().status,
        culprit_model::check_evidence::CheckStatus::Unavailable,
        "without yb_table_properties sharding metadata, index checks must report Unavailable rather than Assessed"
    );
    assert!(retained.report.findings.iter().any(|f| f.check == "untrusted-constraint"));
}

async fn postgres_setting(
    target: CollectionTarget,
    seq: u64,
    from: &str,
    until: &str,
    work_mem_kb: &str,
) -> EvidenceCapture {
    use culprit_core::telemetry::*;
    use culprit_model::identity::{SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::NativeReadContext;
    let pg_member = SharedResourceIdentity {
        engine: engine_ids::POSTGRES,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("pg_control_system"),
        native: NativeIdentity::new("pg-sys-1"),
    };
    let pg_part = SourcePartition::InstanceLocal { member: Some(pg_member), epoch: Some("boot-1".into()) };
    let exec = NativeReadContext {
        target: target.clone(),
        partition: pg_part,
        observed_from: from.into(),
        observed_until: until.into(),
        database_writable: Some(true),
    };
    let source = CollectionDescription {
        target,
        partition: SourcePartition::Target,
        source: "postgres-settings".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::Settings,
                observed_from: from.into(),
                observed_until: until.into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected("pg_settings".into(), 1)],
            },
            header: Some(SnapshotCaptureHeader::Acquisition {
                execution: Box::new(exec),
                settings_context: Some(NativeSettingsContext {
                    format: NativeSettingsFormat::PostgresSettings,
                    version: "160004".into(),
                }),
            }),
            scope: None,
        },
    };
    let row = TelemetryRecord::Setting(SettingObservation {
        source: "pg_settings".into(),
        namespace: "pg_catalog.pg_settings".into(),
        name: "work_mem".into(),
        scope: MeasurementScope::Server,
        nature: SettingNature::Configuration,
        value: None,
        value_in_use: Some(work_mem_kb.into()),
        value_for_secondary: None,
        unit: Some("kB".into()),
        native_context: Some("user".into()),
        native_source: Some("configuration file".into()),
        pending_restart: Some(false),
        native_is_default: None,
        default_value: Some("4096".into()),
        default_source: SettingDefaultSource::NativeValue,
    });
    capture(source, vec![row], seq, from, EvidenceFamily::SettingObservations).await
}

#[tokio::test]
async fn evaluated_settings_and_job_runs_share_one_order_without_losing_an_empty_comparison() {
    use crate::capture_fixtures::job_executions::{JobExecutionCase, job_execution_evidence};
    use culprit_model::events::EventKind;

    let (mut source, records) = job_execution_evidence(JobExecutionCase::TimescaleFailed);
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.incarnation = Some("16384".into());
    let jobs = capture(source, records, 875, "2026-11-15T12:00:02Z", EvidenceFamily::OperationalSamples).await;
    let target = &jobs.source().target;
    let earlier = postgres_setting(target.clone(), 876, "2026-11-15T10:00:00Z", "2026-11-15T10:00:01Z", "4096").await;
    for (value, changed) in [("16384", true), ("4096", false)] {
        let later = postgres_setting(target.clone(), 877, "2026-11-15T11:00:00Z", "2026-11-15T11:00:01Z", value).await;
        let reply =
            policy().synthesize_captures(&jobs, &[&later, &earlier], "2026-11-22T10:01:00Z", &display()).unwrap();
        reply.validate().unwrap();
        assert!(matches!(
            reply.description.change_evaluations.as_slice(),
            [
                DerivedChangeEvaluation::Settings { previous_input: 2, current_input: 1, .. },
                DerivedChangeEvaluation::JobExecutions { input: 0, .. }
            ]
        ));
        let mut rows = reply.changes.iter();
        if changed {
            let setting = rows.next().unwrap();
            assert_eq!(setting.change.kind, EventKind::Setting);
            assert_eq!(
                setting.inputs,
                [
                    earlier.verified_original().unwrap().reference(0).unwrap(),
                    later.verified_original().unwrap().reference(0).unwrap()
                ]
            );
        }
        let job = rows.next().unwrap();
        assert_eq!(job.change.kind, EventKind::JobExecution);
        assert_eq!(job.inputs[0].capture_ref(), *jobs.verified_original().unwrap().original());
        assert!(rows.next().is_none());
    }
}

#[tokio::test]
async fn postgres_and_mysql_settings_history_and_companion_catalogs_project_through_shared_catalog_context() {
    use culprit_core::telemetry::*;
    use culprit_model::{
        coverage::StateSourceCoverage,
        derived_diagnosis::DerivedOutputCoverage,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        time::SourceContinuity,
    };
    use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

    // 1. PostgreSQL SnapshotAcquisition Settings comparison + companion CatalogContext
    let pg_db = DatabaseIdentity::server(engine_ids::POSTGRES, "shop", "pg.example.invalid", 5432, None);
    let pg_s1 =
        postgres_setting(pg_db.clone().into(), 400, "2020-01-01T10:00:00Z", "2020-01-01T10:00:01Z", "4096").await;
    let pg_s2 = postgres_setting(pg_db.into(), 401, "2020-01-01T11:00:00Z", "2020-01-01T11:00:01Z", "16384").await;
    let pg_gold = policy().synthesize_captures(&pg_s2, &[&pg_s1], "2020-01-01T12:02:00Z", &display()).unwrap();
    pg_gold.validate().unwrap();
    assert_eq!(pg_gold.description.output_coverage.changes, DerivedOutputCoverage::Evaluated);
    assert!(
        pg_gold.changes.iter().any(|c| c.change.object.as_deref() == Some("work_mem")),
        "PostgreSQL settings history must emit work_mem change: {:?}",
        pg_gold.changes
    );

    // Companion catalog context on PostgreSQL: s1 acts as companion Settings to s2
    let pg_s1_orig = pg_s1.verified_original().unwrap();
    let pg_s2_orig = pg_s2.verified_original().unwrap();
    let pg_ctx = CatalogContext::from_originals_in(
        &pg_s2_orig,
        &[&pg_s2_orig, &pg_s1_orig],
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();
    assert!(pg_ctx.settings_complete(), "PostgreSQL companion settings must project cleanly: {:?}", pg_ctx.issues());

    // 2. MySQL SnapshotAcquisition Settings comparison
    let my_db = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.example.invalid", 3306, None);
    let my_member = SharedResourceIdentity {
        engine: engine_ids::MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("server_uuid"),
        native: NativeIdentity::new("mysql-uuid-1"),
    };
    let my_part = SourcePartition::InstanceLocal { member: Some(my_member), epoch: Some("boot-1".into()) };
    let my_settings_cap = |seq: u64, from: &'static str, until: &'static str, pool_bytes: &'static str| {
        let target = CollectionTarget::Database(my_db.clone());
        let exec = NativeReadContext {
            target: target.clone(),
            partition: my_part.clone(),
            observed_from: from.into(),
            observed_until: until.into(),
            database_writable: Some(true),
        };
        let source = CollectionDescription {
            target,
            partition: SourcePartition::Target,
            source: "mysql-settings".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Snapshot {
                snapshot: StateSnapshotDescription {
                    dataset: SnapshotDataset::Settings,
                    observed_from: from.into(),
                    observed_until: until.into(),
                    records: 1,
                    sources: vec![StateSourceCoverage::collected("global-variables".into(), 1)],
                },
                header: Some(SnapshotCaptureHeader::Acquisition {
                    execution: Box::new(exec),
                    settings_context: Some(NativeSettingsContext {
                        format: NativeSettingsFormat::MysqlGlobalVariables,
                        version: "8.0.36".into(),
                    }),
                }),
                scope: None,
            },
        };
        let global = culprit_mysql_knowledge::settings::GlobalVariableReading::new(
            culprit_mysql_knowledge::reads::Flavor::Mysql,
            "innodb_buffer_pool_size",
            Some(pool_bytes.into()),
        )
        .unwrap();
        let row = TelemetryRecord::Setting(global.into_observation().unwrap());
        capture(source, vec![row], seq, from, EvidenceFamily::SettingObservations)
    };
    let my_s1 = my_settings_cap(402, "2020-01-01T10:00:00Z", "2020-01-01T10:00:01Z", "134217728").await;
    let my_s2 = my_settings_cap(403, "2020-01-01T11:00:00Z", "2020-01-01T11:00:01Z", "268435456").await;
    let my_gold = policy().synthesize_captures(&my_s2, &[&my_s1], "2020-01-01T12:02:00Z", &display()).unwrap();
    my_gold.validate().unwrap();
    assert_eq!(my_gold.description.output_coverage.changes, DerivedOutputCoverage::Evaluated);
    assert!(
        my_gold.changes.iter().any(|c| c.change.object.as_deref() == Some("innodb_buffer_pool_size")),
        "MySQL settings history must emit innodb_buffer_pool_size change: {:?}",
        my_gold.changes
    );
}

#[tokio::test]
async fn a_column_cannot_be_exported_or_reopened_under_another_definition_dataset() {
    use culprit_core::telemetry::ExportedRecord;

    let query = query().await;
    let primary = query.verified_original().unwrap();
    let (source, mut rows) = column_rows(&primary, "2020-01-01T10:02:00Z");
    let row = rows.pop().unwrap();
    let capture = culprit_model::CaptureIdentity { observation_id: "catalog-definition".into(), revision: None };
    let engine = crate::fixture_admission::fixture_engine(source.target.engine());

    let column = ExportedRecord::new_in(&source, &capture, row.clone(), engine).unwrap();
    column.record.validate_retained_native_row(&source).unwrap();
    let TelemetryRecord::ObjectDefinition(definition) = &column.record else { panic!("column definition") };
    let expected = source
        .partition
        .scoped_id(
            "object-definition-v1",
            &source.target,
            &source.source,
            &(&definition.source, &definition.key, &definition.version),
        )
        .unwrap();
    assert_eq!(column.record_id, Some(expected));

    let mut other = source;
    let SourceObservation::Snapshot { snapshot, .. } = &mut other.observation else { panic!("catalog snapshot") };
    snapshot.dataset = SnapshotDataset::ForeignKeys;
    assert!(snapshot.accepts(row.stream(), &definition.source));
    assert!(other.partition_is_consistent());
    assert!(column.record.validate_retained_native_row(&other).is_err());
    assert!(ExportedRecord::new_in(&other, &capture, row, engine).is_err());
}

#[tokio::test]
async fn measured_catalog_rows_cannot_claim_a_different_operational_dataset() {
    use culprit_core::telemetry::ExportedRecord;
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let (source, mut rows) = table_rows(&primary, "2020-01-01T10:02:00Z", false);
    let row = rows.pop().unwrap();
    let capture = culprit_model::CaptureIdentity { observation_id: "catalog-measurement".into(), revision: None };
    let engine = crate::fixture_admission::fixture_engine(source.target.engine());

    let table = ExportedRecord::new_in(&source, &capture, row.clone(), engine).unwrap();
    table.record.validate_retained_native_row(&source).unwrap();
    let mut other = source;
    let SourceObservation::Snapshot { snapshot, .. } = &mut other.observation else { panic!("catalog snapshot") };
    snapshot.dataset = SnapshotDataset::Indexes;
    assert!(snapshot.accepts(row.stream(), culprit_model::coverage::sources::TABLES));
    assert!(other.partition_is_consistent());
    assert!(ExportedRecord::new_in(&other, &capture, row, engine).is_err());
    assert!(table.record.validate_retained_native_row(&other).is_err());
}
