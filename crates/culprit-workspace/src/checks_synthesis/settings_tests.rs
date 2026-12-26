//! Authenticated native Settings inputs use the same pure and canonical Gold path without a provider feature.

use culprit_postgres_knowledge::settings::cohort::PostgresSettingsAcquisition;
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};

use super::*;
use culprit_core::SnapshotDraft;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::ObjectRecoveryReader;
use culprit_model::plan::digest;
use culprit_model::{
    MeasurementScope, Severity,
    check_evidence::CheckStatus,
    coverage::StateSourceCoverage,
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedContextIssue, DerivedDisplayContext, DerivedGuidance, DerivedOutputCoverage,
    },
    identity::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    platform::Platform,
    time::SourceContinuity,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition, derived_diagnosis::DerivedFindingScope};

use crate::capture_fixtures::ReadOnlyFixture;
use crate::capture_fixtures::settings_findings::SettingsFindingCase as Case;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::delivery::recovery::reopen;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const RECORDED_AT: &str = "2020-01-01T12:02:00Z";
fn display() -> DerivedDisplayContext {
    DerivedDisplayContext {
        connection_alias: "Approved native settings alias".into(),
        environment: None,
        database_name: None,
    }
}
fn policy() -> ChecksSynthesizer {
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "controlled-native-settings-rules-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
}
async fn read(source: CollectionDescription, records: Vec<TelemetryRecord>, family: EvidenceFamily) -> EvidenceCapture {
    static NEXT_CAPTURE: AtomicU64 = AtomicU64::new(8_000_000);
    let sequence = NEXT_CAPTURE.fetch_add(1, Ordering::SeqCst);
    let fixture =
        ReadOnlyFixture::capture_at(source, records, sequence, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
    let transport = fixture.transport();
    let recovery = ObjectRecoveryReader::open(transport.clone(), fixture.contract).await.unwrap();
    let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    let reader = EvidenceReader::new(fixture.store, Arc::new(ProjectionIndexes::new(transport)));
    reader.read_capture(&range, &[family], EvidenceReadBudget::default(), None).await.unwrap()
}
async fn captured(case: Case) -> EvidenceCapture {
    let (source, records) = crate::capture_fixtures::settings_findings::settings_finding_evidence(case);
    read(source, records, EvidenceFamily::SettingObservations).await
}
fn autovacuum(output: &DerivedDiagnosis) -> Option<&DerivedFinding> {
    output.findings.iter().find(|row| row.finding.check == "config" && row.finding.subject.name == "autovacuum")
}

#[tokio::test]
async fn canonical_server_setting_reaches_existing_config_check_and_gold_without_a_workload_or_executable_fix() {
    let capture = captured(Case::Disabled).await;
    assert!(capture.is_read_complete());
    assert!(capture.source().target.database().unwrap().incarnation.is_none());
    assert_eq!(capture.source().partition, SourcePartition::Target);
    let before = serde_json::to_vec(capture.source()).unwrap();
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let finding = autovacuum(&output).expect("actual builtin ConfigCheck finding");
    assert_eq!(finding.finding.title, culprit_model::t!("check.config.autovacuum.title"));
    assert_eq!(finding.finding.summary, culprit_model::t!("check.config.autovacuum.summary"));
    assert!(finding.finding.fix.as_ref().unwrap().sql.is_none());
    assert_eq!(finding.guidance, DerivedGuidance::HistoricalRequiresFreshVerification);
    assert_eq!(finding.case.status, DerivedAttributionStatus::PartConfirmed);
    let [part] = finding.case.participants.parts.as_slice() else { panic!("the setting") };
    assert_eq!(part.name(), finding.finding.subject.name);
    assert!(finding.case.participants.entries.is_empty());
    assert_eq!(finding.inputs, vec![capture.verified_original().unwrap().reference(0).unwrap()]);
    assert!(matches!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated));
    let [assessment] = output.description.finding_evaluations.assessments.as_slice() else { panic!() };
    assert_eq!(assessment.scope, DerivedFindingScope::Settings);
    assert_eq!(assessment.input, 0);
    assert!(assessment.catalog_inputs.is_empty());
    assert!(output.description.finding_evaluations.checks.iter().any(|state| state.status == CheckStatus::Unavailable));
    assert_eq!(serde_json::to_vec(capture.source()).unwrap(), before);
    let rendered = serde_json::to_string(&output).unwrap();
    for private in ["fixture.invalid", "native-pg-system", "native-pg-member"] {
        assert!(!rendered.contains(private));
    }
}

#[tokio::test]
async fn enabled_null_session_partial_empty_and_unknown_native_values_keep_explicit_settings_assessment() {
    for case in Case::ALL {
        let capture = captured(case).await;
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        assert_eq!(autovacuum(&output).is_some(), matches!(case, Case::Disabled | Case::Partial), "{case:?}");
        let inventory = &output.description.finding_evaluations;
        assert_eq!(inventory.assessment_count, 1, "{case:?}");
        assert_eq!(inventory.assessments[0].scope, DerivedFindingScope::Settings);
        assert!(
            inventory
                .checks
                .iter()
                .any(|state| matches!(state.status, CheckStatus::Unavailable | CheckStatus::InsufficientEvidence))
        );
        if matches!(case, Case::NullValue | Case::SessionOnly | Case::Partial | Case::UnknownNature | Case::ReadOnly) {
            assert!(
                inventory.assessments[0]
                    .limitations
                    .contains(&culprit_model::derived_diagnosis::CollectedAnalysisLimit::MissingSettings)
            );
        }
        assert!(output.description.input_read_complete, "native population coverage is independent of selected EOF");
    }
}

struct SettingsWitness(Arc<AtomicBool>);
impl culprit_core::analysis::pipeline::Prepare for SettingsWitness {
    fn name(&self) -> &str {
        "native settings pipeline witness"
    }
    fn prepare_in_roster(
        &self,
        snapshot: &mut SnapshotDraft,
        _: culprit_core::analysis::PrepareContext<'_>,
    ) -> culprit_model::error::Result<()> {
        assert!(snapshot.workload.is_none());
        assert!(snapshot.tables.is_empty() && snapshot.indexes.is_empty());
        assert!(snapshot.server.capabilities.is_empty());
        assert!(snapshot.server.cloud.is_none() && snapshot.server.platform.is_none());
        assert_eq!(snapshot.setting("autovacuum").unwrap().value, "off");
        self.0.store(true, Ordering::SeqCst);
        Ok(())
    }
}
#[tokio::test]
async fn installed_prepare_checks_and_rules_remain_the_single_settings_analysis_owner() {
    let capture = captured(Case::Disabled).await;
    let entered = Arc::new(AtomicBool::new(false));
    let pipeline = culprit_core::analysis::Pipeline::builtin()
        .with_prepare(Arc::new(SettingsWitness(entered.clone())))
        .with_check_in(
            Arc::new(super::test_support::CaptureFinding { too_large: false }),
            culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
        );
    let policy = ChecksSynthesizer::new_in(
        Arc::new(pipeline),
        "installed-settings-rules-9",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let output = policy.synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    assert!(entered.load(Ordering::SeqCst));
    assert!(autovacuum(&output).is_some());
    assert!(output.findings.iter().any(|row| row.finding.check == "controlled-capture"));
    assert_eq!(output.description.rules_version, "installed-settings-rules-9");
}

#[tokio::test]
async fn raw_target_snapshot_without_captured_acquisition_cannot_borrow_member_or_role_from_context() {
    let (mut source, records) = crate::capture_fixtures::settings_findings::settings_finding_evidence(Case::Disabled);
    let header = source.observation.snapshot().unwrap().clone();
    source.observation = SourceObservation::plain_snapshot(header);
    let unqualified = read(source, records, EvidenceFamily::SettingObservations).await;
    let qualified = captured(Case::Disabled).await;
    let output = policy().synthesize_captures(&unqualified, &[&qualified], RECORDED_AT, &display()).unwrap();
    assert!(output.findings.is_empty());
    assert!(matches!(output.description.output_coverage.findings, DerivedOutputCoverage::ContextUnavailable { .. }));
    assert_eq!(output.description.finding_evaluations.assessment_count, 0);
}

#[tokio::test]
async fn settings_output_stays_english_restores_reader_locale_and_does_not_publish_session_values() {
    let (mut source, mut records) =
        crate::capture_fixtures::settings_findings::settings_finding_evidence(Case::Disabled);
    let TelemetryRecord::Setting(mut session) = records[0].clone() else { panic!() };
    session.name = "application_name".into();
    session.scope = MeasurementScope::Session;
    session.value_in_use = Some("raw-session-private-canary".into());
    records.push(TelemetryRecord::Setting(session));
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::Acquisition { .. }), scope: None } =
        &mut source.observation
    else {
        panic!()
    };
    snapshot.records = 2;
    snapshot.sources[0] = StateSourceCoverage::collected("pg_settings".into(), 2);
    let capture = read(source, records, EvidenceFamily::SettingObservations).await;
    let output = culprit_model::i18n::scope("fr", || {
        let before = culprit_model::i18n::current().code.clone();
        let result = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        assert_eq!(culprit_model::i18n::current().code, before);
        result
    });
    assert_eq!(output.description.language, "en");
    let english = culprit_model::i18n::scope("en", || culprit_model::t!("check.config.autovacuum.title"));
    assert_eq!(autovacuum(&output).unwrap().finding.title, english);
    assert!(!serde_json::to_string(&output).unwrap().contains("raw-session-private-canary"));
    assert!(serde_json::to_string(&capture.records()[1].row().record).unwrap().contains("raw-session-private-canary"));
}

#[tokio::test]
async fn a_settings_capture_cannot_erase_or_supply_unresolved_original_query_history_findings() {
    let (source, mut records) = crate::capture_fixtures::queries::query_evidence();
    records
        .retain(|record| !matches!(record, TelemetryRecord::QueryDefinition(_) | TelemetryRecord::PlanDefinition(_)));
    for record in &mut records {
        let key = match record {
            TelemetryRecord::QueryRuntime(row) => &mut row.key,
            TelemetryRecord::QueryWaits(row) => &mut row.key,
            _ => continue,
        };
        // Native identities survive unavailable definitions; a capture cannot declare exported IDs it omitted.
        for reference in [&mut key.references.query, &mut key.references.plan].into_iter().flatten() {
            reference.definition_id = None;
        }
    }
    let fixture =
        ReadOnlyFixture::capture_at(source, records, 8_100_000, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
    let transport = fixture.transport();
    let recovery = ObjectRecoveryReader::open(transport.clone(), fixture.contract).await.unwrap();
    let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    let reader = EvidenceReader::new(fixture.store, Arc::new(ProjectionIndexes::new(transport)));
    let query = reader
        .read_capture(
            &range,
            &[
                EvidenceFamily::QueryDefinitions,
                EvidenceFamily::PlanDefinitions,
                EvidenceFamily::QueryRuntime,
                EvidenceFamily::QueryWaits,
            ],
            EvidenceReadBudget::default(),
            None,
        )
        .await
        .unwrap();
    let settings = captured(Case::Enabled).await;
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_check_in(
        Arc::new(super::test_support::CaptureFinding { too_large: false }),
        culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
    );
    let policy = ChecksSynthesizer::new_in(
        Arc::new(pipeline),
        "unchanged-unresolved-query-policy",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let before = policy.synthesize_captures(&query, &[], RECORDED_AT, &display()).unwrap();
    let after = policy.synthesize_captures(&query, &[&settings], RECORDED_AT, &display()).unwrap();
    assert_eq!(
        before.findings.iter().map(|row| &row.finding).collect::<Vec<_>>(),
        after.findings.iter().map(|row| &row.finding).collect::<Vec<_>>()
    );
    assert_eq!(before.description.finding_evaluations, after.description.finding_evaluations);
    assert!(after.findings.iter().any(|row| row.finding.check == "controlled-capture"));
    assert!(
        after
            .description
            .finding_evaluations
            .assessments
            .iter()
            .all(|assessment| matches!(assessment.scope, DerivedFindingScope::QueryHistory { .. }))
    );
    assert!(after.description.finding_evaluations.assessments.iter().any(|assessment| {
        assessment
            .limitations
            .contains(&culprit_model::derived_diagnosis::CollectedAnalysisLimit::MissingQueryDefinition)
    }));
}

#[tokio::test]
async fn native_readonly_role_stays_visible_and_never_becomes_a_primary_autovacuum_cause_or_fix() {
    let capture = captured(Case::ReadOnly).await;
    let context = capture.source().observation.snapshot_acquisition_context().unwrap();
    assert_eq!(context.database_writable, Some(false));
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    assert!(autovacuum(&output).is_none());
    assert!(output.description.context_issues.contains(&DerivedContextIssue::MaintenanceInactiveInRecovery));
    assert!(
        output.description.limitations().contains(&culprit_model::t!("engine.collected_analysis.recovery_settings"))
    );
    assert!(output.description.finding_evaluations.checks.iter().any(|state| state.check == "config"
        && matches!(state.status, CheckStatus::Unavailable | CheckStatus::InsufficientEvidence)));
    assert!(matches!(&capture.records()[0].row().record,
        TelemetryRecord::Setting(setting) if setting.value_in_use.as_deref() == Some("off")));
}

#[tokio::test]
async fn scan_shaped_and_retained_settings_use_one_role_policy_and_preserve_the_same_raw_native_cohort() {
    for case in [Case::Disabled, Case::ReadOnly] {
        let capture = captured(case).await;
        let original = capture.verified_original().unwrap();
        let pipeline = culprit_core::analysis::Pipeline::builtin();
        let retained = crate::collected_evidence::settings::analyze_settings_original_in(
            &original,
            &pipeline,
            crate::fixture_admission::fixture_roster(),
        )
        .unwrap();
        let snapshot = &retained.report.snapshot;
        let read = culprit_core::facts::postgres::settings_read(snapshot).unwrap();
        assert_eq!(read.observations.len(), capture.records().len());
        assert_eq!(read.observations[0].value_in_use.as_deref(), Some("off"));
        let PostgresSettingsAcquisition::Completed { context } = &read.acquisition else { panic!() };
        assert_eq!(context.as_ref(), capture.source().observation.snapshot_acquisition_context().unwrap());
        assert_eq!(snapshot.setting("autovacuum").unwrap().value, "off");
        let saved = serde_json::to_vec(snapshot).unwrap();
        let restored: SnapshotDraft = serde_json::from_slice(&saved).unwrap();
        let mut direct_snapshot = restored;
        // Neither a changed display value nor the safe-session flag can replace the original native role/value.
        direct_snapshot.settings.iter_mut().find(|setting| setting.name == "autovacuum").unwrap().value = "on".into();
        direct_snapshot.server.read_only_session = !matches!(case, Case::ReadOnly);
        let roster = crate::fixture_admission::fixture_roster();
        let owner = roster.require(&direct_snapshot.server.engine).unwrap();
        let direct = pipeline.run_admitted(direct_snapshot, roster, owner).unwrap();
        let configured = |report: &culprit_core::Report| {
            report
                .findings
                .iter()
                .find(|finding| finding.check == "config" && finding.subject.name == "autovacuum")
                .map(|finding| (finding.title.clone(), finding.summary.clone(), finding.severity))
        };
        assert_eq!(configured(&direct), configured(&retained.report));
        assert_eq!(configured(&direct).is_some(), matches!(case, Case::Disabled));
        if let Some(finding) = retained.report.findings.iter().find(|finding| finding.subject.name == "autovacuum") {
            assert!(finding.fix.as_ref().unwrap().sql.is_none());
        }
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        assert_eq!(autovacuum(&output).is_some(), matches!(case, Case::Disabled));
        output.validate().unwrap();
    }
}

fn mssql_settings(format: NativeSettingsFormat, version: &str) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let target: CollectionTarget =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "shop", "fixture.invalid", 1433, None)
            .into();
    let partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-mssql-host"),
            native: NativeIdentity::new("native-mssql-instance"),
        }),
        epoch: Some(digest(b"local-mssql-recovery-epoch")),
    };
    let execution = NativeReadContext {
        target: target.clone(),
        partition: partition.clone(),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        database_writable: Some(true),
    };
    let records = vec![
        TelemetryRecord::Setting(SettingObservation {
            source: culprit_mssql::read_sources::catalog::DATABASE_SETTINGS.id.into(),
            namespace: "sys.databases".into(),
            name: "compatibility_level".into(),
            scope: MeasurementScope::Database,
            nature: SettingNature::Configuration,
            value: Some("130".into()),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: None,
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }),
        TelemetryRecord::Setting(SettingObservation {
            source: culprit_mssql::read_sources::catalog::DATABASE_SETTINGS.id.into(),
            namespace: "sys.databases".into(),
            name: "is_read_committed_snapshot_on".into(),
            scope: MeasurementScope::Database,
            nature: SettingNature::Configuration,
            value: Some("0".into()),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: None,
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }),
        TelemetryRecord::Setting(SettingObservation {
            source: culprit_mssql::read_sources::catalog::SERVER_SETTINGS.id.into(),
            namespace: "sys.configurations".into(),
            name: "cost threshold for parallelism".into(),
            scope: MeasurementScope::Server,
            nature: SettingNature::Configuration,
            value: Some("5".into()),
            value_in_use: Some("5".into()),
            value_for_secondary: None,
            unit: None,
            native_context: None,
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: Some("5".into()),
            default_source: SettingDefaultSource::EngineSpec,
        }),
        TelemetryRecord::Setting(SettingObservation {
            source: culprit_mssql::read_sources::query_store::QUERY_STORE_SETTINGS.id.into(),
            namespace: "sys.database_query_store_options".into(),
            name: "actual_state_desc".into(),
            scope: MeasurementScope::Database,
            nature: SettingNature::Configuration,
            value: Some("OFF".into()),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: None,
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }),
        TelemetryRecord::Setting(SettingObservation {
            source: culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
            namespace: "sys.database_scoped_configurations".into(),
            name: "MAXDOP".into(),
            scope: MeasurementScope::Database,
            nature: SettingNature::Configuration,
            value: Some("0".into()),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: None,
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }),
    ];
    let source = CollectionDescription {
        target,
        partition,
        source: "settings-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::Settings,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: 5,
                sources: vec![
                    StateSourceCoverage::collected(
                        culprit_mssql::read_sources::catalog::DATABASE_SETTINGS.id.into(),
                        2,
                    ),
                    StateSourceCoverage::collected(culprit_mssql::read_sources::catalog::SERVER_SETTINGS.id.into(), 1),
                    StateSourceCoverage::collected(
                        culprit_mssql::read_sources::query_store::QUERY_STORE_SETTINGS.id.into(),
                        1,
                    ),
                    StateSourceCoverage::collected(culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(), 1),
                ],
            },
            header: Some(SnapshotCaptureHeader::Acquisition {
                execution: Box::new(execution),
                settings_context: Some(NativeSettingsContext { format, version: version.into() }),
            }),
            scope: None,
        },
    };
    (source, records)
}

#[tokio::test]
async fn retained_mssql_receipts_cannot_be_claimed_by_an_unrelated_field_named_after_a_finding() {
    let (source, mut records) = mssql_settings(NativeSettingsFormat::MssqlSettings, "16");
    let TelemetryRecord::Setting(unrelated) = &mut records[1] else { panic!() };
    unrelated.name = "query-store".into();
    let capture = read(source, records, EvidenceFamily::SettingObservations).await;
    let original = capture.verified_original().unwrap();
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let finding = output.findings.iter().find(|row| row.finding.id == "config:query-store").unwrap();
    assert_eq!(finding.inputs, vec![original.reference(3).unwrap()]);
}

/// The collector reads these settings on its own. So a report says it without anybody running a scan.
#[tokio::test]
async fn a_query_store_that_stopped_recording_is_a_finding_of_the_collector() {
    for (reason, severity, because) in [
        ("65536", Some(Severity::Medium), "it reached its size limit"),
        ("0", Some(Severity::Low), "Somebody may have set this on purpose"),
        ("8", None, "a readable secondary shows the history of its primary"),
        ("1", None, "the database itself is read-only"),
    ] {
        let (mut source, mut records) = mssql_settings(NativeSettingsFormat::MssqlSettings, "16");
        let TelemetryRecord::Setting(state) = &mut records[3] else { panic!() };
        state.value = Some("READ_ONLY".into());
        let mut why = state.clone();
        (why.name, why.value) = ("readonly_reason".into(), Some(reason.into()));
        records.push(TelemetryRecord::Setting(why));
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.records = 6;
        snapshot.sources[2] =
            StateSourceCoverage::collected(culprit_mssql::read_sources::query_store::QUERY_STORE_SETTINGS.id.into(), 2);
        let capture = read(source, records, EvidenceFamily::SettingObservations).await;
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        let found = output.findings.iter().find(|row| row.finding.id == "config:query-store").map(|row| &row.finding);
        assert_eq!(found.map(|finding| finding.severity), severity, "{reason}");
        assert!(found.is_none_or(|finding| finding.summary.contains(because)), "{reason}: {found:#?}");
    }
}

#[tokio::test]
async fn retained_mssql_settings_do_not_relabel_a_server_option_as_a_database_option() {
    let (source, mut records) = mssql_settings(NativeSettingsFormat::MssqlSettings, "16");
    let TelemetryRecord::Setting(server) = &mut records[2] else { panic!() };
    server.scope = MeasurementScope::Database;
    let capture = read(source, records, EvidenceFamily::SettingObservations).await;
    let original = capture.verified_original().unwrap();
    let result = crate::collected_evidence::settings::analyze_settings_original_in(
        &original,
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();
    assert!(result.report.snapshot.settings.iter().all(|setting| setting.name != "cost threshold for parallelism"));
    assert!(result.report.findings.iter().all(|finding| finding.subject.name != "cost-threshold-for-parallelism"));
}

#[tokio::test]
async fn retained_mssql_compatibility_levels_never_wrap_into_an_upgrade_recommendation() {
    for (level, expected) in [(140, true), (141, false), (u32::MAX, false)] {
        let (source, mut records) = mssql_settings(NativeSettingsFormat::MssqlSettings, "16");
        let TelemetryRecord::Setting(setting) = &mut records[0] else { panic!() };
        setting.value = Some(level.to_string());
        let capture = read(source, records, EvidenceFamily::SettingObservations).await;
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        let compatibility = output.findings.iter().find(|row| row.finding.subject.name == "compatibility-level");
        assert_eq!(compatibility.is_some(), expected, "level {level}");
        if let Some(finding) = compatibility {
            assert_eq!(finding.inputs, vec![capture.verified_original().unwrap().reference(0).unwrap()]);
        }
    }
}

#[tokio::test]
async fn mssql_and_managed_instance_settings_reach_config_check_with_row_lineage_and_no_executable_sql() {
    for (format, version) in
        [(NativeSettingsFormat::MssqlSettings, "16"), (NativeSettingsFormat::AzureSqlManagedInstanceSettings, "12")]
    {
        let (source, records) = mssql_settings(format, version);
        assert!(source.partition_is_consistent());
        let capture = read(source, records, EvidenceFamily::SettingObservations).await;
        let original = capture.verified_original().unwrap();
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        assert!(matches!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated));
        for (subject, ordinal) in [
            ("compatibility-level", 0),
            ("read-committed-snapshot", 1),
            ("cost-threshold-for-parallelism", 2),
            ("query-store", 3),
        ] {
            let finding = output
                .findings
                .iter()
                .find(|row| row.finding.check == "config" && row.finding.subject.name == subject)
                .unwrap_or_else(|| panic!("missing {subject} for {format:?}"));
            assert!(finding.finding.fix.as_ref().unwrap().sql.is_none());
            assert_eq!(finding.inputs, vec![original.reference(ordinal).unwrap()]);
        }
        let pipeline = culprit_core::analysis::Pipeline::builtin();
        let report = crate::collected_evidence::settings::analyze_settings_original_in(
            &original,
            &pipeline,
            crate::fixture_admission::fixture_roster(),
        )
        .unwrap()
        .report;
        let platform = (format == NativeSettingsFormat::AzureSqlManagedInstanceSettings)
            .then_some(Platform::AzureSqlManagedInstance);
        assert_eq!(report.snapshot.server.platform(), platform);
        assert!(culprit_core::facts::postgres::settings_read(&report.snapshot).is_none());

        let mut live_snapshot = report.evidence.as_ref().unwrap().input.as_ref().clone();
        let roster = crate::fixture_admission::fixture_roster();
        let owner = roster.require(&live_snapshot.server.engine).unwrap();
        live_snapshot.server.set_platform_in(platform, owner).unwrap();
        let live = crate::analysis::admitted(live_snapshot.into(), &[], roster, owner).unwrap();
        let query_store = |report: &culprit_core::Report| {
            let findings: Vec<_> =
                report.findings.iter().filter(|finding| finding.id == "config:query-store").collect();
            assert_eq!(findings.len(), 1);
            findings[0].clone()
        };
        let retained_finding = query_store(&report);
        assert!(retained_finding.fix.as_ref().unwrap().sql.is_none());
        let mut live_finding = query_store(&live);
        assert!(live_finding.fix.as_mut().unwrap().sql.take().is_some());
        assert!(
            live_finding.facts.case.take().is_some(),
            "what was retained gets its answer from the collector's rows"
        );
        assert_eq!(retained_finding, live_finding);
        assert_eq!(report.provenance.origin, culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput);
        let compatibility_summary = |report: &culprit_core::Report| {
            report
                .findings
                .iter()
                .find(|finding| finding.check == "config" && finding.subject.name == "compatibility-level")
                .unwrap()
                .summary
                .clone()
        };
        assert_eq!(
            (report.snapshot.server.cloud.as_deref(), compatibility_summary(&report)),
            (live.snapshot.server.cloud.as_deref(), compatibility_summary(&live)),
        );
    }
}

/// Azure SQL Database shows no server settings, and its capture belongs to the database and not to an instance.
#[tokio::test]
async fn the_saved_settings_of_an_azure_sql_database_are_judged_as_its_own() {
    let (mut source, mut records) = mssql_settings(NativeSettingsFormat::AzureSqlDatabaseSettings, "12");
    records
        .retain(|row| matches!(row, TelemetryRecord::Setting(setting) if setting.scope == MeasurementScope::Database));
    source.partition = SourcePartition::Target;
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.incarnation = Some("logical-guid".into());
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    execution.partition = SourcePartition::Target;
    execution.target = source.target.clone();
    snapshot.records = records.len() as u32;
    snapshot.sources.retain(|read| read.source != culprit_mssql::read_sources::catalog::SERVER_SETTINGS.id);
    let judged = async |records: Vec<TelemetryRecord>| {
        let capture = read(source.clone(), records, EvidenceFamily::SettingObservations).await;
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
        // The groups of the settings have names of their own, and none of them measures anything.
        let judged = &output.description.finding_evaluations.checks;
        let about = |check: &str| judged.iter().any(|state| state.check == check);
        assert!(about("config") && !about("replica-lag") && !about("slow-storage"));
        let subjects = output.findings.iter().filter(|row| row.finding.check == "config");
        subjects.map(|row| row.finding.subject.name.clone()).collect::<Vec<_>>()
    };

    let mut found = judged(records.clone()).await;
    found.sort();
    assert_eq!(found, ["compatibility-level", "query-store", "read-committed-snapshot"]);

    for (row, healthy) in records.iter_mut().zip(["170", "1", "READ_WRITE"]) {
        let TelemetryRecord::Setting(setting) = row else { panic!() };
        setting.value = Some(healthy.into());
    }
    assert!(judged(records).await.is_empty());
}

#[cfg(feature = "collector")]
mod compared;
mod global_variables;

mod server_version_pins;
