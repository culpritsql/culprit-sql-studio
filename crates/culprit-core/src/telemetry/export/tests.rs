use super::{
    CollectionDescription, DiagnosticCheckpointPart, PagedSnapshotDescription, SnapshotDataset, SourceObservation,
    TelemetryRecord,
};
use crate::Finding;
use crate::telemetry::DIAGNOSTIC_CONTROLLER_VERSION;
use crate::{DerivedChange, DerivedFinding};
use culprit_model::SourceContinuity;
use culprit_model::events::{EventKind, EventSource};
use culprit_model::{
    Severity,
    finding::{Actionability, Category, Confidence, Subject, SubjectKind},
};
use culprit_model::{derived_diagnosis::DerivedGuidance, identity::DatabaseIdentity};
use culprit_protocol::{CaptureExport, SourcePartition};

#[test]
fn normalization_defenses_require_the_source_for_activity_checkpoint_and_derived_rows() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = CollectionDescription {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "shop",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::paged(PagedSnapshotDescription {
            dataset: SnapshotDataset::Settings,
            observed_from: "2020-01-01T00:00:00Z".into(),
            sources: vec!["settings".into()],
        }),
    };
    let actor = crate::telemetry::activity::tests::request("42");
    let incident = crate::derived_diagnosis::tests::incident();
    let checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        target: source.target.clone(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        input: incident.revision_reference.capture_ref(),
        part: 0,
        parts: 1,
        episodes: vec![],
    };
    let check = culprit_model::CheckId::parse("fixture").unwrap();
    let finding = DerivedFinding {
        advice_engine: None,
        analysis_id: incident.analysis_id.clone(),
        database: incident.database.clone(),
        display: incident.display.clone(),
        finding: Finding {
            base: culprit_model::finding::Finding {
                id: culprit_model::FindingId::new(&check, "derived").unwrap(),
                check,
                category: Category::Queries,
                severity: Severity::Low,
                actionability: Actionability::Information,
                confidence: Confidence::High,
                title: "Derived finding".into(),
                summary: "Retained context".into(),
                subject: Subject { kind: SubjectKind::Database, name: "shop".into() },
                impact: Default::default(),
                metrics: vec![],
                queries: vec![],
                fix: None,
                verify: vec![],
                verification_basis: Default::default(),
                caveats: vec![],
                last_seen: None,
                inactive: false,
                facts: Default::default(),
            },
        },
        inputs: vec![incident.revision_reference.clone()],
        query: None,
        cause: None,
        guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
    };
    let change = DerivedChange {
        analysis_id: incident.analysis_id.clone(),
        database: incident.database.clone(),
        display: incident.display.clone(),
        change: crate::ChangeEvent::new(EventKind::Mark, EventSource::Mark, "deploy", "2020-01-01T00:00:00Z", "Marker"),
        inputs: vec![incident.revision_reference.clone()],
    };

    for (mut record, expected) in [
        (actor.into(), "telemetry.export.activity_source_present"),
        (TelemetryRecord::DiagnosticCheckpoint(checkpoint), "telemetry.export.checkpoint_source_is_diagnostics"),
        (
            TelemetryRecord::DerivedIncident(Box::new(incident)),
            "telemetry.export.derived_incident_source_is_derived_diagnosis",
        ),
        (
            TelemetryRecord::DerivedFinding(Box::new(finding)),
            "telemetry.export.derived_finding_source_is_derived_diagnosis",
        ),
        (
            TelemetryRecord::DerivedChange(Box::new(change)),
            "telemetry.export.derived_change_source_is_derived_diagnosis",
        ),
    ] {
        let outer = record
            .clone()
            .into_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .err()
            .unwrap();
        assert_eq!(outer.diagnostic().unwrap().locator(), Some("telemetry.export.stream_allowed"));
        let replay = record.validate_retained_native_row(&source).unwrap_err();
        assert_eq!(replay.diagnostic().unwrap().locator(), outer.diagnostic().unwrap().locator());
        let error = record
            .normalize_for_source(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .unwrap_err();
        assert_eq!(error.diagnostic().unwrap().locator(), Some(expected));
    }
}

#[test]
fn retained_typed_fixes_require_the_collection_owner_on_export_and_replay() {
    use culprit_model::{AdviceIdentifierQuote, AdvicePart, AdviceSql, StatementSqlSource, SuggestedSql};
    let (source, original) = crate::test_support::captures::finding();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let foreign = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let foreign_id = foreign.id();
    let restricted = culprit_portable_roster::builtin_subset(std::slice::from_ref(&foreign_id)).unwrap();
    let prefix = owner.dialect().advice_fragments().intern("UPDATE STATISTICS ").unwrap();
    let advice = AdviceSql::from_parts(vec![
        AdvicePart::fragment(prefix),
        AdvicePart::schema_object("orders82", AdviceIdentifierQuote::Strict),
    ]);
    let untyped = serde_json::to_value(&original).unwrap();
    assert!(untyped.get("advice_engine").is_none());
    assert_eq!(serde_json::from_value::<DerivedFinding>(untyped).unwrap(), original);
    for sql in [
        SuggestedSql::Advice(advice.clone()),
        SuggestedSql::Statement {
            text: "SELECT 'private-value';\n".into(),
            source: StatementSqlSource::User,
            follow_up: Some(advice.clone()),
        },
    ] {
        let mut row = original.clone();
        row.finding.fix = Some(culprit_model::Fix { summary: "Review statistics".into(), sql: Some(sql), cost: None });
        row.project_links(owner.spec());
        let capture = row.inputs[0].capture.clone();
        let exported =
            TelemetryRecord::export(&source, &capture, TelemetryRecord::DerivedFinding(Box::new(row))).unwrap();
        let bytes = serde_json::to_vec(&exported).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("private-value"));
        let replay = crate::telemetry::ExportedRecord::decode_current(&bytes).unwrap();
        assert_eq!(replay, exported);
        let TelemetryRecord::DerivedFinding(retained) = replay.record else { panic!("missing finding") };
        assert_eq!(retained.advice_engine.as_ref(), Some(&owner.id()));
        let wire = serde_json::to_value(&retained).unwrap();
        let decode = || serde_json::from_value::<DerivedFinding>(wire.clone());
        assert_eq!(culprit_model::with_engine_advice_fragments(owner, decode).unwrap(), *retained);
        assert!(culprit_model::with_engine_advice_fragments(foreign, decode).is_err());
        assert!(culprit_model::with_roster_advice_fragments(&restricted, None, decode).is_err());
        for tag in [None, Some("unregistered-engine"), Some(foreign_id.as_str())] {
            let mut forged = wire.clone();
            forged["advice_engine"] = serde_json::json!(tag);
            assert!(serde_json::from_value::<DerivedFinding>(forged).is_err());
        }
        let mut foreign_row = *retained;
        foreign_row.advice_engine = Some(foreign.id());
        let foreign_record = TelemetryRecord::DerivedFinding(Box::new(foreign_row));
        assert!(foreign_record.validate_retained_native_row(&source).is_err());
        assert!(TelemetryRecord::export(&source, &capture, foreign_record).is_err());
    }
}

#[test]
fn reopened_mysql_operational_counters_must_still_belong_to_their_original_native_source() {
    use crate::telemetry::StateSnapshotDescription;
    use culprit_model::{
        MeasurementScope, NativeIdentity, StateSourceCoverage,
        native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    };
    use culprit_mysql_knowledge::{
        ID,
        operations::{FILES, WAITS},
    };

    let roster = culprit_portable_roster::builtin_roster();
    let owner = crate::test_support::engine(&roster, &ID);
    let export = |source: &'static str, dataset| {
        let scope = MeasurementScope::Server;
        let sample = NativeCounterSet {
            identity: NativeIdentity::new("wait/io/file/innodb/innodb_data_file"),
            scope,
            counters: vec![NativeCounterSample {
                nature: CounterNature::Cumulative,
                ..NativeCounterSample::gauge("tasks", 1, CounterUnit::Count, scope, WAITS, "tasks")
            }],
            properties: [("timed".into(), "NO".into())].into(),
            ratios: vec![],
            ratio_gaps: vec![],
        };
        let row = crate::Observation::from_counters(source, sample).unwrap();
        let receipt = CollectionDescription {
            target: DatabaseIdentity::server(ID, "shop", "fixture.invalid", 3306, None).into(),
            partition: SourcePartition::Target,
            source: "mysql-operational".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset,
                observed_from: "2026-01-02T03:04:05Z".into(),
                observed_until: "2026-01-02T03:04:06Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(source.into(), 1)],
            }),
        };
        TelemetryRecord::Operational(row).into_export(&receipt, owner.spec())
    };
    export(WAITS, SnapshotDataset::Operational).unwrap();
    assert!(export(FILES, SnapshotDataset::Operational).is_err());
    assert!(export(WAITS, SnapshotDataset::Cleanup).is_err());
}
