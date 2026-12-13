use super::inspection;
use culprit_core::telemetry::*;
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable},
    time::SourceContinuity,
    workload::StatementOrigin,
};
use culprit_pgwire::rows::Row;
use culprit_portable_roster::engine_ids;
use culprit_postgres_provider::native_test_support::statement_rows::{metadata, row};
use culprit_protocol::{NativeReadContext, SourcePartition};
use inspection::statements::{definition, validate_guarded_definition};
#[test]
fn builtin_statement_definition_decoder_keeps_its_source_id_for_partial_missing_and_oversized_payloads() {
    let roster = inspection::roster();
    let metadata = metadata(180_000);
    let raw = "SELECT value FROM items WHERE id = 9264";
    for complete in [true, false] {
        let source = CollectionDescription {
            target: metadata.database.clone().into(),
            partition: SourcePartition::Target,
            source: "postgres-statement-definitions".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::StatementDefinitions,
                observed_from: metadata.at.clone(),
                observed_until: "2020-01-02T00:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::observed("pg_stat_statements".into(), 1, complete)],
            }),
        };
        for (text, bytes, unavailable) in [
            (Some(raw), Some(raw.len().to_string()), None),
            (None, None, Some(PayloadUnavailable::Missing)),
            (None, Some("1000000".into()), Some(PayloadUnavailable::Oversized)),
        ] {
            let original = row();
            let native = Row::from_fields(
                ["userid", "dbid", "queryid", "toplevel", "stats_since"]
                    .into_iter()
                    .map(|name| (name.into(), original.text(name)))
                    .chain([("query".into(), text.map(str::to_owned)), ("source_text_bytes".into(), bytes)]),
            );
            let (id, original) = definition(&native, &metadata).unwrap();
            let decoded =
                QueryDefinition::from_family_statement(id, original, &source, 1024, inspection::owner().grammar())
                    .unwrap();
            assert_eq!(decoded.id, decoded.identity.definition_id(&source).unwrap());
            assert_eq!(decoded.identity.qualifiers["userid"], "10");
            assert_eq!(decoded.identity.qualifiers["stats_since"], "2020-01-01T12:00:00.000000000Z");
            assert_eq!(decoded.sql.is_available(), unavailable.is_none());
            if let Some(reason) = unavailable {
                assert_eq!(decoded.sql, DefinitionPayload::Unavailable { reason });
                assert_eq!(decoded.origin, StatementOrigin::Unknown);
                assert_eq!(decoded.monitoring_template_id, None);
            }
            let record = TelemetryRecord::ObjectDefinition(
                ObjectDefinitionRecord::new(
                    "pg_stat_statements".into(),
                    ObjectDefinitionFact::Statement(Box::new(decoded.clone())),
                )
                .unwrap(),
            );
            let capture = CaptureIdentity { observation_id: "actual-pg-definition-decoder".into(), revision: None };
            let exported = ExportedRecord::new_in(
                &source,
                &capture,
                record.clone(),
                roster.require(&source.target.engine()).unwrap(),
            )
            .unwrap();
            let TelemetryRecord::ObjectDefinition(wrapper) = exported.record else { panic!() };
            let ObjectDefinitionFact::Statement(retained) = wrapper.fact else { panic!() };
            assert_eq!(*retained, decoded);
            assert!(!serde_json::to_string(&retained.sql).unwrap().contains("9264"));
            let mut foreign = source.clone();
            foreign.source = "postgres-statement-counters".into();
            assert_eq!(
                CollectionStop::from_error(
                    &ExportedRecord::new_in(
                        &foreign,
                        &capture,
                        record,
                        roster.require(&foreign.target.engine()).unwrap()
                    )
                    .unwrap_err()
                ),
                CollectionStop::InvalidPage
            );
        }
    }
}

#[test]
fn restricted_disabled_and_culprit_tagged_definitions_preserve_honest_origin_and_guarded_entry_bounds() {
    let meta = metadata(180_006);
    let source = CollectionDescription {
        target: meta.database.clone().into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: engine_ids::POSTGRES,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("42").qualified("kind", "postgres-system-identifier"),
                native: NativeIdentity::new("127.0.0.1").qualified("port", "5432"),
            }),
            epoch: Some(meta.activity_epoch()),
        },
        source: "postgres-statement-definitions".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::paged_acquisition(
            PagedSnapshotDescription {
                dataset: SnapshotDataset::StatementDefinitions,
                observed_from: meta.at.clone(),
                sources: vec!["pg_stat_statements".into()],
            },
            Box::new(NativeReadContext {
                target: meta.database.clone().into(),
                partition: SourcePartition::InstanceLocal {
                    member: Some(SharedResourceIdentity {
                        engine: engine_ids::POSTGRES,
                        kind: SharedResourceKind::Instance,
                        namespace: NativeIdentity::new("42").qualified("kind", "postgres-system-identifier"),
                        native: NativeIdentity::new("127.0.0.1").qualified("port", "5432"),
                    }),
                    epoch: Some(meta.activity_epoch()),
                },
                observed_from: meta.at.clone(),
                observed_until: "2020-01-02T00:00:01Z".into(),
                database_writable: Some(true),
            }),
            None,
        ),
    };
    for (raw, expected_origin, expected_unavailable) in [
        ("<insufficient privilege>", StatementOrigin::Unknown, Some(PayloadUnavailable::Restricted)),
        ("<command string not enabled>", StatementOrigin::Unknown, Some(PayloadUnavailable::Missing)),
        ("   ", StatementOrigin::Unknown, Some(PayloadUnavailable::Missing)),
        ("/* culprit */ SELECT 1", StatementOrigin::Culprit, None),
        ("/* culprit:monitor */ SELECT 1", StatementOrigin::CulpritMonitoring, None),
        ("SELECT payload FROM orders WHERE id = $1", StatementOrigin::Application, None),
    ] {
        let original = row();
        let native = Row::from_fields(
            ["userid", "dbid", "queryid", "toplevel", "stats_since"]
                .into_iter()
                .map(|name| (name.into(), original.text(name)))
                .chain([("query".into(), Some(raw.into())), ("source_text_bytes".into(), Some(raw.len().to_string()))]),
        );
        let (id, original) = definition(&native, &meta).unwrap();
        let decoded =
            QueryDefinition::from_family_statement(id, original, &source, 1024, inspection::owner().grammar()).unwrap();
        assert_eq!(decoded.origin, expected_origin, "{raw}");
        match expected_unavailable {
            Some(reason) => assert_eq!(decoded.sql, DefinitionPayload::Unavailable { reason }, "{raw}"),
            None => assert!(decoded.sql.is_available(), "{raw}"),
        }
        let SourceObservation::PagedSnapshot { snapshot: header, .. } = &source.observation else { panic!() };
        assert!(
            validate_guarded_definition(
                &decoded.identity,
                "2020-01-02T00:00:00.500Z",
                &meta,
                Some(&header.observed_from)
            )
            .is_ok()
        );
        assert!(
            validate_guarded_definition(&decoded.identity, "2020-01-01T23:59:59Z", &meta, Some(&header.observed_from))
                .is_err()
        );
    }
}
