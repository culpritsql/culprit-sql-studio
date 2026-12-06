use super::*;
use culprit_core::{DatabaseIdentity, MeasurementScope};
use culprit_core::{engine_ids, telemetry::*};
use culprit_model::workload::StatementTemporaryWork;
use std::collections::BTreeSet;

fn metadata(version: u32) -> Metadata {
    let mut columns: BTreeSet<String> = [
        "userid",
        "dbid",
        "queryid",
        "query",
        "calls",
        "rows",
        "total_exec_time",
        "mean_exec_time",
        "max_exec_time",
        "min_exec_time",
        "stddev_exec_time",
        "temp_blks_read",
        "temp_blks_written",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if version >= 140_000 {
        columns.insert("toplevel".into());
    }
    if version >= 150_000 {
        columns.extend([TEMP_READ_TIME.column.into(), TEMP_WRITE_TIME.column.into()]);
    }
    if version >= 170_000 {
        columns.extend(["stats_since".into(), "minmax_stats_since".into()]);
    }
    Metadata {
        database: DatabaseIdentity::server(engine_ids::POSTGRES, "app", "localhost", 5432, None),
        database_oid: "16384".into(),
        version,
        started_at: "2020-01-01T00:00:00Z".into(),
        at: "2020-01-02T00:00:00Z".into(),
        block_bytes: 16384,
        full_visibility: true,
        counter_member_access: true,
        standby: false,
        replay_pause_access: super::super::replication::ReplayPauseAccess { requested: false, state: false },
        statements: Some(StatementCatalog {
            schema: "public".into(),
            columns,
            info: true,
            extension_version: Some("1.12".into()),
            max_entries: Some(5000),
        }),
    }
}

fn row() -> Row {
    row_with_stats_since("2020-01-01T12:00:00Z")
}
fn row_with_stats_since(since: &str) -> Row {
    fields(&[
        ("userid", Some("10")),
        ("dbid", Some("16384")),
        ("queryid", Some("-9223372036854775808")),
        ("toplevel", Some("true")),
        ("observed_at", Some("2020-01-02T00:00:00Z")),
        ("stats_since", Some(since)),
        ("minmax_stats_since", Some("2020-01-01T18:00:00Z")),
        ("calls", Some("2")),
        ("rows", Some("1")),
        ("total_exec_time", Some("10")),
        ("mean_exec_time", Some("5")),
        ("min_exec_time", Some("1")),
        ("max_exec_time", Some("9")),
        ("stddev_exec_time", Some("4")),
        ("temp_blks_read", Some("9007199254740993")),
        ("temp_blks_written", Some("9223372036854775807")),
        ("temp_blk_read_time", Some("0")),
        ("temp_blk_write_time", Some("12.75")),
        ("temp_block_bytes", Some("16384")),
    ])
}
fn fields(values: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(values.iter().map(|(name, value)| (name.to_string(), value.map(str::to_owned))))
}

#[test]
fn native_and_scan_projection_share_exact_temporary_counts_units_and_timers() {
    let native = counters(&row(), &metadata(170_000)).unwrap();
    assert_eq!(native.scope, MeasurementScope::Database);
    assert_eq!(native.reset, ResetMarker::At("2020-01-01T12:00:00.000000000Z".into()));
    let expected = temporary_work(&row()).unwrap().unwrap();
    assert_eq!(native.temporary_work("pg_stat_statements").unwrap(), vec![expected.clone()]);
    assert_eq!(
        expected,
        StatementTemporaryWork::BlockIo {
            source: "pg_stat_statements".into(),
            bytes_per_block: Some(16384),
            read_blocks: Some(culprit_model::Counter::new(9007199254740993)),
            written_blocks: Some(culprit_model::Counter::new(9223372036854775807)),
            read_time_ms: Some(0.0),
            write_time_ms: Some(12.75),
        }
    );
    for key in [
        RuntimeMetricKey::TemporaryBlocksRead,
        RuntimeMetricKey::TemporaryBlocksWritten,
        RuntimeMetricKey::TemporaryReadTime,
        RuntimeMetricKey::TemporaryWriteTime,
    ] {
        assert_eq!(native.totals.iter().filter(|metric| metric.key == key).count(), 1);
    }
    assert!(
        !native
            .totals
            .iter()
            .any(|metric| matches!(&metric.key, RuntimeMetricKey::Native(name) if name.contains("temporary")))
    );
}

#[test]
fn missing_block_size_remains_unknown_instead_of_using_a_default_page_size() {
    let work = temporary_work(&fields(&[("temp_blks_read", Some("1")), ("temp_blks_written", Some("0"))])).unwrap();
    assert!(matches!(work, Some(StatementTemporaryWork::BlockIo { bytes_per_block: None, .. })));
    assert!(temporary_work(&fields(&[])).unwrap().is_none());
    // sum(bigint) is numeric: a scan can retain a role-aggregate above one native bigint's maximum exactly.
    let aggregate = temporary_work(&fields(&[("temp_blks_written", Some("18446744073709551615"))])).unwrap();
    assert!(
        matches!(aggregate, Some(StatementTemporaryWork::BlockIo { written_blocks: Some(value), .. }) if value.get() == u64::MAX)
    );
}

#[test]
fn native_zero_timers_stay_distinct_from_missing_or_unavailable_timing() {
    let work = temporary_work(&fields(&[
        ("temp_blks_read", Some("0")),
        ("temp_blk_read_time", Some("0")),
        ("temp_blk_write_time", None),
    ]))
    .unwrap()
    .unwrap();
    assert_eq!(
        work,
        StatementTemporaryWork::BlockIo {
            source: "pg_stat_statements".into(),
            bytes_per_block: None,
            read_blocks: Some(culprit_model::Counter::new(0)),
            written_blocks: None,
            read_time_ms: Some(0.0),
            write_time_ms: None,
        }
    );
    assert!(!work.has_observed_work(), "a native zero is not a positive observation or historical absence proof");
}

#[test]
fn extension_columns_qualify_timers_independently_of_server_version() {
    let mut meta = metadata(170_000);
    meta.statements.as_mut().unwrap().columns.remove(TEMP_WRITE_TIME.column);
    let layout = Layout::detect(meta.statements.as_ref().unwrap(), meta.version).unwrap();
    let projection = temporary_projection(&layout);
    assert!(projection.contains("sum(temp_blk_read_time) AS temp_blk_read_time"));
    assert!(projection.contains("NULL::float8 AS temp_blk_write_time"));
    let sql = query(&meta, false, 101, 1024, crate::fixture_owner().spec()).unwrap();
    assert!(sql.contains("s.temp_blk_read_time::text AS temp_blk_read_time"));
    assert!(!sql.contains("s.temp_blk_write_time"));
    let old = temporary_projection(&Layout::for_version(140_000));
    assert!(!old.contains("sum(temp_blk_"));
    assert!(old.contains("NULL::float8 AS temp_blk_read_time"));
    assert!(old.contains("NULL::float8 AS temp_blk_write_time"));
}

#[test]
fn scan_adds_native_columns_to_the_existing_database_aggregate_without_extra_reads_or_sorts() {
    let sql = statements_base("public.pg_stat_statements", 150_000, false);
    assert_eq!(sql.matches("FROM public.pg_stat_statements").count(), 1);
    assert!(sql.contains("sum(temp_blks_read)::text AS temp_blks_read"));
    assert!(sql.contains("sum(temp_blks_written)::text AS temp_blks_written"));
    assert!(sql.contains("sum(temp_blk_read_time) AS temp_blk_read_time"));
    assert!(sql.contains("sum(temp_blk_write_time) AS temp_blk_write_time"));
    assert!(sql.contains("current_setting('block_size', true)::integer AS temp_block_bytes"));
    assert!(sql.contains("dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) AND toplevel"));
    assert!(sql.contains("query NOT LIKE '%/* culprit */'"));
    assert!(!sql.contains("EXPLAIN") && !sql.contains("pg_stat_statements_reset"));
}

#[test]
fn native_capture_omits_text_and_keeps_database_bound_and_limit_with_typed_temp_metrics() {
    let sql = query(&metadata(170_000), false, 101, 1024, crate::fixture_owner().spec()).unwrap();
    assert!(sql.contains("public.pg_stat_statements(false) s WHERE s.dbid=16384 LIMIT 101"));
    assert!(!sql.contains("s.query AS") && !sql.contains("octet_length"));
    for name in ["temp_blks_read", "temp_blks_written", "temp_blk_read_time", "temp_blk_write_time"] {
        assert_eq!(sql.matches(&format!("s.{name}::text AS {name}")).count(), 1);
    }
}

#[test]
fn native_generations_keep_role_nesting_entry_and_extrema_resets_separate() {
    let meta = metadata(170_000);
    let sample = counters(&row(), &meta).unwrap();
    assert_eq!(sample.identity.qualifiers["userid"], "10");
    assert_eq!(sample.identity.qualifiers["dbid"], "16384");
    assert_eq!(sample.identity.qualifiers["toplevel"], "true");
    assert_eq!(sample.identity.qualifiers["postmaster_started_at"], canonical_time(&meta.started_at).unwrap());
    assert_eq!(sample.distributions[0].extrema_reset, ResetMarker::At("2020-01-01T18:00:00.000000000Z".into()));
    for (field, replacement) in [("userid", "11"), ("toplevel", "false"), ("stats_since", "2020-01-01T13:00:00Z")] {
        let mut values = row();
        let originals =
            ["userid", "dbid", "queryid", "toplevel", "observed_at", "stats_since", "calls", "rows", "total_exec_time"];
        values = Row::from_fields(
            originals
                .into_iter()
                .map(|name| (name.into(), if name == field { Some(replacement.into()) } else { values.text(name) })),
        );
        assert_ne!(counters(&values, &meta).unwrap().identity, sample.identity, "{field}");
    }
    let legacy = counters(
        &fields(&[
            ("userid", Some("10")),
            ("dbid", Some("16384")),
            ("queryid", Some("1")),
            ("observed_at", Some("2020-01-02T00:00:00Z")),
            ("calls", Some("1")),
            ("total_exec_time", Some("2")),
        ]),
        &metadata(140_000),
    )
    .unwrap();
    assert_eq!(legacy.reset, ResetMarker::Unknown);
}

#[test]
fn invalid_native_temp_values_fail_instead_of_disappearing_or_becoming_zero() {
    for (name, value) in [
        ("temp_blks_read", "-1"),
        ("temp_blks_written", "18446744073709551616"),
        ("temp_blk_read_time", "NaN"),
        ("temp_blk_write_time", "-0.5"),
        ("temp_block_bytes", "0"),
        ("temp_block_bytes", "123"),
    ] {
        let values = fields(&[("temp_blks_read", Some("1")), (name, Some(value))]);
        let values = if name == "temp_blks_read" { fields(&[(name, Some(value))]) } else { values };
        assert!(temporary_work(&values).is_err(), "{name}={value}");
    }
}

#[test]
fn guarded_counters_require_a_known_native_entry_bound_and_complete_supported_extension_layout() {
    let mut meta = metadata(180_006);
    meta.statements.as_mut().unwrap().columns = GUARDED_COLUMNS.iter().map(|column| (*column).into()).collect();
    assert!(validate_guarded_counters(&meta, 5000).is_ok());
    for max in [None, Some(0), Some(5001), Some(u32::MAX)] {
        let mut invalid = meta.clone();
        invalid.statements.as_mut().unwrap().max_entries = max;
        assert_eq!(validate_guarded_counters(&invalid, 5000).unwrap_err().code, ErrorCode::Unsupported);
    }
    for version in [None, Some("1.11"), Some("1.13")] {
        let mut invalid = meta.clone();
        invalid.statements.as_mut().unwrap().extension_version = version.map(str::to_owned);
        assert_eq!(validate_guarded_counters(&invalid, 5000).unwrap_err().code, ErrorCode::Unsupported);
    }
    for missing in GUARDED_COLUMNS {
        let mut invalid = meta.clone();
        invalid.statements.as_mut().unwrap().columns.remove(*missing);
        assert!(validate_guarded_counters(&invalid, 5000).is_err(), "{missing}");
    }
    for version in [170_009, 190_000] {
        let mut invalid = meta.clone();
        invalid.version = version;
        assert!(validate_guarded_counters(&invalid, 5000).is_err());
    }
    meta.full_visibility = false;
    assert_eq!(validate_guarded_counters(&meta, 5000).unwrap_err().code, ErrorCode::PermissionDenied);
}

#[test]
fn guarded_entries_preserve_saved_native_stats_since_and_independent_extrema_instead_of_a_process_reset() {
    let meta = metadata(180_006);
    let mut sample = counters(&row(), &meta).unwrap();
    assert!(validate_guarded_sample(&sample, &meta).is_ok());
    let original = sample.clone();
    let saved = "2019-01-01T00:00:00.123456000Z";
    sample.identity.qualifiers.insert("stats_since".into(), saved.into());
    sample.reset = ResetMarker::At(saved.into());
    assert!(validate_guarded_sample(&sample, &meta).is_ok(), "persisted counters may precede current postmaster start");
    assert_ne!(sample.reset, ResetMarker::At(meta.started_at.clone()));
    assert_eq!(sample.distributions, original.distributions, "independent extrema clocks are retained");
    for change in ["db", "user", "toplevel", "entry", "reset", "future", "extrema"] {
        let mut sample = original.clone();
        match change {
            "db" => {
                sample.identity.qualifiers.insert("dbid".into(), "other".into());
            }
            "user" => {
                sample.identity.qualifiers.remove("userid");
            }
            "toplevel" => {
                sample.identity.qualifiers.remove("toplevel");
            }
            "entry" => {
                sample.identity.qualifiers.remove("stats_since");
            }
            "reset" => sample.reset = ResetMarker::Unknown,
            "future" => {
                let future = "2020-01-03T00:00:00Z";
                sample.identity.qualifiers.insert("stats_since".into(), future.into());
                sample.reset = ResetMarker::At(future.into());
            }
            "extrema" => sample.distributions[0].extrema_reset = ResetMarker::At("2020-01-03T00:00:00Z".into()),
            _ => unreachable!(),
        }
        assert!(validate_guarded_sample(&sample, &meta).is_err(), "{change}");
    }
}

#[test]
fn builtin_statement_definition_decoder_keeps_its_source_id_for_partial_missing_and_oversized_payloads() {
    let roster = crate::native_roster();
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
                QueryDefinition::from_family_statement(id, original, &source, 1024, crate::fixture_owner().grammar())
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

fn identity_scan_row(row: &Row, started_at: &str) -> Row {
    let fields = ["queryid", "userid", "dbid", "toplevel", "stats_since"]
        .into_iter()
        .map(|name| (name.to_owned(), row.text(name)));
    Row::from_fields(fields.chain(std::iter::once(("postmaster_started_at".into(), Some(started_at.into())))))
}

#[test]
fn scan_and_captured_native_entry_clocks_share_one_canonical_identity_without_losing_qualifiers() {
    let since = "2020-01-01T12:00:00.654321+00:00";
    let values = row_with_stats_since(since);
    let mut expected = None;
    for started in ["2020-01-01T00:00:00.123456Z", "2020-01-01T00:00:00.123456+00:00", "2020-01-01T00:00:00.123456000Z"]
    {
        let mut meta = metadata(180_006);
        meta.started_at = started.into();
        let native = counters(&values, &meta).unwrap();
        assert!(validate_guarded_sample(&native, &meta).is_ok());
        let scan = scan_identity(&identity_scan_row(&values, "2020-01-01T00:00:00.123456000+00:00")).unwrap();
        assert_eq!(native.identity, scan);
        assert_eq!(scan.qualifiers.len(), 5);
        assert_eq!(scan.qualifiers["userid"], "10");
        assert_eq!(scan.qualifiers["dbid"], "16384");
        assert_eq!(scan.qualifiers["toplevel"], "true");
        assert_eq!(scan.qualifiers["postmaster_started_at"], "2020-01-01T00:00:00.123456000Z");
        assert_eq!(scan.qualifiers["stats_since"], "2020-01-01T12:00:00.654321000Z");
        if let Some(expected) = &expected {
            assert_eq!(&scan, expected);
        }
        expected = Some(scan);
    }
}

#[test]
fn different_native_microsecond_process_epochs_and_entry_resets_remain_different_identities() {
    let mut meta = metadata(180_006);
    meta.started_at = "2020-01-01T00:00:00.123456Z".into();
    let original = counters(&row(), &meta).unwrap();
    let mut restarted = meta.clone();
    restarted.started_at = "2020-01-01T00:00:00.123457+00:00".into();
    assert_ne!(original.identity, counters(&row(), &restarted).unwrap().identity);
    assert!(
        validate_guarded_sample(&original, &restarted).is_err(),
        "an equal-second different process cannot qualify the original entry"
    );
    let reset = row_with_stats_since("2020-01-01T12:00:00.000001Z");
    assert_ne!(original.identity, counters(&reset, &meta).unwrap().identity);
    for started in ["", "2020-01-01T00:00:00", "invalid-native-clock"] {
        let mut invalid = meta.clone();
        invalid.started_at = started.into();
        assert!(counters(&row(), &invalid).is_err());
        assert!(scan_identity(&identity_scan_row(&row(), started)).is_err());
    }
}

#[test]
fn native_scan_identity_sql_retains_the_same_fractional_epoch_and_reset_columns_as_capture() {
    let meta = metadata(180_006);
    let layout = Layout::detect(catalog(&meta).unwrap(), meta.version).unwrap();
    let scan = scan_identity_projection(&layout);
    assert!(
        scan.contains(&format!(
            "{} AS postmaster_started_at",
            super::super::iso("pg_catalog.pg_postmaster_start_time()")
        ))
    );
    assert!(scan.contains(&format!("{} AS stats_since", super::super::iso("stats_since"))));
    assert!(!scan.contains(&crate::rows::iso("pg_postmaster_start_time()")));
    let captured = query(&meta, false, 10, 1024, crate::fixture_owner().spec()).unwrap();
    assert!(captured.contains(&format!("{} AS stats_since", super::super::iso("s.stats_since"))));
    assert!(captured.contains(&format!("{} AS minmax_stats_since", super::super::iso("s.minmax_stats_since"))));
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
            QueryDefinition::from_family_statement(id, original, &source, 1024, crate::fixture_owner().grammar())
                .unwrap();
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
