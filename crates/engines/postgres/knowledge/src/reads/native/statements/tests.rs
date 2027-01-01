use super::*;
use culprit_model::{
    ErrorCode, MeasurementScope, ResetMarker, runtime_measurement::RuntimeMetricKey, time::canonical_time,
    workload::StatementTemporaryWork,
};
use culprit_protocol::text_query::Row;

use crate::{
    family::statement_selection::Selection, fixtures::statement_rows::*, instance::StatementCatalog,
    statements::shipped_catalog,
};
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
    meta.statements.as_mut().unwrap().columns.remove(TEMP_WRITE_TIME_COLUMN);
    let layout = Layout::detect(meta.statements.as_ref().unwrap(), meta.version).unwrap();
    let projection = temporary_projection(&layout);
    assert!(projection.contains("sum(temp_blk_read_time) AS temp_blk_read_time"));
    assert!(projection.contains("NULL::float8 AS temp_blk_write_time"));
    let sql = query(&meta, false, None, 101, 1024, crate::reads::fixture_owner().spec()).unwrap();
    assert!(sql.contains("s.temp_blk_read_time::text AS temp_blk_read_time"));
    assert!(!sql.contains("s.temp_blk_write_time"));
    let old = temporary_projection(&Layout::for_version(140_000));
    assert!(!old.contains("sum(temp_blk_"));
    assert!(old.contains("NULL::float8 AS temp_blk_read_time"));
    assert!(old.contains("NULL::float8 AS temp_blk_write_time"));
}

#[test]
fn scan_adds_native_columns_to_the_existing_database_aggregate_without_extra_reads_or_sorts() {
    let relation = crate::probe::statements_relation("public", crate::reads::fixture_owner().spec()).unwrap();
    let sql = statements_base(&relation, 150_000, false);
    assert_eq!(sql.matches("FROM \"public\".\"pg_stat_statements\"").count(), 1);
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
    let sql = query(&metadata(170_000), false, None, 101, 1024, crate::reads::fixture_owner().spec()).unwrap();
    assert!(sql.contains("\"public\".\"pg_stat_statements\"(false) s WHERE s.dbid=16384 LIMIT 101"));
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

/// The versions 1.9 to 1.13 of the extension, each on a server that brings it, with the number of their columns.
const EXTENSIONS: [(u32, &str, usize); 5] =
    [(140_000, "1.9", 33), (160_000, "1.10", 43), (170_000, "1.11", 49), (180_006, "1.12", 52), (190_000, "1.13", 54)];

#[test]
fn guarded_counters_require_a_known_native_entry_bound_and_the_complete_layout_of_the_extension() {
    for (version, extension, columns) in EXTENSIONS {
        let mut meta = metadata(version);
        meta.statements = Some(StatementCatalog { max_entries: Some(5000), ..shipped_catalog(version) });
        assert!(validate_guarded_counters(&meta, 5000).is_ok(), "{extension}");
        let known = guarded_columns(extension).unwrap();
        assert_eq!(known.len(), columns, "{extension}");
        for max in [None, Some(0), Some(5001), Some(u32::MAX)] {
            let mut invalid = meta.clone();
            invalid.statements.as_mut().unwrap().max_entries = max;
            assert_eq!(validate_guarded_counters(&invalid, 5000).unwrap_err().code, ErrorCode::Unsupported);
        }
        for missing in known {
            let mut invalid = meta.clone();
            invalid.statements.as_mut().unwrap().columns.remove(missing);
            assert!(validate_guarded_counters(&invalid, 5000).is_err(), "{extension} {missing}");
        }
        for other in [None, Some("1.8"), Some("2.12"), Some("1.x")] {
            let mut invalid = meta.clone();
            invalid.statements.as_mut().unwrap().extension_version = other.map(str::to_owned);
            assert_eq!(validate_guarded_counters(&invalid, 5000).unwrap_err().code, ErrorCode::Unsupported);
        }
        meta.full_visibility = false;
        assert_eq!(validate_guarded_counters(&meta, 5000).unwrap_err().code, ErrorCode::PermissionDenied);
    }
}

/// The documentation of each release lists the columns: 23 in 12, and 32 in 13.
#[test]
fn a_server_before_14_has_a_layout_that_no_profile_admits() {
    for (version, extension, columns, total) in
        [(120_000, "1.7", 23, "total_time"), (130_000, "1.8", 32, "total_exec_time")]
    {
        let shipped = shipped_catalog(version);
        assert_eq!((shipped.extension_version.as_deref(), shipped.columns.len()), (Some(extension), columns));
        assert!(shipped.columns.contains(total) && !shipped.columns.contains("toplevel"));
        let mut meta = metadata(version);
        meta.statements = Some(StatementCatalog { max_entries: Some(5000), ..shipped });
        assert_eq!(validate_guarded_counters(&meta, 5000).unwrap_err().code, ErrorCode::Unsupported);
    }
}

/// The makers add columns and rarely rename one. Whether a new version still has those that a read needs says the server.
#[test]
fn a_later_version_of_the_extension_is_read_as_long_as_it_has_every_known_column() {
    let mut later = StatementCatalog { max_entries: Some(5000), ..shipped_catalog(190_000) };
    later.extension_version = Some("1.14".into());
    later.columns.insert("came_with_1_14".into());
    let mut meta = metadata(200_000);
    meta.statements = Some(later);
    assert!(validate_guarded_counters(&meta, 5000).is_ok());
    for renamed in guarded_columns("1.13").unwrap() {
        let mut without = meta.clone();
        without.statements.as_mut().unwrap().columns.remove(renamed);
        assert_eq!(validate_guarded_counters(&without, 5000).unwrap_err().code, ErrorCode::Unsupported, "{renamed}");
    }
}

/// An upgraded server keeps the old version of the extension until somebody updates it.
#[test]
fn a_newer_server_with_an_older_version_of_the_extension_still_has_its_counters_read() {
    let mut meta = metadata(180_006);
    meta.statements = Some(StatementCatalog { max_entries: Some(5000), ..shipped_catalog(140_000) });
    assert!(validate_guarded_counters(&meta, 5000).is_ok());
}

#[test]
fn an_entry_says_that_its_start_is_unknown_if_and_only_if_the_extension_has_none() {
    let [older, newer] = [160_000, 180_006].map(metadata);
    let without = fields(
        &["userid", "dbid", "queryid", "toplevel", "observed_at", "calls", "rows", "total_exec_time", "mean_exec_time"]
            .map(|name| (name, row().text(name)))
            .each_ref()
            .map(|(name, value)| (*name, value.as_deref())),
    );
    let unknown = counters(&without, &older).unwrap();
    let known = counters(&row(), &newer).unwrap();
    assert_eq!((&unknown.reset, unknown.distributions.len()), (&ResetMarker::Unknown, 1));
    assert!(validate_guarded_sample(&unknown, &older).is_ok());
    assert!(validate_guarded_sample(&unknown, &newer).is_err(), "this server names the start of every entry");
    assert!(validate_guarded_sample(&known, &newer).is_ok());
    assert!(validate_guarded_sample(&known, &older).is_err());
    for reset in [ResetMarker::At("2020-01-01T12:00:00.000000000Z".into()), ResetMarker::Generation("1".into())] {
        let mut invented = unknown.clone();
        invented.reset = reset.clone();
        assert!(validate_guarded_sample(&invented, &older).is_err(), "{reset:?}");
    }
    let mut invented = unknown;
    invented.distributions[0].extrema_reset = ResetMarker::Generation("1".into());
    assert!(validate_guarded_sample(&invented, &older).is_err());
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

/// The counters of an entry say themselves when it began. A text has only its identity.
#[test]
fn a_text_belongs_to_an_entry_that_began_before_it_was_read() {
    let meta = metadata(180_000);
    let accepted = |since: &str| {
        let mut identity = counters(&row(), &meta).unwrap().identity;
        identity.qualifiers.insert("stats_since".into(), since.into());
        validate_guarded_definition(&identity, &meta.at, &meta, None).is_ok()
    };
    assert!(accepted("2020-01-01T12:00:00.000000000Z"));
    assert!(!accepted("2020-01-03T00:00:00.000000000Z"), "it began after the read");
    assert!(!accepted("2020-01-01T13:00:00+01:00"), "the same time in other words would be another entry");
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
    assert!(!scan.contains(&crate::family::iso_seconds("pg_postmaster_start_time()")));
    let captured = query(&meta, false, None, 10, 1024, crate::reads::fixture_owner().spec()).unwrap();
    assert!(captured.contains(&format!("{} AS stats_since", super::super::iso("s.stats_since"))));
    assert!(captured.contains(&format!("{} AS minmax_stats_since", super::super::iso("s.minmax_stats_since"))));
}

#[test]
fn only_a_server_that_can_have_more_statements_than_a_read_lists_is_surveyed() {
    let exceeds = |entries, listed| {
        let mut meta = metadata(170_000);
        meta.statements.as_mut().unwrap().max_entries = entries;
        may_exceed(&meta, listed).unwrap()
    };
    assert!(!exceeds(Some(5_000), 5_000));
    assert!(exceeds(Some(5_001), 5_000) && exceeds(Some(5_000), 4_999));
    assert!(exceeds(None, 5_000), "nobody knows how many it can have");
}

#[test]
fn a_selection_uses_the_columns_that_this_server_has() {
    let survey = |statements| {
        fields(&[
            ("statements", Some(statements)),
            ("w0", Some("7.5")),
            ("w1", Some("3")),
            ("w2", Some("0")),
            ("w3", Some("0")),
            ("w4", Some("64")),
            ("calls", Some("9007199254740993")),
            ("total_exec_time", Some("250.5")),
        ])
    };
    let mut meta = metadata(180_000);
    let profile = crate::reads::fixture_owner().spec();
    let old = survey_sql(&meta, 5_000, profile).unwrap();
    assert!(old.contains("(s.total_exec_time)::float8 AS w0") && old.contains("(0)::float8 AS w2,(0)::float8 AS w3"));
    assert!(old.contains("(s.temp_blks_read+s.temp_blks_written)::float8 AS w4"));
    assert!(!old.contains("wal_bytes") && !old.contains("plan_time"));

    meta.statements = Some(shipped_catalog(meta.version));
    let sql = survey_sql(&meta, 5_000, profile).unwrap();
    assert!(sql.contains("(s.total_exec_time+s.total_plan_time)::float8 AS w0"));
    assert!(sql.contains("(s.wal_bytes)::float8 AS w3"));
    for summed in ["calls", "rows", "total_exec_time", "wal_bytes", "shared_blks_read", "temp_blks_written"] {
        assert!(sql.contains(&format!("sum(k.{summed})::text AS {summed}")), "{summed}");
    }

    assert!(selection(&survey("5000"), &meta, 5_000).unwrap().is_none(), "all of them have a place");
    let Selection { condition, all } = selection(&survey("5001"), &meta, 5_000).unwrap().unwrap();
    assert!(condition.starts_with("((s.total_exec_time+s.total_plan_time)::float8>7.5::float8 OR (s.calls)::float8>3"));
    assert_eq!(all.statements, 5_001);
    let totals: Vec<_> = all.totals.iter().map(|total| (total.key.clone(), total.total.clone())).collect();
    use culprit_model::runtime_measurement::MeasurementValue;
    assert_eq!(
        totals,
        [
            (RuntimeMetricKey::Executions, MeasurementValue::count(9_007_199_254_740_993)),
            (RuntimeMetricKey::Duration, MeasurementValue::Real(250.5)),
        ]
    );
    assert!(selection(&survey("-1"), &meta, 5_000).is_err());
}
