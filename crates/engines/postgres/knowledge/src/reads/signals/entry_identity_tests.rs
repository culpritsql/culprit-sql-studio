use super::*;
use crate::statements::attach_cost_rows;
use culprit_model::{
    native_counters::MeasurementValue,
    runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit},
};
use culprit_protocol::text_query::{Row, scripted::Reader};
use culprit_protocol::{StatementCounter, StatementQueryMetrics};

const SINCE: &str = "2026-01-01T10:00:00Z";
const STARTED: &str = "2026-01-01T00:00:00Z";

fn row(user: &str, since: Option<&str>, started: &str, wal: &str) -> Row {
    Row::from_fields(cost_fields(user, since, started, wal, Some("4"), Some("1")))
}

fn cost_fields(
    user: &str,
    since: Option<&str>,
    started: &str,
    wal: &str,
    calls: Option<&str>,
    rows: Option<&str>,
) -> Vec<(String, Option<String>)> {
    let mut fields = [
        ("queryid", "17"),
        ("userid", user),
        ("dbid", "9"),
        ("toplevel", "true"),
        ("postmaster_started_at", started),
        ("wal_bytes", wal),
        ("wal_fpi", "2"),
        ("plans", "1"),
        ("plan_ms", "3"),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), Some(value.into())))
    .collect::<Vec<_>>();
    for (name, value) in [("stats_since", since), ("calls", calls), ("rows", rows)] {
        fields.push((name.into(), value.map(str::to_owned)));
    }
    fields
}

fn query(row: &Row) -> QueryStat {
    let counters = [
        StatementCounter {
            key: RuntimeMetricKey::Executions,
            unit: RuntimeMetricUnit::Count,
            total: MeasurementValue::count(4),
        },
        StatementCounter {
            key: RuntimeMetricKey::Rows,
            unit: RuntimeMetricUnit::Count,
            total: MeasurementValue::count(1),
        },
        StatementCounter {
            key: RuntimeMetricKey::Duration,
            unit: RuntimeMetricUnit::Milliseconds,
            total: MeasurementValue::Real(20.0),
        },
    ];
    let identity = crate::reads::native::statements::scan_identity(row).unwrap();
    let mut query = StatementQueryMetrics::from_counters(&counters, None).unwrap().unwrap().into_query(
        identity.native().key().unwrap(),
        "SELECT original_entry FROM native_table".into(),
        None,
    );
    query.native_identity = Some(identity);
    query
}

fn total_fields(from: Option<&str>, until: Option<&str>, unknown: &str) -> [(String, Option<String>); 4] {
    [
        ("reset_from".into(), from.map(str::to_owned)),
        ("reset_until".into(), until.map(str::to_owned)),
        ("unknown_reset".into(), Some(unknown.into())),
        ("wal".into(), Some("100".into())),
    ]
}

#[test]
fn cost_enrichment_matches_the_full_user_reset_and_process_identity_instead_of_queryid() {
    let own = row("41", Some(SINCE), STARTED, "10");
    let other = row("42", Some(SINCE), STARTED, "90");
    let mut queries = [query(&own), query(&other)];
    attach_cost_rows(&mut queries, &[other, own]).unwrap();
    assert_eq!(queries[0].costs.as_ref().unwrap().log_bytes, Some(10.0));
    assert_eq!(queries[1].costs.as_ref().unwrap().log_bytes, Some(90.0));
    assert!(queries.iter().all(|query| query.costs.as_ref().unwrap().log_share.is_none()));
}

#[test]
fn a_busy_entry_cannot_lend_new_wal_to_an_old_row_count_or_discard_other_entries() {
    let ranked = row("41", Some(SINCE), STARTED, "10");
    let quiet = row("42", Some(SINCE), STARTED, "0");
    for (calls, rows) in [
        (Some("5"), Some("100001")),
        (Some("5"), Some("1")),
        (Some("4"), Some("100001")),
        (None, Some("1")),
        (Some("4"), None),
        (Some("4"), Some("1.0000000000000001")),
    ] {
        let changed = Row::from_fields(cost_fields("41", Some(SINCE), STARTED, "209715200", calls, rows));
        let mut queries = [query(&ranked), query(&quiet)];
        attach_cost_rows(&mut queries, &[changed, quiet.clone()]).unwrap();
        assert_eq!(queries[0].rows, Some(1.0));
        assert!(queries[0].costs.is_none(), "calls {calls:?}, rows {rows:?}");
        assert_eq!(queries[1].costs.as_ref().unwrap().log_bytes, Some(0.0));
    }
}

#[tokio::test]
async fn selected_costs_and_database_wal_share_one_read_and_microsecond_reset_precision() {
    let relation = crate::probe::statements_relation("public", crate::reads::fixture_owner().spec()).unwrap();
    let reset = "2026-01-01T10:00:00.123456Z";
    for (from, until, expected) in [
        (reset, reset, Some(0.10)),
        (reset, "2026-01-01T10:00:00.123457Z", None),
        (SINCE, "2026-01-01T10:00:00.000001Z", None),
    ] {
        let mut fields = cost_fields("41", Some(from), STARTED, "10", Some("4"), Some("1"));
        fields.extend(total_fields(Some(from), Some(until), "0"));
        let mut ranked = [query(&row("41", Some(from), STARTED, "10"))];
        let mut reader = Reader::default();
        reader.replies.push_back(Ok(vec![Row::from_fields(fields)]));
        attach_costs(&mut reader, &relation, 170_000, &mut ranked).await.unwrap();
        assert_eq!(reader.calls.len(), 1);
        let sql = &reader.calls[0];
        assert_eq!(sql.matches(relation.as_str()).count(), 1);
        assert!(sql.contains("current_database()") && sql.contains("AND toplevel"));
        assert!(sql.contains("queryid = ANY($1::bigint[])"));
        for expression in ["min(stats_since)", "max(stats_since)"] {
            assert!(sql.contains(&crate::family::iso_micros(expression)));
        }
        let costs = ranked[0].costs.as_ref().unwrap();
        assert_eq!(costs.log_bytes, Some(10.0));
        assert_eq!(costs.log_share, expected);
    }
}

#[tokio::test]
async fn pre_reset_clock_versions_check_the_selected_counters_without_a_database_share() {
    let relation = crate::probe::statements_relation("public", crate::reads::fixture_owner().spec()).unwrap();
    for version in [130_000, 160_000] {
        let mut fields = cost_fields("41", None, STARTED, "10", Some("4"), Some("1"));
        if version < 140_000 {
            fields.retain(|(field, _)| field != "toplevel");
        }
        let native = Row::from_fields(fields);
        let mut ranked = [query(&native)];
        let mut reader = Reader::default();
        reader.replies.push_back(Ok(vec![native]));
        attach_costs(&mut reader, &relation, version, &mut ranked).await.unwrap();
        let sql = &reader.calls[0];
        assert!(sql.contains("sum(calls)::text AS calls") && sql.contains("sum(rows)::text AS rows"));
        assert!(sql.contains("current_database()") && sql.contains("queryid = ANY($1::bigint[])"));
        assert_eq!(sql.contains("AND toplevel"), version >= 140_000);
        assert!(!sql.contains("reset_from"));
        let costs = ranked[0].costs.as_ref().unwrap();
        assert_eq!(costs.log_bytes, Some(10.0));
        assert_eq!(costs.log_share, None);
    }
}

#[test]
fn a_missing_ranked_row_count_stays_unknown_without_losing_a_measured_share() {
    let mut fields = cost_fields("41", Some(SINCE), STARTED, "10", Some("4"), Some("1"));
    fields.extend(total_fields(Some(SINCE), Some(SINCE), "0"));
    let entry = Row::from_fields(fields);
    let mut ranked = [query(&entry)];
    ranked[0].rows = None;
    attach_cost_rows(&mut ranked, &[entry]).unwrap();
    assert_eq!(ranked[0].rows, None);
    assert_eq!(ranked[0].costs.as_ref().unwrap().log_share, Some(0.10));
}

#[test]
fn incomplete_entries_never_inherit_database_wal_totals_from_other_rows() {
    let mut fields = cost_fields("41", Some(SINCE), STARTED, "10", Some("4"), Some("1"));
    fields.extend(total_fields(Some(SINCE), Some(SINCE), "0"));
    let complete = Row::from_fields(fields);
    for missing in ["wal", "reset_from", "reset_until", "unknown_reset"] {
        let mut fields = cost_fields("42", Some(SINCE), STARTED, "20", Some("4"), Some("1"));
        fields.extend(total_fields(Some(SINCE), Some(SINCE), "0").into_iter().filter(|(name, _)| name != missing));
        let incomplete = Row::from_fields(fields);
        let mut queries = [query(&complete), query(&incomplete)];
        attach_cost_rows(&mut queries, &[complete.clone(), incomplete]).unwrap();
        assert_eq!(queries[0].costs.as_ref().unwrap().log_share, Some(0.10));
        let costs = queries[1].costs.as_ref().unwrap();
        assert_eq!(costs.log_bytes, Some(20.0));
        assert_eq!(costs.log_share, None, "missing {missing}");
    }
}

#[test]
fn ended_recreated_and_foreign_process_cost_rows_cannot_repair_an_old_selected_entry() {
    let original = row("41", Some(SINCE), STARTED, "10");
    for changed in [
        row("41", Some("2026-01-01T11:00:00Z"), STARTED, "90"),
        row("41", Some(SINCE), "2026-01-01T01:00:00Z", "90"),
        row("42", Some(SINCE), STARTED, "90"),
    ] {
        let mut queries = [query(&original)];
        attach_cost_rows(&mut queries, &[changed]).unwrap();
        assert!(queries[0].costs.is_none());
    }
    let mut ended = [query(&original)];
    attach_cost_rows::<Row>(&mut ended, &[]).unwrap();
    assert!(ended[0].costs.is_none());
}

#[test]
fn duplicate_native_cost_entries_refuse_before_any_query_is_enriched() {
    let native = row("41", Some(SINCE), STARTED, "10");
    let mut queries = [query(&native)];
    assert!(attach_cost_rows(&mut queries, &[native.clone(), native]).is_err());
    assert!(queries[0].costs.is_none());
}

#[test]
fn database_wal_share_requires_every_entry_to_have_the_same_known_reset() {
    for (since, from, until, unknown, expected) in [
        (Some(SINCE), Some(SINCE), Some(SINCE), "0", Some(0.10)),
        (Some(SINCE), Some(SINCE), Some("2026-01-01T11:00:00Z"), "0", None),
        (Some(SINCE), Some(SINCE), Some(SINCE), "1", None),
        (Some(SINCE), None, None, "0", None),
        (None, Some(SINCE), Some(SINCE), "0", None),
    ] {
        let mut fields = cost_fields("41", since, STARTED, "10", Some("4"), Some("1"));
        fields.extend(total_fields(from, until, unknown));
        let native = Row::from_fields(fields);
        let mut queries = [query(&native)];
        attach_cost_rows(&mut queries, &[native]).unwrap();
        let costs = queries[0].costs.as_ref().unwrap();
        assert_eq!(costs.log_bytes, Some(10.0));
        assert_eq!(costs.log_share, expected);
    }
}

#[test]
fn missing_native_identity_does_not_fall_back_to_a_matching_display_id_or_sql_text() {
    let native = row("41", Some(SINCE), STARTED, "10");
    let mut original = query(&native);
    original.native_identity = None;
    let mut queries = [original];
    attach_cost_rows(&mut queries, &[native]).unwrap();
    assert!(queries[0].costs.is_none());
}
