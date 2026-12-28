//! A week without reads adds up from the captures of the indexes, because a server forgets its counters when it restarts.
use super::super::operational_tests::after;
use super::*;
use crate::capture_fixtures::MssqlFact;
use culprit_core::{DerivedDiagnosis, Observation, ObservationBody, facts::EngineFact};
use culprit_model::{
    ResetMarker,
    check_evidence::CheckStatus,
    coverage::UnreadAnswer,
    error::{DeclaredRight, SourceRefusal},
    ledger::EarlierPages,
    native_counters::CounterNature,
    t,
};
use culprit_mssql_portable::reports::catalog::{MssqlIndexUsage, MssqlIndexUsageCounters};
use culprit_protocol::AnalyzedHour;
use std::ops::RangeInclusive;

const UNUSED: &str = "unused-index";
const OVERLAPPING: &str = "overlapping-index";

/// What the capture of the last of these January days says. Each is judged after the ones before it. `captures` gets a
/// day and returns its indexes, with the catalogs that they are judged beside.
async fn judged<const N: usize>(
    days: RangeInclusive<u32>,
    captures: impl AsyncFn(u32) -> [EvidenceCapture; N],
) -> DerivedDiagnosis {
    let (policy, display) = (policy(), display());
    let mut kept = EarlierPages::default();
    let mut last = None;
    for day in days {
        let captures = captures(day).await;
        let originals = captures.each_ref().map(|capture| capture.verified_original().unwrap());
        let selected = originals.each_ref();
        let replayed = policy.replay(&selected, "2020-02-01T00:00:00Z", &display, vec![], after(&kept));
        let (output, hours) = replayed.map(|replayed| (replayed.diagnosis, replayed.hours)).unwrap();
        let unread = originals
            .iter()
            .filter_map(|original| original.source().observation.snapshot())
            .flat_map(|snapshot| &snapshot.sources)
            .any(|source| source.unread_use.is_some());
        if unread {
            assert!(hours.is_empty(), "missing counters cannot count toward a week without reads");
        } else {
            let [AnalyzedHour { page, .. }] = <[AnalyzedHour; 1]>::try_from(hours).unwrap();
            kept.hours.push(page);
        }
        last = Some(output);
    }
    let last = last.expect("at least one day");
    last.validate().unwrap();
    last
}

fn unused(diagnosis: &DerivedDiagnosis) -> (Vec<&str>, Option<String>) {
    said_by(UNUSED, diagnosis)
}

/// The summaries of the findings of a check, and why it couldn't judge.
fn said_by<'a>(check: &str, diagnosis: &'a DerivedDiagnosis) -> (Vec<&'a str>, Option<String>) {
    findings_and_reason(check, diagnosis, CheckStatus::InsufficientEvidence)
}

fn findings_and_reason<'a>(
    check: &str,
    diagnosis: &'a DerivedDiagnosis,
    when_unassessed: CheckStatus,
) -> (Vec<&'a str>, Option<String>) {
    let found = diagnosis.findings.iter().filter(|row| row.finding.check == *check);
    let checks = &diagnosis.description.finding_evaluations.checks;
    let state = checks.iter().find(|state| state.check == *check).expect("the check says something");
    let reason = state.reason.as_ref().map(|reason| {
        assert_eq!(state.status, when_unassessed);
        reason.clone()
    });
    (found.map(|row| row.finding.summary.as_str()).collect(), reason)
}

fn at(day: u32, clock: &str) -> String {
    format!("2020-01-{day:02}T{clock}Z")
}

/// The only index of a SQL Server table, with its catalogs. The server restarts late on the 5th.
async fn mssql_on(anchor: &NativeProjection<'_>, day: u32, seeks: u64) -> [EvidenceCapture; 4] {
    let (now, earlier, sequence) = (at(day, "10:00:00"), at(day, "09:00:00"), u64::from(day) * 10);
    let (header, mut rows) = index_rows(anchor, &now, false, false);
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlIndex(index))),
        ..
    }) = &mut rows[0]
    else {
        panic!("an index")
    };
    index.filter = None;
    index.reserved_bytes = Some(Counter::new(4 * 1_048_576));
    index.usage = MssqlIndexUsage::Observed(Box::new(MssqlIndexUsageCounters {
        row_present: true,
        user_seeks: Some(Counter::new(seeks)),
        user_scans: Some(Counter::new(0)),
        user_lookups: Some(Counter::new(0)),
        user_updates: Some(Counter::new(9_000)),
        last_user_seek_without_offset: None,
        last_user_scan_without_offset: None,
        last_user_lookup_without_offset: None,
        last_user_update_without_offset: None,
        reset: ResetMarker::At(if day <= 5 { at(2, "00:00:00") } else { at(5, "22:00:00") }),
    }));
    let name = culprit_model::coverage::sources::FOREIGN_KEYS;
    let keys = source(anchor, SnapshotDataset::ForeignKeys, name, &earlier, 0, false);
    [
        capture(header, rows, sequence, &now, EvidenceFamily::OperationalSamples).await,
        table(anchor, &earlier, sequence + 1, false).await,
        columns(anchor, &earlier, sequence + 2).await,
        capture(keys, vec![], sequence + 3, &earlier, EvidenceFamily::ObjectDefinitions).await,
    ]
}

/// On the 5th, the counters cover three days and ten hours. After the restart, they add a day with each capture.
#[tokio::test]
async fn an_unread_index_of_a_server_that_restarts_is_reported_after_seven_counted_days() {
    let query = query().await;
    let anchor = query.verified_original().unwrap();
    let until = async |day, seeks| judged(2..=day, async |day| mssql_on(&anchor, day, seeks).await).await;

    let week = until(10, 0).await;
    let (found, reason) = unused(&week);
    let [summary] = found[..] else { panic!("{found:?}, {reason:?}") };
    assert!(summary.contains("on this server in the 7 days that were counted"), "{summary}");
    assert!(summary.contains("If you have replicas, check them too"), "{summary}");

    assert_eq!(unused(&until(9, 0).await), (vec![], Some(t!("evidence.index_usage_week"))));
    assert_eq!(unused(&until(10, 5).await), (vec![], None), "somebody reads it");
}

/// A database in an elastic pool shows its indexes to a login with rights on it, but not how often it used them.
#[tokio::test]
async fn an_index_without_its_use_is_never_called_unused_and_the_check_names_the_right() {
    let query = query().await;
    let anchor = query.verified_original().unwrap();
    let role = SourceRefusal::missing_right(&[DeclaredRight::everywhere("##MS_ServerStateReader##")]);
    let refused = UnreadAnswer::Refused(Box::new(role));
    let day = judged(2..=10, async |day| {
        let (now, sequence) = (at(day, "10:00:00"), u64::from(day) * 10);
        let [_, table, columns, keys] = mssql_on(&anchor, day, 0).await;
        let (mut header, mut rows) = index_rows(&anchor, &now, false, false);
        let TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlIndex(index))),
            ..
        }) = &mut rows[0]
        else {
            panic!("an index")
        };
        (index.filter, index.usage) = (None, MssqlIndexUsage::NotCollected);
        let SourceObservation::Snapshot { snapshot, .. } = &mut header.observation else { panic!("a list") };
        for source in &mut snapshot.sources {
            *source = source.clone().with_unread_use(Some(refused.clone()));
        }
        [capture(header, rows, sequence, &now, EvidenceFamily::OperationalSamples).await, table, columns, keys]
    })
    .await;
    let (found, reason) = findings_and_reason(UNUSED, &day, CheckStatus::Unavailable);
    let reason = reason.unwrap();
    assert_eq!(found, [""; 0]);
    assert!(reason.starts_with("The server didn't show how often the indexes are used"), "{reason}");
    assert!(reason.contains("##MS_ServerStateReader##"), "{reason}");
}

/// Two indexes of a PostgreSQL table with counters that are months old, and the catalogs. The first index has this
/// object ID on this day.
async fn postgres_on(day: u32, oid: &str, scans: u64) -> [EvidenceCapture; 4] {
    let (now, earlier, sequence) = (at(day, "10:00:00"), at(day, "09:00:00"), u64::from(day) * 10);
    let index = |oid, name, column, scans| {
        let mut row = postgres::index(oid, name, column, "3126", Some(""), None);
        let TelemetryRecord::Operational(Observation { body: ObservationBody::CatalogCounters(index), .. }) = &mut row
        else {
            panic!("an index")
        };
        let (scope, view) = (MeasurementScope::Database, "pg_stat_user_indexes");
        let mut counted = NativeCounterSample::gauge("idx_scan", scans, CounterUnit::Count, scope, view, "idx_scan");
        counted.nature = CounterNature::Cumulative;
        counted.reset = ResetMarker::At("2019-06-01T00:00:00Z".into());
        index.counters.counters.push(counted);
        row
    };
    let saved = async |dataset, source: &str, rows: Vec<_>, nth, at: &str, family| {
        let mut header = postgres::snapshot(dataset, source, rows.len() as u32);
        set_native_clock(&mut header, at);
        capture(header, rows, sequence + nth, at, family).await
    };
    let (samples, definitions) = (EvidenceFamily::OperationalSamples, EvidenceFamily::ObjectDefinitions);
    let indexes = vec![index(oid, "users_email_idx", "1", scans), index("50009", "users_tenant_idx", "2", 7)];
    let columns = vec![postgres::column("email", "1"), postgres::column("tenant", "2")];
    let tables = vec![postgres::table()];
    [
        saved(SnapshotDataset::Indexes, "pg_stat_user_indexes", indexes, 0, &now, samples).await,
        saved(SnapshotDataset::Tables, "pg_stat_user_tables", tables, 1, &earlier, samples).await,
        saved(SnapshotDataset::Columns, postgres::COLUMNS.source(), columns, 2, &earlier, definitions).await,
        saved(SnapshotDataset::ForeignKeys, "pg_constraint", vec![], 3, &earlier, definitions).await,
    ]
}

/// PostgreSQL doesn't say when an index was created. So its days start with the first capture that has it.
#[tokio::test]
async fn an_unread_index_of_unknown_age_is_reported_a_week_after_its_first_capture() {
    let week = judged(2..=9, async |day| postgres_on(day, "50001", 0).await).await;
    let (found, reason) = unused(&week);
    let [summary] = found[..] else { panic!("{found:?}, {reason:?}") };
    assert!(summary.contains("users_email_idx on this server in the 7 days that were counted"), "{summary}");

    let too_short = || Some(t!("evidence.index_usage_week"));
    let short = judged(2..=8, async |day| postgres_on(day, "50001", 0).await).await;
    assert_eq!(unused(&short), (vec![], too_short()));
    let created_again =
        judged(2..=9, async |day| postgres_on(day, if day < 8 { "50001" } else { "50002" }, 0).await).await;
    assert_eq!(unused(&created_again), (vec![], too_short()), "another index with the same name");
    let healthy = judged(2..=9, async |day| postgres_on(day, "50001", 3).await).await;
    assert_eq!(unused(&healthy), (vec![], None));
}

const NODES: [&str; 3] = ["yb-1", "yb-2", "yb-3"];

/// The indexes of a YugabyteDB table that a node lists, and the catalogs. An address leads to the three nodes in turn, and
/// each of them counts only its own reads.
async fn yugabyte_on(day: u32, list: impl Fn(&str) -> Vec<TelemetryRecord>) -> [EvidenceCapture; 4] {
    let (now, earlier, sequence) = (at(day, "10:00:00"), at(day, "09:00:00"), u64::from(day) * 10);
    let node = NODES[day as usize % NODES.len()];
    let mut indexes = list(node);
    indexes.push(yugabyte::index("60001", "orders_pkey", "true", "1", "4", Some((node, 7))));
    let saved = async |(mut header, rows): (_, Vec<_>), nth, at: &str, family| {
        set_native_clock(&mut header, at);
        capture(header, rows, sequence + nth, at, family).await
    };
    let (samples, definitions) = (EvidenceFamily::OperationalSamples, EvidenceFamily::ObjectDefinitions);
    let mut columns = yugabyte::columns();
    columns.push(yugabyte::column("placed_on", "date", "3"));
    let columns = (yugabyte::snapshot(SnapshotDataset::Columns, "pg_attribute", 3), columns);
    let foreign_keys = (yugabyte::snapshot(SnapshotDataset::ForeignKeys, "pg_constraint", 0), vec![]);
    [
        saved(yugabyte::indexes_on(node, &NODES, indexes), 0, &now, samples).await,
        saved(yugabyte::table("16384"), 1, &earlier, samples).await,
        saved(columns, 2, &earlier, definitions).await,
        saved(foreign_keys, 3, &earlier, definitions).await,
    ]
}

/// An index with this many reads on the third node, and none on the others.
async fn read_on_one_node(day: u32, scans: u64) -> [EvidenceCapture; 4] {
    let list = |node: &str| {
        let scans = if node == NODES[2] { scans } else { 0 };
        vec![yugabyte::index("60002", "orders_acct_idx", "false", "2", "4", Some((node, scans)))]
    };
    yugabyte_on(day, list).await
}

/// The nodes answer first on the 2nd, the 3rd and the 4th. On the 13th, all of them have been asked again since the 11th.
#[tokio::test]
async fn an_index_of_a_cluster_is_unread_only_if_every_node_says_so_for_a_week() {
    let until = async |day, scans| judged(2..=day, async |day| read_on_one_node(day, scans).await).await;

    let week = until(13, 0).await;
    let (found, reason) = unused(&week);
    let [summary] = found[..] else { panic!("{found:?}, {reason:?}") };
    let counted = "orders_acct_idx on the cluster's current nodes in the 7 days that were counted";
    assert!(summary.contains(counted), "{summary}");
    assert!(!summary.contains(" 0 B"), "nobody knows its size: {summary}");

    assert_eq!(unused(&until(12, 0).await), (vec![], Some(t!("evidence.index_usage_week"))));
    assert_eq!(unused(&until(13, 5).await), (vec![], None), "one of the nodes reads it");
}

#[tokio::test]
async fn a_node_that_nobody_asked_is_named_in_place_of_a_verdict() {
    let judged = judged(2..=3, async |day| read_on_one_node(day, 0).await).await;
    let checks = &judged.description.finding_evaluations.checks;
    let state = checks.iter().find(|state| state.check == UNUSED).unwrap();
    let missing = t!("collection.index_reads.unknown_members", members = "yb-2.example.invalid");
    assert_eq!((state.status, state.reason.as_ref()), (CheckStatus::Unavailable, Some(&missing)));
}

/// Nobody says how old an index is. But it was there when a capture had it first, whichever node that one came from. The
/// reads are those of all three nodes.
#[tokio::test]
async fn a_barely_read_index_of_a_cluster_is_reported_a_week_after_its_first_capture() {
    let list = |node: &str| {
        vec![
            yugabyte::index("60003", "orders_acct_id_idx", "false", "2 1", "4 0", Some((node, 3))),
            yugabyte::index("60004", "orders_acct_day_id_idx", "false", "2 3 1", "4 0 0", Some((node, 5_000))),
        ]
    };
    let until = async |day| judged(2..=day, async |day| yugabyte_on(day, list).await).await;

    let week = until(9).await;
    let (found, reason) = said_by(OVERLAPPING, &week);
    let [summary] = found[..] else { panic!("{found:?}, {reason:?}") };
    assert!(summary.contains("orders_acct_id_idx was read 9 times"), "{summary}");
    assert!(summary.contains("orders_acct_day_id_idx 15K times"), "{summary}");
    assert_eq!(said_by(OVERLAPPING, &until(8).await), (vec![], Some(t!("evidence.index_usage_new"))));
}
