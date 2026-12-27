//! What one bad value costs: a number only itself, any other value the family that sent it, and another owner all.
use crate::replication::hyperscale::MssqlHyperscaleReplica;
use crate::replication::reads::authority::{fixture::metadata, scope, selected};
use crate::replication::reads::azure_state::fixture::{LOCAL, row as local_row};
use crate::replication::reads::fixture::{availability, geo, layout, primary};
use crate::replication::reads::selection::{
    SelectedRead,
    fixture::{REMOTE, owner, topology},
    read_selected,
};
use crate::replication::samples::{OwnedSample, ReplicationPoint};
use crate::resources::scan_pressure::PressureReadings;
use crate::row::{NativeRow, Val, replace};
use crate::scan::areas::replication::collect_from;
use crate::session::{ReadResult, SqlServerSession, scripted::FakeRead};
use culprit_model::error::{ExpectedValue as E, FoundValue as F, RefusedAnswer};
use culprit_model::{Result, SourceState, StateSourceCoverage, coverage::UnreadCount};
use culprit_protocol::CollectionStop;

type Records = (Vec<ReplicationPoint>, Vec<StateSourceCoverage>);

/// The codes of the local state. A server sends each as a tinyint.
const CODES: [&str; 5] = ["state", "mode", "database_state", "suspend_reason", "synchronization_health"];
const COUNTS: [&str; 7] = [
    "log_send_queue_kb",
    "redo_queue_kb",
    "log_send_rate_kb_per_second",
    "redo_rate_kb_per_second",
    "secondary_lag_seconds",
    "filestream_send_rate_kb_per_second",
    "low_water_mark_for_ghosts",
];

fn unread(columns: &[&str]) -> Vec<UnreadCount> {
    columns.iter().map(|column| UnreadCount { column: (*column).into(), rows: 1, rows_left_out: false }).collect()
}

/// The topology and the local state of one Azure database, the way the capture reads them.
async fn azure(topology: Vec<NativeRow>, state: Vec<NativeRow>) -> Result<(Records, bool)> {
    let owner = owner().await;
    let scope = scope(&owner).unwrap();
    let layout = metadata("2020-01-01T06:00:01Z", true);
    let mut reader = FakeRead::new(vec![Ok(vec![layout]), Ok(topology), Ok(state)]);
    let (parts, witness) = selected(&mut reader, &owner, Some(&scope), 100).await?;
    assert_eq!(reader.queries(), 3);
    Ok((SelectedRead { parts }.into_records(true, None), witness.is_some()))
}

async fn local_state(row: NativeRow) -> Records {
    let (records, witnessed) = azure(vec![topology(0)], vec![row]).await.unwrap();
    assert!(witnessed, "the layout is confirmed as long as one family has facts");
    assert_eq!((records.1[0].state, records.1[0].records), (SourceState::Partial, 1), "the topology stays");
    records
}

fn progress(records: &Records) -> serde_json::Value {
    let Some(OwnedSample::AzureLocal(point)) = records.0.last().map(|point| &point.fact) else {
        panic!("the local row is missing")
    };
    serde_json::to_value(&point.progress).unwrap()
}

const FRAME: [&str; 4] = ["selected_database_id", "observer_replica_id", "updateability", "observed_at"];

/// The local row with NULL in every column but these.
fn only_with(kept: &[&str]) -> NativeRow {
    let value = |name: &str, value: &Val| if kept.contains(&name) { value.clone() } else { Val::Null };
    NativeRow::new(local_row().columns().map(|(name, found)| (name, value(name, found))))
}

#[tokio::test]
async fn a_number_out_of_its_range_costs_the_local_state_only_that_number() {
    let bad = |column, value| (column, Val::Int(value));
    let negative = CODES.into_iter().chain(COUNTS).map(|column| bad(column, -1));
    let oversized = CODES.into_iter().map(|column| bad(column, 256));
    for (column, value) in negative.chain(oversized) {
        let known = progress(&local_state(replace(&local_row(), &[(column, Val::Null)])).await);
        let records = local_state(replace(&local_row(), &[(column, value)])).await;
        assert_eq!(progress(&records), known, "{column} is unknown, and nothing else is");
        assert!(known.get(column).is_none_or(serde_json::Value::is_null), "{column}");
        assert_eq!(records.1[1].unread_counts, unread(&[column]));
        assert_eq!((records.1[1].state, records.1[1].records), (SourceState::Partial, 1));
        assert!(records.1[1].is_valid() && records.1[1].refused.is_none());
    }
    // The greatest numbers that fit stay, and so does a measured zero.
    let edges = CODES.into_iter().filter(|column| *column != "mode").map(|column| bad(column, 255));
    for (column, value) in edges.chain(COUNTS.map(|column| bad(column, i64::MAX))).chain([bad("redo_queue_kb", 0)]) {
        let Val::Int(number) = value else { unreachable!() };
        let records = local_state(replace(&local_row(), &[(column, value)])).await;
        let kept = progress(&records)[column].clone();
        assert_eq!(kept.as_str().map_or_else(|| kept.to_string(), Into::into), number.to_string(), "{column}");
        assert!(records.1[1].unread_counts.is_empty());
    }
    let all = CODES.into_iter().chain(COUNTS).map(|column| bad(column, -1)).collect::<Vec<_>>();
    let mut found = local_state(replace(&local_row(), &all)).await.1[1].unread_counts.clone();
    found.sort_by_key(|count| CODES.iter().chain(&COUNTS).position(|column| *column == count.column));
    assert_eq!(found, unread(&[&CODES[..], &COUNTS].concat()));
}

/// Azure left most of these columns empty even in good times, so an empty row is an ordinary answer.
#[tokio::test]
async fn a_local_state_whose_progress_is_all_null_stays_and_nothing_in_it_becomes_a_zero() {
    let required = ["database_id", "replica_id", "is_local", "state_present"];
    let records = local_state(only_with(&[&required[..], &FRAME].concat())).await;
    let progress = progress(&records);
    let known = progress.as_object().unwrap().iter().filter(|(_, value)| !value.is_null()).collect::<Vec<_>>();
    assert!(known.is_empty(), "{known:?}");
    assert_eq!((records.1[1].state, records.1[1].records), (SourceState::Partial, 1));
    assert!(records.1[1].unread_counts.is_empty() && records.1[1].refused.is_none());
}

#[tokio::test]
async fn a_local_state_that_cannot_be_read_costs_only_itself_and_says_why() {
    let changed = |column, value| vec![replace(&local_row(), &[(column, value)])];
    let without = |column: &str| {
        let row = local_row();
        vec![NativeRow::new(
            row.columns().filter(|(name, _)| *name != column).map(|(name, value)| (name, value.clone())),
        )]
    };
    let text = |value: &str| Val::Text(value.into());
    let empty = |column| vec![replace(&only_with(&FRAME), &[("state_present", Val::Int(0)), (column, Val::Int(0))])];
    let refused = RefusedAnswer::column;
    for (state, answer) in [
        (vec![local_row(), local_row()], RefusedAnswer::Rows { expected: 1, found: 2 }),
        (vec![], RefusedAnswer::Rows { expected: 1, found: 0 }),
        (changed("replica_id", Val::Null), refused("replica_id", E::Id, F::Null)),
        (changed("replica_id", Val::Int(7)), refused("replica_id", E::Id, F::OtherType)),
        (changed("is_local", Val::Null), refused("is_local", E::Flag, F::Null)),
        (changed("is_local", text("yes")), refused("is_local", E::Flag, F::OtherType)),
        (changed("database_id", Val::Null), refused("database_id", E::WholeNumber, F::Null)),
        (changed("database_id", text("7")), refused("database_id", E::WholeNumber, F::OtherType)),
        (without("state_present"), refused("state_present", E::Flag, F::NoColumn)),
        (without("redo_queue_kb"), refused("redo_queue_kb", E::WholeNumber, F::NoColumn)),
        (changed("observer_replica_id", Val::Null), refused("observer_replica_id", E::Id, F::Null)),
        (changed("observed_at", text("soon")), refused("observed_at", E::Time, F::OtherValue)),
        (changed("is_suspended", Val::Int(2)), refused("is_suspended", E::Flag, F::OutOfRange)),
        (changed("state", text("0")), refused("state", E::WholeNumber, F::OtherType)),
        (changed("group_id", text("group")), refused("group_id", E::Id, F::OtherValue)),
        (changed("end_of_log_lsn", text("-1")), refused("end_of_log_lsn", E::LogPosition, F::OtherValue)),
        (changed("native_state", text("a\nb")), refused("native_state", E::Text, F::OtherValue)),
        (
            changed("last_commit_without_offset", text("2020-01-01")),
            refused("last_commit_without_offset", E::Time, F::OtherValue),
        ),
        (changed("mode", Val::Int(0)), refused("mode", E::Nothing, F::OtherValue)),
        (changed("native_mode", text("x")), refused("native_mode", E::Nothing, F::OtherValue)),
        (empty("redo_queue_kb"), refused("redo_queue_kb", E::Nothing, F::OtherValue)),
    ] {
        let ((records, sources), witnessed) = azure(vec![topology(0)], state).await.unwrap();
        assert!(witnessed, "the topology still needs the final check of its layout");
        assert!(matches!(records.as_slice(), [ReplicationPoint { fact: OwnedSample::Hyperscale(_), .. }]));
        assert_eq!((sources[0].state, sources[0].refused.as_ref()), (SourceState::Partial, None));
        assert_eq!((sources[1].state, sources[1].records), (SourceState::Unavailable, 0));
        assert_eq!(sources[1].stopped, Some(CollectionStop::InvalidPage));
        assert_eq!(sources[1].refused, Some(answer));
        assert!(sources.iter().all(StateSourceCoverage::is_valid));
    }
}

#[tokio::test]
async fn a_topology_that_cannot_be_read_leaves_the_local_state() {
    let second = || Val::Text("22222222-2222-2222-2222-222222222222".into());
    let changed = |column, value| {
        vec![topology(0), replace(&replace(&topology(1), &[("replica_id", second())]), &[(column, value)])]
    };
    let text = |value: &str| Val::Text(value.into());
    let refused = RefusedAnswer::column;
    let absent = replace(&topology(0), &[("topology_present", Val::Int(0))]);
    let long = "x".repeat(257);
    for (rows, answer) in [
        (vec![], RefusedAnswer::Rows { expected: 1, found: 0 }),
        (vec![absent.clone(), topology(0)], RefusedAnswer::Rows { expected: 1, found: 2 }),
        (vec![absent], refused("replica_id", E::Nothing, F::OtherValue)),
        (vec![topology(0), topology(0)], refused("replica_id", E::Id, F::OtherValue)),
        (changed("replica_id", Val::Null), refused("replica_id", E::Id, F::Null)),
        (changed("is_local", Val::Int(1)), refused("is_local", E::Flag, F::OtherValue)),
        (changed("replica_role", Val::Int(2)), refused("parent_replica_id", E::Nothing, F::OtherValue)),
        (changed("parent_replica_id", second()), refused("parent_replica_id", E::Id, F::OtherValue)),
        (changed("local_database_id", Val::Int(1 << 31)), refused("local_database_id", E::WholeNumber, F::OutOfRange)),
        (changed("replica_server_name", text(&long[..129])), refused("replica_server_name", E::Text, F::OtherValue)),
        (changed("native_role", text(&long)), refused("native_role", E::Text, F::OtherValue)),
    ] {
        let ((records, sources), witnessed) = azure(rows, vec![local_row()]).await.unwrap();
        assert!(witnessed);
        assert!(matches!(records.as_slice(), [ReplicationPoint { fact: OwnedSample::AzureLocal(_), .. }]));
        assert_eq!((sources[0].state, sources[0].refused.as_ref()), (SourceState::Unavailable, Some(&answer)));
        assert_eq!((sources[1].state, sources[1].records), (SourceState::Partial, 1));
    }
    // Without facts from either family there is no layout to confirm, and the geo links before them stay.
    let ((records, sources), witnessed) = azure(vec![], vec![]).await.unwrap();
    assert!(records.is_empty() && !witnessed);
    assert!(sources.iter().all(|source| source.state == SourceState::Unavailable && source.refused.is_some()));
}

#[tokio::test]
async fn a_number_out_of_its_range_costs_the_topology_only_that_number() {
    for (column, value) in
        [("replica_role", -1), ("replica_role", 256), ("local_database_id", -1), ("local_database_id", 1 << 32)]
    {
        let rows = vec![replace(&topology(0), &[(column, Val::Int(value))])];
        let ((records, sources), _) = azure(rows, vec![local_row()]).await.unwrap();
        let [ReplicationPoint { fact: OwnedSample::Hyperscale(point), .. }, _] = records.as_slice() else { panic!() };
        let MssqlHyperscaleReplica { replica_role, local_database_id, .. } = &**point;
        let kept = if column == "replica_role" { (None, Some(70)) } else { (Some(0), None) };
        assert_eq!((*replica_role, *local_database_id), kept);
        assert_eq!(sources[0].unread_counts, unread(&[column]));
    }
}

#[tokio::test]
async fn a_layout_that_cannot_be_read_costs_both_azure_families_but_not_the_whole_read() {
    let owner = owner().await;
    let scope = scope(&owner).unwrap();
    let layout = metadata("2020-01-01T06:00:01Z", true);
    for (rows, answer) in [
        (vec![], RefusedAnswer::Rows { expected: 1, found: 0 }),
        (
            vec![replace(&layout, &[("supported_columns", Val::Null)])],
            RefusedAnswer::column("supported_columns", E::WholeNumber, F::Null),
        ),
        (vec![replace(&layout, &[("observed_at", Val::Null)])], RefusedAnswer::column("observed_at", E::Time, F::Null)),
    ] {
        let mut reader = FakeRead::new(vec![Ok(rows)]);
        let (parts, witness) = selected(&mut reader, &owner, Some(&scope), 100).await.unwrap();
        assert!(witness.is_none());
        assert_eq!(reader.queries(), 1);
        let (_, sources) = SelectedRead { parts }.into_records(true, None);
        assert_eq!(sources.len(), 2);
        assert!(sources.iter().all(|source| source.refused.as_ref() == Some(&answer)));
    }
    let foreign = replace(&layout, &[("observer_replica_id", Val::Text(REMOTE.into()))]);
    let mut reader = FakeRead::new(vec![Ok(vec![foreign])]);
    let error = selected(&mut reader, &owner, Some(&scope), 100).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
}

/// Another owner ends the whole read, also next to a row that is malformed.
#[tokio::test]
async fn another_owner_is_never_taken_for_a_malformed_row() {
    let changed = |row: NativeRow, column, value| replace(&row, &[(column, value)]);
    let foreign = |row: NativeRow| changed(row, "observer_replica_id", Val::Text(REMOTE.into()));
    let malformed = |row: NativeRow| changed(row, "replica_id", Val::Null);
    for (rows, state) in [
        (vec![topology(0)], vec![foreign(local_row())]),
        (vec![topology(0)], vec![malformed(local_row()), foreign(local_row())]),
        (vec![topology(0)], vec![changed(local_row(), "replica_id", Val::Text(REMOTE.into()))]),
        (vec![topology(0)], vec![changed(local_row(), "database_id", Val::Int(8))]),
        (vec![topology(0)], vec![changed(local_row(), "is_local", Val::Int(0))]),
        (vec![topology(0)], vec![changed(local_row(), "updateability", Val::Text("READ_ONLY".into()))]),
        (vec![malformed(topology(0)), foreign(topology(1))], vec![local_row()]),
    ] {
        let owner = owner().await;
        let scope = scope(&owner).unwrap();
        let layout = metadata("2020-01-01T06:00:01Z", true);
        let mut reader = FakeRead::new(vec![Ok(vec![layout]), Ok(rows), Ok(state)]);
        let error = selected(&mut reader, &owner, Some(&scope), 100).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(error.refused_answer().is_none());
    }
}

fn managed(groups: NativeRow, links: NativeRow) -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), groups]), Ok(vec![links])]
}

#[tokio::test]
async fn availability_groups_and_geo_links_lose_only_the_number_that_is_out_of_range() {
    let codes = [
        "database_id",
        "group_primary_recovery_health",
        "group_failure_condition_level",
        "group_cluster_type",
        "replica_role",
        "replica_operational_state",
        "replica_connected_state",
        "replica_backup_priority",
        "group_health_check_timeout_ms",
        "group_configuration_sequence",
        "replica_session_timeout_seconds",
    ];
    for column in codes.into_iter().chain(CODES).chain(COUNTS) {
        let row = |value| replace(&availability(), &[(column, value)]);
        let mut reader = FakeRead::new(managed(row(Val::Int(-1)), geo()));
        let (records, sources) = read_selected(&mut reader, 8, 10).await.unwrap().into_records(true, None);
        assert_eq!(sources[0].unread_counts, unread(&[column]));
        assert!(sources[0].refused.is_none() && sources[0].is_valid());
        let mut reader = FakeRead::new(managed(row(Val::Null), geo()));
        let (known, _) = read_selected(&mut reader, 8, 10).await.unwrap().into_records(true, None);
        let facts = |records: &[ReplicationPoint]| records.iter().map(|row| row.fact.clone()).collect::<Vec<_>>();
        assert_eq!(facts(&records), facts(&known), "{column} is unknown, and nothing else is");
        assert_eq!(records.len(), 3);
    }
    // An error number may be negative, but it has to fit.
    let error = |value| replace(&availability(), &[("replica_last_connect_error_number", Val::Int(value))]);
    for (value, lost) in [(-2, false), (i64::from(i32::MIN), false), (i64::from(i32::MAX) + 1, true)] {
        let mut reader = FakeRead::new(managed(error(value), geo()));
        let (records, sources) = read_selected(&mut reader, 8, 10).await.unwrap().into_records(true, None);
        assert_eq!(sources[0].unread_counts.is_empty(), !lost);
        let OwnedSample::Availability(row) = &records[1].fact else { panic!() };
        let number = row.replica.as_ref().unwrap().last_connect_error_number;
        assert_eq!(number.map(i64::from), (!lost).then_some(value));
    }
    for (column, value) in [("lag_seconds", -1), ("state", -1), ("state", 256), ("secondary_allow_connections", 256)] {
        let mut reader = FakeRead::new(managed(availability(), replace(&geo(), &[(column, Val::Int(value))])));
        let (records, sources) = read_selected(&mut reader, 8, 10).await.unwrap().into_records(true, None);
        assert_eq!(sources[1].unread_counts, unread(&[column]));
        assert_eq!((sources[1].state, records.len()), (SourceState::Collected, 3));
        let OwnedSample::Geo(link) = &records[2].fact else { panic!() };
        assert_eq!(link.lag_seconds.is_none(), column == "lag_seconds");
        assert_eq!(link.state.is_none(), column == "state");
    }
}

#[tokio::test]
async fn an_unusable_answer_about_one_native_family_leaves_the_other() {
    let text = |value: &str| Val::Text(value.into());
    let refused = RefusedAnswer::column;
    let other = "33333333-2222-3333-4444-555555555555";
    for (column, value, answer) in [
        ("group_id", text("group"), refused("group_catalog_id", E::Id, F::OtherValue)),
        ("replica_id", Val::Null, refused("replica_id", E::Text, F::Null)),
        ("is_primary", Val::Int(2), refused("is_primary", E::Flag, F::OutOfRange)),
        ("group_state_id", text(other), refused("group_state_id", E::Id, F::OtherValue)),
        ("group_state_id", Val::Null, refused("group_state_id", E::Id, F::Null)),
        ("group_catalog_id", Val::Null, refused("group_catalog_id", E::Id, F::Null)),
        ("replica_state_id", Val::Null, refused("replica_state_id", E::Id, F::Null)),
        ("replica_catalog_id", Val::Null, refused("replica_catalog_id", E::Id, F::Null)),
        ("database_id", Val::Int(0), refused("database_id", E::WholeNumber, F::OutOfRange)),
        ("database_name", text("a\tb"), refused("database_name", E::Text, F::OtherValue)),
        ("group_name", text("a\tb"), refused("group_name", E::Text, F::OtherValue)),
        ("replica_endpoint_url", text("a\tb"), refused("replica_endpoint_url", E::Text, F::OtherValue)),
        (
            "replica_created_without_offset",
            text("yesterday"),
            refused("replica_created_without_offset", E::Time, F::OtherValue),
        ),
    ] {
        let mut reader = FakeRead::new(managed(replace(&availability(), &[(column, value)]), geo()));
        let (records, sources) = read_selected(&mut reader, 8, 10).await.unwrap().into_records(true, None);
        assert_eq!((sources[0].state, sources[0].refused.as_ref()), (SourceState::Unavailable, Some(&answer)));
        assert_eq!((sources[1].state, sources[1].refused.as_ref()), (SourceState::Collected, None));
        assert!(matches!(records.as_slice(), [ReplicationPoint { fact: OwnedSample::Geo(_), .. }]));
        assert_eq!(reader.queries(), 3, "a completed statement leaves the session to the next family");
    }
    for (column, value, answer) in [
        ("link_id", text("link"), refused("link_id", E::Id, F::OtherValue)),
        ("role", Val::Int(1), refused("lag_seconds", E::Nothing, F::OtherValue)),
        ("partner_server", text("a\tb"), refused("partner_server", E::Text, F::OtherValue)),
        ("last_replication_at", text("2020-01-01T00:00:00"), refused("last_replication_at", E::Time, F::OtherValue)),
    ] {
        let mut reader = FakeRead::new(managed(availability(), replace(&geo(), &[(column, value)])));
        let (records, sources) = read_selected(&mut reader, 8, 10).await.unwrap().into_records(true, None);
        assert_eq!((sources[1].state, sources[1].refused.as_ref()), (SourceState::Unavailable, Some(&answer)));
        assert_eq!((sources[0].state, records.len()), (SourceState::Collected, 2));
    }
    let mut twice = managed(availability(), geo());
    twice[2] = Ok(vec![geo(), geo()]);
    let (_, sources) = read_selected(&mut FakeRead::new(twice), 8, 10).await.unwrap().into_records(true, None);
    assert_eq!(sources[1].refused, Some(refused("link_id", E::Id, F::OtherValue)));
}

#[tokio::test]
async fn a_scan_names_the_refused_column_and_the_numbers_it_shows_nothing_for() {
    let scan = async |groups: NativeRow, links: NativeRow| {
        let mut reader = FakeRead::new(managed(groups, links));
        let mut pressure = Some(PressureReadings::default());
        let coverage = collect_from(&mut reader, 8, "controlled guidance", &mut Vec::new(), &mut pressure).await;
        assert_eq!(reader.closed, 1);
        let (_, _, notes) = coverage.finish();
        let notes = notes.iter().map(|note| note.message.text().to_string()).collect::<Vec<_>>();
        (notes, pressure.unwrap().base.replicas.len())
    };
    let (notes, replicas) = scan(availability(), replace(&geo(), &[("link_id", Val::Text("link".into()))])).await;
    let answer = RefusedAnswer::column("link_id", E::Id, F::OtherValue).message().render();
    let unread = "A native replication view was unavailable on this connection.";
    assert!(notes.contains(&format!("{unread} {answer}")), "{notes:?}");
    assert_eq!(replicas, 1, "the availability group is shown");
    let (notes, replicas) = scan(availability(), replace(&geo(), &[("lag_seconds", Val::Int(-1))])).await;
    let count = UnreadCount { column: "lag_seconds".into(), rows: 1, rows_left_out: false };
    assert!(notes.contains(&count.message(crate::sources::REPLICATION.name).render()), "{notes:?}");
    assert_eq!(replicas, 2);
    assert_ne!(LOCAL, REMOTE);
}
