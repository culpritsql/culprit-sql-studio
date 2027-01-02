use super::*;
use crate::scan_sources as sources;
use culprit_model::catalog::IndexUsageScope;
use culprit_protocol::text_query::QueryRead;
use culprit_protocol::text_query::Row;
use std::collections::VecDeque;

const FIRST: &str = "11111111111111111111111111111111";
const SECOND: &str = "22222222222222222222222222222222";

struct Reader {
    replies: VecDeque<Vec<Row>>,
    calls: usize,
    notice_on: Option<usize>,
}

#[async_trait::async_trait]
impl QueryRead for Reader {
    async fn query(&mut self, _: &str, _: usize) -> Result<Vec<Row>> {
        self.calls += 1;
        Ok(self.replies.pop_front().expect("only the existing five bounded population reads are allowed"))
    }
}
impl NoticeRead for Reader {
    fn notices(&self) -> u64 {
        u64::from(self.notice_on.is_some_and(|call| self.calls >= call))
    }
}

fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(name, value)| ((*name).into(), value.map(str::to_owned))))
}
fn nodes() -> Vec<Row> {
    [FIRST, SECOND].into_iter().map(|node| row(&[("node", Some(node))])).collect()
}
fn epochs() -> Vec<Row> {
    [FIRST, SECOND]
        .into_iter()
        .map(|node| row(&[("node", Some(node)), ("reset", Some("2026-10-01T00:00:00Z"))]))
        .collect()
}
fn indexes() -> Vec<IndexStat> {
    vec![
        serde_json::from_value(serde_json::json!({
            "schema":"public","table":"orders","name":"orders_id_idx","kind":"lsm","columns":["id"],"include":[],
            "is_unique":true,"is_primary_key":true,"is_clustered":false,"is_disabled":false
        }))
        .unwrap(),
    ]
}
fn probe(global: bool) -> Probe {
    Probe {
        identity: crate::probe::Identity {
            now: "2026-10-11T00:00:00Z".into(),
            started: Some("2020-01-01T00:00:00Z".into()),
            version: "2025.2.0.0".into(),
            compatibility: 150002,
            database: "fixture".into(),
            oid: 42,
            statement_role: None,
        },
        node: Some(FIRST.into()),
        cluster: global,
        global,
        has_global_views: true,
        statements: false,
        statement_schema: None,
        statement_info: false,
        metrics: false,
        rpc_metrics: false,
        ash_requests: crate::probe::AshRequests::Unknown,
    }
}
fn reader(indexes: &[IndexStat]) -> Reader {
    let index = &indexes[0];
    let usage = row(&[
        ("schemaname", Some(&index.schema)),
        ("relname", Some(&index.table)),
        ("indexrelname", Some(&index.name)),
        ("reads", Some("9264")),
        ("nodes", Some("2")),
        ("contributors", Some(&format!("{FIRST},{SECOND}"))),
    ]);
    Reader { replies: vec![nodes(), epochs(), vec![usage], epochs(), nodes()].into(), calls: 0, notice_on: None }
}

#[tokio::test]
async fn a_complete_current_population_preserves_positive_totals_without_proving_historical_membership() {
    let mut indexes = indexes();
    let mut reader = reader(&indexes);
    let mut coverage = Coverage::default();
    let (population, start) = read(&mut reader, &probe(true), &[], &mut indexes, &mut coverage).await;
    assert_eq!(start.unwrap().hours_until(&probe(true).now), Some(240.0));
    assert_eq!(reader.calls, 5);
    assert!(reader.replies.is_empty());
    assert_eq!(population, IndexPopulation::ObservedMembers);
    assert_eq!(population.usage_scope(), Some(IndexUsageScope::ObservedMembers));
    assert_eq!(indexes[0].reads, Some(9264.0));
    assert_eq!(indexes[0].counters_since.as_deref(), Some("2026-10-01T00:00:00Z"));
    assert!(
        coverage
            .outcomes()
            .iter()
            .any(|source| source.source == sources::INDEX_USAGE.name && source.state == SourceState::Collected)
    );
    let no_rate = culprit_model::message!("provider.yugabyte.coverage.index_usage_epochs");
    assert!(!coverage.finish().2.iter().any(|note| note.message.source() == Some(&no_rate)));
}

#[tokio::test]
async fn old_epochs_and_zero_reads_on_all_current_members_never_establish_historical_membership() {
    let mut indexes = indexes();
    let mut reader = reader(&indexes);
    let index = &indexes[0];
    reader.replies[2][0] = row(&[
        ("schemaname", Some(&index.schema)),
        ("relname", Some(&index.table)),
        ("indexrelname", Some(&index.name)),
        ("reads", Some("0")),
        ("nodes", Some("2")),
        ("contributors", Some(&format!("{FIRST},{SECOND}"))),
    ]);
    let mut coverage = Coverage::default();
    let (population, _) = read(&mut reader, &probe(true), &[], &mut indexes, &mut coverage).await;
    assert_eq!(reader.calls, 5);
    assert!(reader.replies.is_empty());
    assert_eq!(indexes[0].reads, Some(0.0));
    assert_eq!(indexes[0].counters_since.as_deref(), Some("2026-10-01T00:00:00Z"));
    assert_eq!(population, IndexPopulation::ObservedMembers);
    assert!(
        coverage
            .outcomes()
            .iter()
            .any(|source| source.source == sources::INDEX_USAGE.name && source.state == SourceState::Collected)
    );
}

/// With more than 10,000 indexes a scan used to say of none how often it was read.
#[tokio::test]
async fn an_index_without_room_in_the_list_leaves_the_others_their_counts() {
    for (all, state, known) in [
        ("1", SourceState::Partial, IndexPopulation::Unqualified),
        ("12345", SourceState::Partial, IndexPopulation::ObservedMembers),
    ] {
        let mut indexes = indexes();
        let mut reader = reader(&indexes);
        let counted = ["schemaname", "relname", "indexrelname", "reads", "nodes", "contributors"];
        let counted = counted.map(|name| (name.to_owned(), reader.replies[2][0].text(name)));
        reader.replies[2][0] = Row::from_fields(counted.into_iter().chain([("all_rows".into(), Some(all.into()))]));
        // The list doesn't have this one.
        indexes.push(IndexStat { name: "orders_often_read_idx".into(), ..indexes[0].clone() });
        let mut coverage = Coverage::default();
        let (population, _) = read(&mut reader, &probe(true), &[], &mut indexes, &mut coverage).await;
        assert_eq!(indexes.iter().map(|index| index.reads).collect::<Vec<_>>(), [Some(9264.0), None]);
        assert_eq!(population, known, "{all}");
        let outcomes = coverage.outcomes();
        let outcome = outcomes.iter().find(|outcome| outcome.source == sources::INDEX_USAGE.name).unwrap();
        assert_eq!(outcome.state, state);
        assert_eq!(outcome.reason_text().is_some_and(|reason| reason.contains("12,345")), all == "12345");
    }
}

#[tokio::test]
async fn changed_contributors_epochs_or_partial_index_rows_withdraw_previous_global_scope() {
    for changed in ["inventory", "epoch", "warning", "index-contributors"] {
        let mut indexes = indexes();
        let mut reader = reader(&indexes);
        match changed {
            "inventory" => reader.replies[4].truncate(1),
            "epoch" => {
                reader.replies[3][0] = row(&[("node", Some(FIRST)), ("reset", Some("2026-10-10T00:00:00Z"))]);
            }
            "warning" => reader.notice_on = Some(3),
            _ => {
                let index = &indexes[0];
                reader.replies[2][0] = row(&[
                    ("schemaname", Some(&index.schema)),
                    ("relname", Some(&index.table)),
                    ("indexrelname", Some(&index.name)),
                    ("reads", Some("0")),
                    ("nodes", Some("1")),
                ]);
            }
        }
        let mut coverage = Coverage::default();
        let (population, _) = read(&mut reader, &probe(true), &[], &mut indexes, &mut coverage).await;
        assert_eq!(reader.calls, 5);
        assert!(reader.replies.is_empty());
        assert_eq!(population, IndexPopulation::Unqualified, "{changed}");
        assert!(
            coverage
                .outcomes()
                .iter()
                .any(|source| source.source == sources::INDEX_USAGE.name && source.state == SourceState::Partial),
            "{changed}"
        );
    }
}

#[tokio::test]
async fn a_local_projection_does_not_inherit_global_scope_from_an_old_snapshot_or_long_uptime() {
    let mut indexes = indexes();
    let original_reads = indexes[0].reads;
    let mut reader = Reader { replies: VecDeque::new(), calls: 0, notice_on: None };
    let mut coverage = Coverage::default();
    let (population, _) = read(&mut reader, &probe(false), &[], &mut indexes, &mut coverage).await;
    assert_eq!(reader.calls, 0);
    assert_eq!(population, IndexPopulation::LocalMember);
    assert_eq!(population.usage_scope(), Some(IndexUsageScope::ConnectedMember));
    assert_eq!(indexes[0].reads, original_reads);
    assert!(
        coverage
            .outcomes()
            .iter()
            .any(|source| source.source == sources::INDEX_USAGE.name && source.state == SourceState::Unavailable)
    );
}

#[tokio::test]
async fn a_duplicate_database_epoch_cannot_qualify_index_totals() {
    let mut indexes = indexes();
    let mut reader = reader(&indexes);
    let duplicate = reader.replies[1][0].clone();
    reader.replies[1].push(duplicate);
    let mut coverage = Coverage::default();
    let (population, _) = read(&mut reader, &probe(true), &[], &mut indexes, &mut coverage).await;
    assert_eq!(reader.calls, 5);
    assert_eq!(population, IndexPopulation::Unqualified);
    assert_eq!(population.usage_scope(), None);
    assert!(
        coverage
            .outcomes()
            .iter()
            .any(|source| { source.source == sources::INDEX_USAGE.name && source.state == SourceState::Partial })
    );
}

#[tokio::test]
async fn the_aggregate_requires_every_expected_member_once_with_an_exact_total() {
    let other = "33333333333333333333333333333333";
    for (members, reads, expected) in [
        (format!("{FIRST},{other}"), Some("0"), None),
        (format!("{FIRST},{FIRST}"), Some("0"), None),
        (format!("{FIRST},{SECOND}"), None, None),
        (format!("{FIRST},{SECOND}"), Some("9007199254740993"), None),
        (format!("{SECOND},{FIRST}"), Some("9007199254740992"), Some(9_007_199_254_740_992.0)),
    ] {
        let mut indexes = indexes();
        let mut reader = reader(&indexes);
        reader.replies[2][0] = row(&[
            ("schemaname", Some("public")),
            ("relname", Some("orders")),
            ("indexrelname", Some("orders_id_idx")),
            ("reads", reads),
            ("nodes", Some("2")),
            ("contributors", Some(&members)),
        ]);
        let mut coverage = Coverage::default();
        let (population, _) = read(&mut reader, &probe(true), &[], &mut indexes, &mut coverage).await;
        assert_eq!(indexes[0].reads, expected);
        assert_eq!(indexes[0].counters_since.is_some(), expected.is_some());
        assert_eq!(population == IndexPopulation::ObservedMembers, expected.is_some());
        let state = if expected.is_some() { SourceState::Collected } else { SourceState::Partial };
        assert!(
            coverage
                .outcomes()
                .iter()
                .any(|source| source.source == sources::INDEX_USAGE.name && source.state == state)
        );
    }
}

#[tokio::test]
async fn repeated_aggregates_do_not_select_a_winner() {
    let mut indexes = indexes();
    let mut reader = reader(&indexes);
    let duplicate = reader.replies[2][0].clone();
    reader.replies[2].push(duplicate);
    let (population, _) = read(&mut reader, &probe(true), &[], &mut indexes, &mut Coverage::default()).await;
    assert_eq!(population, IndexPopulation::Unqualified);
    assert_eq!(indexes[0].reads, None);
}

/// The partitions have the rows, and each has a part of the index with a count of its own.
#[tokio::test]
async fn the_index_of_a_partitioned_table_has_no_count_that_could_be_missing() {
    let table = |kind| -> TableStat {
        serde_json::from_value(
            serde_json::json!({"schema": "public", "name": "events", "kind": kind, "has_primary_key": false}),
        )
        .unwrap()
    };
    let whole = IndexStat { table: "events".into(), name: "events_id".into(), ..indexes().remove(0) };
    for (kind, expected) in
        [(PARTITIONED_TABLE_KIND, IndexPopulation::ObservedMembers), ("docdb", IndexPopulation::Unqualified)]
    {
        let mut indexes = vec![indexes().remove(0), whole.clone()];
        let mut reader = reader(&indexes);
        let mut coverage = Coverage::default();
        let (population, _) = read(&mut reader, &probe(true), &[table(kind)], &mut indexes, &mut coverage).await;
        assert_eq!(population, expected, "{kind}");
        assert_eq!(indexes.iter().map(|index| index.reads).collect::<Vec<_>>(), [Some(9264.0), None]);
    }
}
