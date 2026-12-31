use super::*;
use crate::statement_metrics::retry_counts;
use culprit_model::workload::StatementTemporaryWork;
use culprit_protocol::text_query::QueryRead;
use std::collections::VecDeque;

const NODE: &str = "0123456789abcdef0123456789abcdef";
const STARTED: &str = "2026-11-15T00:00:00Z";

fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(name, value)| ((*name).into(), value.map(str::to_owned))))
}

fn probe() -> Probe {
    Probe {
        identity: crate::probe::Identity {
            now: "2026-11-16T10:00:00Z".into(),
            started: Some(STARTED.into()),
            version: "2025.2.0.0".into(),
            compatibility: 150002,
            database: "shop".into(),
            oid: 16384,
            statement_role: None,
        },
        ash_requests: crate::probe::AshRequests::WithSession,
        node: Some(NODE.into()),
        cluster: false,
        global: false,
        has_global_views: true,
        statements: true,
        statement_schema: Some("public".into()),
        statement_info: true,
        metrics: false,
        rpc_metrics: false,
    }
}

fn columns() -> Vec<Row> {
    [
        "queryid",
        "userid",
        "dbid",
        "query",
        "calls",
        "rows",
        "total_exec_time",
        "min_exec_time",
        "max_exec_time",
        "mean_exec_time",
        "stddev_exec_time",
        "toplevel",
        "temp_blks_read",
        "temp_blks_written",
        "temp_blk_read_time",
        "temp_blk_write_time",
    ]
    .into_iter()
    .map(|name| row(&[("attname", Some(name))]))
    .collect()
}

fn epoch(node: &str, started: &str) -> Vec<Row> {
    vec![row(&[("reset", None), ("node", Some(node)), ("started", Some(started))])]
}

fn statement(changes: &[(&str, Option<&str>)]) -> Row {
    let mut values = BTreeMap::from([
        ("id", Some("-42")),
        ("text", Some("select value from sample")),
        ("calls", Some("2")),
        ("ms", Some("10")),
        ("rows", Some("1")),
        ("min_ms", Some("5")),
        ("max_ms", Some("5")),
        ("moment", Some("50")),
        ("total_retries", None),
        ("conflict_retries", None),
        ("read_restart_retries", None),
        ("all_ms", Some("10")),
        ("all_calls", Some("2")),
        ("all_queries", Some("1")),
        ("native_rows", Some("1")),
        ("native_userid", Some("10")),
        ("native_toplevel", Some("true")),
        ("temp_blks_read", Some("0")),
        ("temp_blks_written", Some("9007199254740993")),
        ("temp_blk_read_time", None),
        ("temp_blk_write_time", Some("0")),
        ("temp_block_bytes", Some("8192")),
    ]);
    values.extend(changes.iter().copied());
    Row::from_fields(values.into_iter().map(|(name, value)| (name.into(), value.map(str::to_owned))))
}

struct Reader {
    replies: VecDeque<culprit_model::Result<Vec<Row>>>,
    calls: Vec<String>,
    notice_on: Option<usize>,
}
#[async_trait::async_trait]
impl QueryRead for Reader {
    async fn query(&mut self, sql: &str, _: usize) -> culprit_model::Result<Vec<Row>> {
        self.calls.push(sql.into());
        self.replies.pop_front().expect("no additional native acquisition for temporary-work evidence")
    }

    async fn query_array_rows(
        &mut self,
        sql: &str,
        _: culprit_protocol::text_query::ArrayParameter,
        _: usize,
    ) -> culprit_model::Result<Vec<Row>> {
        self.calls.push(sql.into());
        self.replies.pop_front().expect("no additional native acquisition for temporary-work evidence")
    }
}
impl NoticeRead for Reader {
    fn notices(&self) -> u64 {
        u64::from(self.notice_on.is_some_and(|call| self.calls.len() >= call))
    }
}
fn reader(statement: Row) -> Reader {
    Reader {
        replies: [Ok(epoch(NODE, STARTED)), Ok(columns()), Ok(vec![statement]), Ok(epoch(NODE, STARTED))].into(),
        calls: vec![],
        notice_on: None,
    }
}

#[tokio::test]
async fn local_single_native_row_reuses_the_existing_four_reads_and_preserves_exact_temporary_work() {
    let mut reader = reader(statement(&[]));
    let mut coverage = Coverage::default();
    let result = read(&mut reader, &probe(), 5, &mut coverage, crate::reads::fixture_owner().spec()).await.unwrap();
    assert_eq!(reader.calls.len(), 4);
    assert!(reader.replies.is_empty());
    assert!(
        reader.calls[0].contains(&probe().own_node().text()) && reader.calls[3].contains("pg_postmaster_start_time")
    );
    let query = &result.queries[0];
    assert_eq!(query.id, "-42", "native plan lookups retain their existing ID");
    assert_eq!(query.executions, 2.0);
    let identity = query.native_identity.as_ref().unwrap();
    assert_eq!(identity.qualifiers["node"], NODE);
    assert_eq!(identity.qualifiers["database_oid"], "16384");
    assert_eq!(identity.qualifiers["userid"], "10");
    assert_eq!(identity.qualifiers["toplevel"], "true");
    assert_eq!(crate::statements::counter_member(identity), crate::statements::node_member(NODE));
    let StatementTemporaryWork::BlockIo { read_blocks, written_blocks, read_time_ms, write_time_ms, .. } =
        query.temporary_work.as_ref().unwrap()
    else {
        panic!()
    };
    assert_eq!(read_blocks.map(culprit_model::Counter::get), Some(0));
    assert_eq!(written_blocks.map(culprit_model::Counter::get), Some(9_007_199_254_740_993));
    assert_eq!(*read_time_ms, None);
    assert_eq!(*write_time_ms, Some(0.0));
    assert_eq!(result.window_start, None, "temporary work does not manufacture a reset or interval");
}

/// An empty list of plans has two causes, and only the server knows which. The report names the one that it is.
#[tokio::test]
async fn a_report_says_that_the_server_keeps_no_plans_and_not_that_a_statement_had_none() {
    use crate::reads::history;
    for (track, kept) in [("none", false), ("all", true)] {
        let mut reader = reader(statement(&[]));
        reader.replies.extend([
            Ok(vec![]),
            Ok(vec![row(&[("allowed", Some("t"))])]),
            Ok(vec![row(&[("track", Some(track))])]),
        ]);
        let (probe, owner) = (probe(), crate::reads::fixture_owner().spec());
        let mut coverage = Coverage::default();
        let mut workload = read(&mut reader, &probe, 5, &mut coverage, owner).await.unwrap();
        history::collect(&mut reader, &probe, &mut workload, &mut coverage).await;
        assert!(reader.replies.is_empty(), "{track}");
        let why = history::not_kept().message();
        let source = crate::DocdbRead::PlanHistory.source();
        let outcomes = coverage.outcomes();
        let outcome = outcomes.iter().find(|outcome| outcome.source == source.name).unwrap();
        assert_eq!(outcome.state == culprit_model::SourceState::Unavailable, !kept, "{track}");
        assert_eq!(outcome.reason.as_ref().and_then(|reason| reason.source()) == Some(&why), !kept, "{track}");
        let said = &workload.queries[0].plan_history.as_ref().unwrap().note;
        assert_eq!(said.source() == Some(&why), !kept, "{track}");
    }
}

/// Then nobody knows which of the two it is, so the report says that the history couldn't be read.
#[tokio::test]
async fn an_unanswered_question_about_the_plans_leaves_no_empty_list_without_a_reason() {
    use crate::reads::history;
    let mut reader = reader(statement(&[]));
    let cut = Err(culprit_model::Error::new(culprit_model::ErrorCode::Timeout, "no answer"));
    reader.replies.extend([Ok(vec![]), Ok(vec![row(&[("allowed", Some("t"))])]), cut]);
    let (probe, owner) = (probe(), crate::reads::fixture_owner().spec());
    let mut coverage = Coverage::default();
    let mut workload = read(&mut reader, &probe, 5, &mut coverage, owner).await.unwrap();
    history::collect(&mut reader, &probe, &mut workload, &mut coverage).await;
    assert!(reader.replies.is_empty());
    let source = crate::DocdbRead::PlanHistory.source();
    let outcomes = coverage.outcomes();
    let outcome = outcomes.iter().find(|outcome| outcome.source == source.name).unwrap();
    assert_eq!(outcome.state, culprit_model::SourceState::Unavailable);
    assert_ne!(outcome.reason.as_ref().and_then(|reason| reason.source()), Some(&history::not_kept().message()));
    let unreadable = culprit_model::message!("provider.yugabyte.plan_history.unreadable");
    assert_eq!(workload.queries[0].plan_history.as_ref().unwrap().note.source(), Some(&unreadable));
}

#[tokio::test]
async fn multiple_contexts_unknown_or_changed_members_processes_and_partial_reads_withhold_new_attribution() {
    for changed in ["multiple-rows", "missing-member", "missing-process", "member", "process", "warning"] {
        let mut probe = probe();
        let mut reader = reader(statement(&[]));
        match changed {
            "multiple-rows" => {
                reader.replies[2] = Ok(vec![statement(&[
                    ("native_rows", Some("2")),
                    ("native_userid", None),
                    ("native_toplevel", None),
                ])])
            }
            "missing-member" => probe.node = None,
            "missing-process" => probe.identity.started = None,
            "member" => reader.replies[3] = Ok(epoch("11111111111111111111111111111111", STARTED)),
            "process" => reader.replies[3] = Ok(epoch(NODE, "2026-11-16T09:00:00Z")),
            _ => reader.notice_on = Some(3),
        }
        let mut coverage = Coverage::default();
        let result = read(&mut reader, &probe, 5, &mut coverage, crate::reads::fixture_owner().spec()).await.unwrap();
        if matches!(changed, "member" | "warning") {
            let why = culprit_model::message!("provider.yugabyte.coverage.contributors_changed");
            assert!(coverage.finish().2.iter().any(|note| note.message.source() == Some(&why)), "{changed}");
        }
        assert_eq!(reader.calls.len(), 4, "{changed}");
        assert_eq!(result.queries[0].executions, 2.0, "existing positive runtime remains retained");
        assert!(result.queries[0].temporary_work.is_none(), "{changed}");
        assert!(result.queries[0].native_identity.is_none(), "{changed}");
    }
}

#[tokio::test]
async fn malformed_temporary_work_withdraws_only_that_projection_and_records_partial_coverage() {
    let mut reader = reader(statement(&[("temp_blks_written", Some("1.5"))]));
    let mut coverage = Coverage::default();
    let result = read(&mut reader, &probe(), 5, &mut coverage, crate::reads::fixture_owner().spec()).await.unwrap();
    assert_eq!(result.queries[0].executions, 2.0);
    assert!(result.queries[0].temporary_work.is_none());
    assert!(coverage.outcomes().iter().any(
        |outcome| outcome.source == sources::WORKLOAD.name && outcome.state == culprit_model::SourceState::Partial
    ));
}

#[tokio::test]
async fn detected_projection_never_returns_a_multi_population_temp_sum_or_an_unsupported_timer() {
    let mut reader =
        Reader { replies: [Ok(columns()), Ok(vec![statement(&[])])].into(), calls: vec![], notice_on: None };
    let mut global = probe();
    global.cluster = true;
    let global_relation =
        crate::statements::statement_relation(true, None, crate::reads::fixture_owner().spec()).unwrap();
    statement_rows(&mut reader, &global, &global_relation, 5).await.unwrap();
    let sql = &reader.calls[1];
    assert!(sql.contains("NULL::text AS temp_blks_read"));
    assert!(!sql.contains("sum(temp_blks") && !sql.contains("min(temp_blks"));
    assert!(
        crate::statements::grouped_identity(&statement(&[]), global.oid, global.node.as_deref(), global.cluster,)
            .is_none()
    );
    let mut reader =
        Reader { replies: [Ok(columns()), Ok(vec![statement(&[])])].into(), calls: vec![], notice_on: None };
    let local_relation =
        crate::statements::statement_relation(false, Some("public"), crate::reads::fixture_owner().spec()).unwrap();
    statement_rows(&mut reader, &probe(), &local_relation, 5).await.unwrap();
    assert!(reader.calls[1].contains("CASE WHEN count(*)=1 THEN min(temp_blks_written)::text"));
    assert!(reader.calls[1].contains("CASE WHEN count(*)=1 THEN min(toplevel::text) END"));
}

#[tokio::test]
async fn legacy_layout_and_restricted_optional_reset_metadata_keep_qualified_native_work_without_an_interval() {
    for legacy in [false, true] {
        let mut probe = probe();
        probe.statement_info = false;
        let mut reader = reader(statement(&[]));
        if legacy {
            probe.identity.version = "2024.2.0.0".into();
            probe.identity.compatibility = 110002;
            let native_columns = columns()
                .into_iter()
                .filter_map(|column| {
                    let name = column.text("attname").unwrap();
                    if matches!(name.as_str(), "toplevel" | "temp_blk_read_time" | "temp_blk_write_time") {
                        None
                    } else {
                        let name = name.replace("_exec_time", "_time");
                        Some(row(&[("attname", Some(&name))]))
                    }
                })
                .collect();
            reader.replies[1] = Ok(native_columns);
            reader.replies[2] = Ok(vec![statement(&[("native_toplevel", None), ("temp_blk_write_time", None)])]);
        }
        let mut coverage = Coverage::default();
        let workload = read(&mut reader, &probe, 5, &mut coverage, crate::reads::fixture_owner().spec()).await.unwrap();
        assert_eq!(reader.calls.len(), 4, "optional reset metadata adds no replacement query");
        for bound in [0, 3] {
            assert!(reader.calls[bound].contains("NULL::text AS reset"));
            assert!(reader.calls[bound].contains(&probe.own_node().text()));
            assert!(reader.calls[bound].contains("pg_postmaster_start_time"));
            assert!(!reader.calls[bound].contains("pg_stat_statements_info"));
        }
        let query = &workload.queries[0];
        assert_eq!(query.native_identity.as_ref().unwrap().qualifiers.contains_key("toplevel"), !legacy);
        let StatementTemporaryWork::BlockIo { written_blocks, read_time_ms, write_time_ms, .. } =
            query.temporary_work.as_ref().unwrap()
        else {
            panic!()
        };
        assert_eq!(written_blocks.map(culprit_model::Counter::get), Some(9_007_199_254_740_993));
        assert_eq!(*read_time_ms, None);
        if legacy {
            assert_eq!(*write_time_ms, None);
            assert!(reader.calls[2].contains("sum(total_time::float8)"));
            assert!(reader.calls[2].contains("NULL::text AS temp_blk_write_time"));
        }
        assert!(workload.window_start.is_none());
        assert_eq!(workload.window_hours, None);
        assert!(!workload.counter_set.as_ref().unwrap().epochs_known());
        assert!(
            coverage.outcomes().iter().any(|outcome| outcome.source == sources::EPOCHS.name
                && outcome.state == culprit_model::SourceState::Partial)
        );
    }
}

#[tokio::test]
async fn absent_reset_metadata_never_bypasses_either_native_member_or_process_guard() {
    for bound in [0, 3] {
        for changed in ["member", "process"] {
            let mut probe = probe();
            probe.statement_info = false;
            let mut reader = reader(statement(&[]));
            reader.replies[bound] = Ok(if changed == "member" {
                epoch("11111111111111111111111111111111", STARTED)
            } else {
                epoch(NODE, "2026-11-16T09:00:00Z")
            });
            let workload = read(&mut reader, &probe, 5, &mut Coverage::default(), crate::reads::fixture_owner().spec())
                .await
                .unwrap();
            assert_eq!(reader.calls.len(), 4);
            assert!(workload.queries[0].temporary_work.is_none(), "{bound}:{changed}");
            assert!(workload.queries[0].native_identity.is_none(), "{bound}:{changed}");
        }
    }
}

#[tokio::test]
async fn a_stopped_read_costs_only_its_own_answer_and_is_never_repeated() {
    use culprit_model::{SourceOutcome, SourceState, coverage::same_source};
    use culprit_protocol::CollectionStop;
    for info_available in [false, true] {
        for at in 0..4 {
            for stop in [
                CollectionStop::Cancelled,
                CollectionStop::CancellationUnconfirmed,
                CollectionStop::TimedOut,
                CollectionStop::QueryLimit,
                CollectionStop::ByteLimit,
                CollectionStop::SourceChanged,
            ] {
                let mut probe = probe();
                probe.statement_info = info_available;
                let mut reader = reader(statement(&[]));
                reader.replies[at] = Err(stop.error());
                let mut coverage = Coverage::default();
                let result = read(&mut reader, &probe, 5, &mut coverage, crate::reads::fixture_owner().spec()).await;
                let case = format!("{info_available}:{at}:{stop:?}");
                let sources = coverage.outcomes();
                let stopped = |source: culprit_model::Source| {
                    let own = |outcome: &&SourceOutcome| same_source(&outcome.source, source.name);
                    let outcome = sources.iter().find(own).expect(&case);
                    !matches!(outcome.state, SourceState::Collected | SourceState::Empty)
                };
                // The first and the last read say since when the counters run. The two in between are the statements.
                if at == 0 || at == 3 {
                    let workload = result.expect(&case);
                    assert_eq!(workload.queries.len(), 1, "{case}");
                    assert!(workload.queries[0].native_identity.is_none(), "{case}");
                    assert!(!workload.counter_set.unwrap().complete, "{case}");
                    assert!(stopped(DocdbRead::CounterEpochs.source()), "{case}");
                    let why = culprit_model::message!("provider.yugabyte.coverage.epochs_incomplete");
                    let changed = culprit_model::message!("provider.yugabyte.coverage.contributors_changed");
                    let notes = coverage.finish().2;
                    assert!(notes.iter().any(|note| note.message.source() == Some(&why)), "{case}");
                    assert!(!notes.iter().any(|note| note.message.source() == Some(&changed)), "{case}");
                    assert!(reader.replies.is_empty(), "{case}");
                } else {
                    assert!(result.is_none(), "{case}");
                    assert_eq!(reader.replies.len(), 3 - at, "no retry or unplanned owner query");
                }
                assert!(stopped(super::sources::WORKLOAD), "{case}");
            }
        }
    }
}

#[tokio::test]
async fn scan_and_native_points_follow_the_same_instruments_without_extra_reads() {
    use crate::reads::native::statements;
    use crate::statement_metrics::METRICS;

    for storage in [false, true] {
        for rpc in [false, true] {
            let mut probe = probe();
            probe.metrics = storage;
            probe.rpc_metrics = rpc;
            let values = METRICS.iter().map(|metric| (metric.column, Some("3"))).collect::<Vec<_>>();
            let mut reader = reader(statement(&values));
            let mut layout = columns();
            layout.extend(values.iter().map(|(name, _)| row(&[("attname", Some(name))])));
            reader.replies[1] = Ok(layout);
            let snapshot = read(&mut reader, &probe, 5, &mut Coverage::default(), crate::reads::fixture_owner().spec())
                .await
                .unwrap();
            let costs = snapshot.queries[0].costs.as_ref().unwrap();
            assert_eq!(reader.calls.len(), 4);
            assert!(reader.calls[2].contains("sum(docdb_wait_time::float8) END AS docdb_wait_time"));
            assert!(reader.calls[2].contains("sum(total_retries::numeric) END AS total_retries"));
            assert_eq!(costs.read_requests, rpc.then_some(3.0));
            assert_eq!(costs.read_operations, rpc.then_some(3.0));
            assert_eq!(costs.wait_ms, rpc.then_some(3.0));
            assert_eq!(costs.catalog_ms, rpc.then_some(3.0));
            assert_eq!(costs.seeks, storage.then_some(3.0));
            assert_eq!(costs.read_ms, storage.then_some(3.0));
            assert_eq!(costs.rows_scanned, Some(3.0));
            assert_eq!(costs.conflict_retries, Some(culprit_model::Counter::new(3)));
            assert_eq!(costs.read_restarts, Some(culprit_model::Counter::new(3)));

            let instruments = Instruments { rpc, storage };
            let layout = statements::Layout(crate::statements::StatementLayout {
                columns: values.iter().map(|(name, _)| (*name).to_owned()).collect(),
                function: crate::family::QuotedRelation::qualified(
                    crate::reads::fixture_owner().spec(),
                    "public",
                    "pg_stat_statements",
                )
                .unwrap(),
                total: "total_exec_time",
                epoch: None,
            });
            let meta = crate::reads::native::metadata::Metadata {
                node: NODE.into(),
                backend: 42,
                database: culprit_model::DatabaseIdentity::server(
                    culprit_yugabyte_portable::ID,
                    "shop",
                    "localhost",
                    5433,
                    None,
                ),
                probe,
            };
            let grammar = crate::reads::fixture_owner().grammar();
            let sql = layout.query(&meta.probe, false, None, 6, 1024, grammar).unwrap();
            for metric in METRICS {
                assert_eq!(sql.contains(&format!("s.{}::text", metric.column)), metric.enabled(instruments));
            }
        }
    }
}

#[test]
fn missing_or_invalid_measurements_do_not_turn_into_zero_or_hide_independent_retry_counts() {
    let values = row(&[
        ("total_retries", None),
        ("conflict_retries", Some("0")),
        ("read_restart_retries", Some("2")),
        ("docdb_wait_time", Some("NaN")),
        ("docdb_read_time", Some("-1")),
    ]);
    let costs = Instruments { rpc: true, storage: true }.measurements(&values).unwrap();
    assert_eq!(costs.retries, None);
    assert_eq!(costs.conflict_retries, Some(culprit_model::Counter::new(0)));
    assert_eq!(costs.read_restarts, Some(culprit_model::Counter::new(2)));
    assert_eq!(costs.wait_ms, None);
    assert_eq!(costs.read_ms, None);
}

#[test]
fn retry_counts_stay_exact_and_malformed_wire_numbers_refuse_the_row() {
    let exact = statement(&[("total_retries", Some("9007199254740993")), ("read_restart_retries", Some("0"))]);
    let counts = retry_counts(&Columns(&exact)).unwrap();
    assert_eq!(counts.total.unwrap().get(), 9_007_199_254_740_993);
    assert_eq!(counts.conflicts, None);
    assert_eq!(counts.read_restarts.unwrap().get(), 0);

    let query = decode_statement(&exact, Instruments::default()).unwrap().unwrap();
    let metrics = query.costs.unwrap();
    assert_eq!(metrics.retries.map(culprit_model::Counter::get), Some(9_007_199_254_740_993));
    assert_eq!(metrics.read_restarts.map(culprit_model::Counter::get), Some(0));

    let malformed = statement(&[("total_retries", Some("1.5"))]);
    assert!(Instruments::default().measurements(&malformed).is_err());
    assert!(decode_statement(&malformed, Instruments::default()).is_err());
    assert!(retry_counts(&Columns(&row(&[("total_retries", None)]))).is_err(), "missing alias is not SQL NULL");
}
