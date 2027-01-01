//! From what the server answers to what the report says about indexes that nothing read.
use super::{Saved, hours_ago};
use crate::{
    IndexStat, Report, SnapshotDraft as Snapshot,
    analysis::{analyze_admitted, history::indexes::date_new_indexes, history_diff::diff_in},
};
use culprit_model::{
    Coverage, Engine,
    catalog::IndexUsageScope,
    check_evidence::{CheckAssessment, CheckStatus},
    engine_access::EngineAccess,
};
use std::cell::RefCell;

const DAY: i64 = 24;

/// The demo of an engine with nothing but these indexes. No table says since when it counts.
fn scan(demo: &str, hours: i64, indexes: Vec<culprit_model::catalog::IndexStat>) -> Snapshot {
    let mut snapshot: Snapshot = serde_json::from_str(demo).unwrap();
    (snapshot.id, snapshot.taken_at) = (hours.to_string(), hours_ago(hours));
    snapshot.server.started_at = Some(hours_ago(400 * DAY));
    snapshot.tables.iter_mut().for_each(|table| table.counted_from = None);
    snapshot.foreign_keys.clear();
    snapshot.set_index_usage_scope(Some(IndexUsageScope::ConnectedMember));
    snapshot.indexes = indexes.into_iter().map(|base| IndexStat { base, native: None }).collect();
    snapshot
}

/// The report on a scan that follows `earlier` ones.
fn report(mut snapshot: Snapshot, earlier: Vec<Snapshot>) -> Report {
    let engine = engine(&snapshot);
    let mut events = Vec::new();
    for pair in earlier.windows(2) {
        events.extend(diff_in(Some(&pair[0]), &pair[1], Vec::new(), EngineAccess::admitted(engine)));
    }
    let changes = diff_in(earlier.last(), &snapshot, Vec::new(), EngineAccess::admitted(engine));
    let scans = earlier.iter().map(|scan| super::DatedScan {
        id: scan.id.clone(),
        at: culprit_model::period::epoch(&scan.taken_at).unwrap(),
    });
    let saved = Saved {
        scans: scans.collect(),
        snapshots: earlier,
        events: Some(events),
        unread_until: None,
        read: RefCell::default(),
    };
    date_new_indexes(&saved, &mut snapshot, &changes, engine).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    analyze_admitted(snapshot, &[], &roster, engine).unwrap()
}

fn engine(snapshot: &Snapshot) -> Engine {
    culprit_portable_roster::builtin_roster().require(&snapshot.server.engine).unwrap()
}

fn found<'a>(report: &'a Report, id: &str) -> Option<&'a crate::Finding> {
    report.findings.iter().find(|finding| finding.id == id)
}

fn assessed<'a>(report: &'a Report, check: &str) -> &'a CheckAssessment {
    CheckAssessment::unique(&report.assessments, check).unwrap()
}

fn note<'a>(report: &'a Report, index: &str) -> &'a str {
    report.summary.index_notes.iter().find(|note| note.index == index).map_or("", |note| &note.text)
}

mod sql_server {
    use super::{CheckStatus, Coverage, DAY, Snapshot, assessed, found, hours_ago, note, report, scan};
    use culprit_mssql::{
        catalog::reads::indexes::fixture::{columns, row},
        platform::{Deployment, EngineEdition, PlatformCapabilities},
        probe::{Probe, QueryStoreProbe},
        row::{NativeRow, Val, replace},
        scan::catalog::collect_schema,
        session::{ReadError, scripted::FakeRead},
    };
    use culprit_protocol::CollectionStop;

    const DEMO: &str = include_str!("../../../../../../../fixtures/mssql-demo.json");
    const UNUSED: &str = "unused-index:shop.orders";

    /// A login with the database's rights only: when the instance started is denied to it.
    fn probe() -> Probe {
        Probe {
            version: "12.0.2000.8".into(),
            capabilities: PlatformCapabilities {
                deployment: Deployment::AzureHyperscale,
                edition: EngineEdition::from_native(5).unwrap(),
                major: None,
                database_writable: Some(true),
                objective: None,
            },
            edition: "fixture".into(),
            database: "sample".into(),
            data_bytes: None,
            can_view_database_state: Some(true),
            can_view_server_state: Some(false),
            can_showplan: None,
            can_view_definition: Some(true),
            login: "fixture".into(),
            user: "fixture".into(),
            started_at: Ok(None),
            query_store: QueryStoreProbe::Failed(CollectionStop::InvalidPage.error()),
        }
    }

    /// `reads` and the oldest time in the usage row. `None`: the server keeps no row for the index.
    fn index(id: i64, name: &str, usage: Option<(i64, &str)>) -> NativeRow {
        let count = |value| usage.map_or(Val::Null, |_| Val::Int(value));
        let since = usage.map_or(Val::Null, |(_, since)| Val::Text(since.into()));
        let columns = format!(
            r#"[{{"index_column_id":1,"column_id":{id},"name":"{name}_key","key_ordinal":1,"descending":false,"included":false,"column_store_order_ordinal":0,"data_clustering_ordinal":0}}]"#
        );
        replace(
            &row(),
            &[
                ("schema_name", Val::Text("shop".into())),
                ("parent_name", Val::Text("orders".into())),
                ("index_id", Val::Int(id)),
                ("index_name", Val::Text(name.into())),
                ("index_columns", Val::Text(columns)),
                ("has_filter", Val::Int(0)),
                ("filter_bytes", Val::Null),
                ("filter_value", Val::Null),
                ("reserved_bytes", Val::Text("16777216".into())),
                ("usage_row_present", Val::Int(usage.is_some().into())),
                ("user_seeks", count(usage.map_or(0, |(reads, _)| reads))),
                ("user_scans", count(0)),
                ("user_lookups", count(0)),
                ("user_updates", count(9_000)),
                ("last_user_seek", Val::Null),
                ("last_user_update", Val::Null),
                ("display_last_read", Val::Null),
                ("counted_since", since),
            ],
        )
    }

    async fn read(answers: Vec<culprit_mssql::session::ReadResult<Vec<NativeRow>>>) -> (Snapshot, Coverage) {
        let rest = std::iter::repeat_with(|| Err(CollectionStop::InvalidPage.error().into())).take(12);
        // The tables have no answer. Before the indexes comes the question which of their columns the server has.
        let first = [Ok(Vec::new()), Ok(columns())];
        let mut client = FakeRead::new(first.into_iter().chain(answers).chain(rest).collect());
        let part = collect_schema(&mut client, &probe()).await;
        let indexes = client.calls.iter().find(|call| call.sql.contains("counted_since")).unwrap();
        assert!(indexes.sql.contains("MIN(v)") && indexes.sql.contains("us.last_system_update"));
        assert!(!client.calls.iter().any(|call| call.sql.contains("dm_os_sys_info")));
        (scan(DEMO, 0, part.rows.indexes.into_iter().map(|index| index.row).collect()), part.outcome)
    }

    #[tokio::test]
    async fn the_oldest_use_in_the_rows_dates_every_counter_without_the_instances_start() {
        for (hours, reported) in [(7 * DAY - 1, false), (7 * DAY, true), (40 * DAY, true)] {
            let (since, later) = (hours_ago(hours), hours_ago(2));
            let rows = vec![index(2, "ix_hot", Some((5_000, &later))), index(3, "ix_cold", None)];
            let rows = rows.into_iter().chain([index(4, "ix_first", Some((9, &since)))]).collect();
            let (snapshot, coverage) = read(vec![Ok(rows)]).await;
            assert!(coverage.finish().2.iter().all(|note| !note.message.text().contains("index usage counters")));
            assert!(snapshot.indexes.iter().all(|index| index.counters_since.as_ref() == Some(&since)));
            let report = report(snapshot, Vec::new());
            let finding = found(&report, UNUSED);
            assert_eq!(finding.is_some(), reported, "{hours} hours");
            assert_eq!(assessed(&report, "overlapping-index").status == CheckStatus::Assessed, reported);
            let Some(finding) = finding else {
                assert_eq!(assessed(&report, "unused-index").status, CheckStatus::InsufficientEvidence);
                let expected = "No reads on this server in the 6.9 days since the counters are known to have started";
                assert!(note(&report, "ix_cold").starts_with(expected), "{}", note(&report, "ix_cold"));
                continue;
            };
            let period = format!("in the {} days since the counters are known to have started", hours / DAY);
            assert_eq!(finding.severity, culprit_model::Severity::Low);
            assert!(finding.title.contains("ix_cold") && finding.summary.contains(&period), "{}", finding.summary);
            assert!(note(&report, "ix_cold").contains(&period), "{}", note(&report, "ix_cold"));
            assert_eq!(report.summary.index_counting, period);
        }
    }

    /// An unknown start stops neither the read nor the counters, and a refused usage read keeps the indexes.
    #[tokio::test]
    async fn without_a_use_or_the_right_to_read_them_nothing_is_called_unused() {
        let cold = || vec![index(2, "ix_cold", None)];
        let (snapshot, coverage) = read(vec![Ok(cold())]).await;
        assert_eq!((snapshot.indexes.len(), snapshot.indexes[0].reads), (1, Some(0.0)));
        let unknown = culprit_model::message!("provider.mssql.index_usage.lifetime_unknown");
        assert!(coverage.finish().2.iter().any(|note| note.message.source() == Some(&unknown)));
        let unknown = report(snapshot, Vec::new());

        let denied = culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "fixture");
        let (snapshot, _) = read(vec![Err(ReadError::Source(denied)), Ok(cold())]).await;
        assert_eq!((snapshot.indexes.len(), snapshot.indexes[0].reads), (1, None));
        assert_eq!(snapshot.indexes[0].counters_since, None);
        for report in [unknown, report(snapshot, Vec::new())] {
            assert!(found(&report, UNUSED).is_none());
            assert_eq!(assessed(&report, "unused-index").status, CheckStatus::InsufficientEvidence);
        }
    }

    #[tokio::test]
    async fn a_period_is_that_of_the_index_it_is_about() {
        let since = hours_ago(100 * DAY);
        let rows = |cold: bool| {
            let hot = index(2, "ix_hot", Some((5_000, &since)));
            Ok([hot].into_iter().chain(cold.then(|| index(3, "ix_cold", None))).collect())
        };
        let (mut earlier, _) = read(vec![rows(false)]).await;
        (earlier.id, earlier.taken_at) = ("earlier".into(), hours_ago(11 * DAY));
        let (mut listed, _) = read(vec![rows(true)]).await;
        (listed.id, listed.taken_at) = ("listed".into(), hours_ago(10 * DAY));
        let report = report(read(vec![rows(true)]).await.0, vec![earlier, listed]);
        let finding = found(&report, UNUSED).unwrap();
        assert!(finding.summary.contains("in the 10 days since"), "{}", finding.summary);
        let own = "in the 10 days since its own counters started";
        assert!(note(&report, "ix_cold").contains(own), "{}", note(&report, "ix_cold"));
        let roster = culprit_portable_roster::builtin_roster();
        let advice =
            crate::analysis::advisor::index_advice_in(&crate::ResolvedReport::resolve(&report, &roster).unwrap());
        let [cleanup] = advice.cleanups.as_slice() else { panic!("{:?}", advice.cleanups) };
        assert!(cleanup.reason.contains(own), "{}", cleanup.reason);
    }

    #[tokio::test]
    async fn a_database_with_only_keys_has_nothing_to_judge() {
        let key = replace(&index(1, "pk", None), &[("is_primary_key", Val::Int(1)), ("is_unique", Val::Int(1))]);
        let report = report(read(vec![Ok(vec![key])]).await.0, Vec::new());
        for check in ["unused-index", "overlapping-index"] {
            assert_eq!(assessed(&report, check).status, CheckStatus::Assessed, "{check}");
        }
    }
}

mod postgres {
    use super::{CheckStatus, DAY, Snapshot, assessed, found, hours_ago, note, report, scan};
    use culprit_postgres_knowledge::{probe::decode_probe, reads};
    use culprit_protocol::{
        CollectionStop,
        text_query::{Row, scripted::Reader},
    };

    const DEMO: &str = include_str!("../../../../../../../fixtures/postgres-demo.json");
    const UNUSED: &str = "unused-index:shop.bookings";

    fn index(name: &str, keys: &str, reads: &str, since: Option<&str>, flags: &[&str]) -> Row {
        let flag = |name: &str| Some(if flags.contains(&name) { "t" } else { "f" }.to_owned());
        let text = |value: &str| Some(value.to_owned());
        Row::from_fields(
            [
                ("index_oid", text(&(name.len() + 16_384).to_string())),
                ("table_oid", text("16400")),
                ("schema_name", text("shop")),
                ("table_name", text("bookings")),
                ("index_name", text(name)),
                ("kind", text("gist")),
                ("key_columns", text(keys)),
                ("indisunique", flag("unique")),
                ("indisprimary", flag("primary")),
                ("indisexclusion", flag("exclusion")),
                ("indisready", text("t")),
                ("native_valid", text("t")),
                ("has_predicate", text("f")),
                ("definition", text("CREATE INDEX")),
                ("estimated_bytes", text("16777216")),
                ("idx_scan", text(reads)),
                ("counted_since", since.map(str::to_owned)),
            ]
            .map(|(name, value)| (name.to_owned(), value)),
        )
    }

    async fn read(version: &str, rows: Vec<Row>) -> (Snapshot, String) {
        let owner = culprit_portable_roster::builtin_roster().require(&culprit_postgres_knowledge::ID).unwrap();
        let answer = Row::from_fields([("version_num".to_owned(), Some(version.to_owned()))]);
        let probe = decode_probe(&answer, "", owner).probe;
        let replies = [Ok(rows), Err(CollectionStop::TimedOut.error())].into();
        let mut session = Reader { replies, ..Reader::default() };
        let indexes = reads::catalog::indexes(&mut session, &probe).await.unwrap().rows;
        (scan(DEMO, 0, indexes), session.calls.remove(0))
    }

    #[tokio::test]
    async fn the_database_dates_its_counters_in_the_read_of_the_indexes() {
        for (hours, reported) in [(0, false), (7 * DAY - 1, false), (7 * DAY, true), (40 * DAY, true)] {
            let since = hours_ago(hours);
            let rows = [("ix_hot", "room", "5000"), ("ix_cold", "guest", "0")]
                .map(|(name, key, reads)| index(name, key, reads, Some(&since), &[]));
            let (snapshot, _) = read("180000", rows.into()).await;
            let report = report(snapshot, Vec::new());
            assert_eq!(found(&report, UNUSED).is_some(), reported, "{hours} hours");
            let gap = assessed(&report, "unused-index").status == CheckStatus::InsufficientEvidence;
            assert_eq!(gap, !reported);
            if hours == 40 * DAY {
                let summary = &found(&report, UNUSED).unwrap().summary;
                assert!(summary.contains("in the 40 days since the counters are known to have started"), "{summary}");
            }
        }
    }

    /// NULL until the first reset and again after a crash, from PostgreSQL 15. Times of scans came with 16.
    #[tokio::test]
    async fn an_empty_reset_time_is_no_start() {
        for (version, scans) in [("140000", false), ("150000", false), ("160000", true)] {
            let (snapshot, sql) = read(version, vec![index("ix_cold", "guest", "0", None, &[])]).await;
            let order =
                ["d.stats_reset", "pg_stat_get_last_autovacuum_time", "NOT c.relisshared", "LIMIT 5000", "now())"];
            let places: Vec<_> = order.iter().map(|part| sql.find(part).expect(part)).collect();
            assert!(places.is_sorted(), "a reset time wins over the times in the statistics, and those over now");
            assert_eq!(sql.contains("pg_stat_get_lastscan"), scans);
            assert!(!sql.contains("pg_postmaster_start_time"), "a crash loses the counters and keeps that time");
            let report = report(snapshot, Vec::new());
            assert!(found(&report, UNUSED).is_none());
            assert_eq!(assessed(&report, "unused-index").status, CheckStatus::InsufficientEvidence);
        }
    }

    /// A constraint needs its index whether or not a query reads it. A replica identity takes only unique ones.
    #[tokio::test]
    async fn an_index_that_a_constraint_or_replication_needs_is_neither_unused_nor_barely_read() {
        let since = hours_ago(40 * DAY);
        for (reads, id) in [("0", UNUSED), ("3", "overlapping-index:shop.bookings.ix_probe")] {
            for (flags, reported) in [(&[][..], true), (&["exclusion"], false), (&["unique"], false)] {
                let rows = vec![
                    index("ix_wider_one", "room\u{1f}during", "500000", Some(&since), &[]),
                    index("ix_probe", "during\u{1f}room", reads, Some(&since), flags),
                    index("ix_same_lead", "during\u{1f}guest\u{1f}room", "500000", Some(&since), &[]),
                ];
                let (snapshot, sql) = read("180000", rows).await;
                assert!(sql.contains("x.indisexclusion"));
                let report = report(snapshot, Vec::new());
                assert_eq!(found(&report, id).is_some(), reported, "{reads} {flags:?}");
                let named = |text: &str| text.contains("ix_probe");
                assert!(reported || !report.findings.iter().any(|finding| named(&finding.title)), "{flags:?}");
                if reads == "0" && flags == ["exclusion"] {
                    assert!(note(&report, "ix_probe").ends_with("it still enforces an exclusion constraint"));
                }
            }
        }
    }

    #[tokio::test]
    async fn a_plain_copy_of_an_exclusion_index_is_the_one_to_drop() {
        let since = hours_ago(40 * DAY);
        let rows = vec![
            index("ix_copy", "room\u{1f}during", "900", Some(&since), &[]),
            index("no_overlap", "room\u{1f}during", "2", Some(&since), &["exclusion"]),
        ];
        let report = report(read("180000", rows).await.0, Vec::new());
        assert!(found(&report, "duplicate-index:shop.bookings.ix_copy").is_some());
        assert!(found(&report, "duplicate-index:shop.bookings.no_overlap").is_none());
    }
}

/// MySQL counts per table: an ALTER starts one table's counters over, and leaves the others.
#[test]
fn a_finding_on_a_table_whose_counters_started_over_is_not_gone() {
    const DEMO: &str = include_str!("../../../../../../../fixtures/mysql-demo.json");
    let demo: Snapshot = serde_json::from_str(DEMO).unwrap();
    let template = demo.indexes.iter().find(|index| !index.is_unique && !index.is_primary_key).unwrap().base.clone();
    let scan = |hours, reads| {
        let index = |table: &str, name: &str, column: &str, reads| culprit_model::catalog::IndexStat {
            schema: "shop".into(),
            table: table.into(),
            name: name.into(),
            columns: vec![column.into()],
            reads: Some(reads),
            writes: Some(reads + 100.0),
            size_bytes: Some(16.0 * 1024.0 * 1024.0),
            ..template.clone()
        };
        let indexes = vec![
            index("altered", "ix_read", "a", reads),
            index("altered", "ix_cold", "b", 0.0),
            index("other", "ix_cold", "c", 0.0),
        ];
        let mut snapshot = scan(DEMO, hours, indexes);
        snapshot.tables.clear();
        snapshot.workload = None;
        crate::dated_counters::counted_for(&mut snapshot, (400 * DAY - hours) as f64);
        snapshot
    };
    let before = report(scan(2 * DAY, 70_000.0), Vec::new());
    assert!(found(&before, "unused-index:shop.altered").is_some());
    let after = report(scan(0, 5.0), vec![scan(2 * DAY, 70_000.0)]);
    assert!(found(&after, "unused-index:shop.altered").is_none());
    assert!(found(&after, "unused-index:shop.other").is_some());
    let assessment = assessed(&after, "unused-index");
    assert!(assessment.doubts("unused-index:shop.altered") && !assessment.doubts("unused-index:shop.other"));
    assert!(assessed(&after, "overlapping-index").doubts("overlapping-index:shop.altered.ix_cold"));
}
