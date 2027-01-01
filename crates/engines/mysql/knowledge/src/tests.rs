use culprit_model::{
    Counter, DatabaseIdentity, HistogramStrategy, NativeIdentity, Roster, Severity, SharedResourceIdentity,
    SharedResourceKind, SourceContinuity, SourceId, StateSourceCoverage, UtcInstant, finding::Actionability,
    sections::JobRow,
};
use culprit_protocol::{CollectionBudget, CollectionDescriptionFields, ObservationFrame, Sample, SourcePartition};

use crate::catalog::HeldTables;
use crate::{
    ID, catalog, checks, jobs, operations,
    reads::{self, Availability, AvailabilityRule, Flavor, ServerFeatures, session::Value},
    workload,
};

mod reports;

const DIGEST: &str = "0123456789abcdef0123456789abcdef";
const CLOCK: &str = "2026-03-01T10:00:00.123456Z";

fn instant(value: &str) -> UtcInstant {
    UtcInstant::parse(value).unwrap()
}

/// The sources that the checked reads bring themselves come after them.
#[test]
fn the_scan_reports_the_existing_coverage_names() {
    let brought = |name: &str| {
        let mut checked = reads::DECLARED.iter().filter_map(|read| read.checked);
        checked.any(|rows| rows.source().name == name)
    };
    let mut names = reads::sources::ALL.iter().map(|source| source.name).collect::<Vec<_>>();
    while names.pop_if(|name| brought(name)).is_some() {}
    assert_eq!(
        names,
        [
            "mysql-group-replication",
            "mariadb-galera",
            "mysql-scheduled-events",
            "mysql-current-request-work",
            "session memory",
            "native failures",
            "redo_pressure",
            "cluster_health",
            "sequence_capacity",
            "live_locks",
            "metadata_locks",
            "workload",
            "sample-statements",
            "tables",
            "table-writes",
            "full-scans",
            "innodb-statistics",
            "columns",
            "indexes",
            "foreign_keys",
            "settings",
            "waits",
            "global status",
            "running-statements",
            "connection-limit",
            "own-sessions",
            "connection-peak",
            "undo-history",
            "open transactions",
            "signals",
            "query errors",
            "error-codes",
            "histograms",
            "triggers",
            "routines",
            "partitions",
            "file latency",
            "connections",
            "server variables",
            "audit-trail",
            "server-start",
            "platform",
            "server-role",
            "userstat",
            "replication",
        ]
    );
}

#[test]
fn availability_uses_the_native_product_and_version() {
    use Availability::{Available, Unsupported};
    for (flavor, version, histogram, jobs, group, galera) in [
        (Flavor::Mysql, "5.6.51", Unsupported, Unsupported, Unsupported, Unsupported),
        (Flavor::Mysql, "5.7.17", Unsupported, Available, Available, Unsupported),
        (Flavor::Mysql, "8.0.18", Unsupported, Available, Available, Unsupported),
        (Flavor::Mysql, "8.0.19", Available, Available, Available, Unsupported),
        (Flavor::Mariadb, "5.5.5-10.11.8-MariaDB", Unsupported, Unsupported, Unsupported, Unsupported),
        (Flavor::Mariadb, "5.5.5-10.11.9-MariaDB", Unsupported, Available, Unsupported, Available),
        (Flavor::Mariadb, "11.6.1-MariaDB", Unsupported, Available, Unsupported, Available),
    ] {
        let server = ServerFeatures { flavor, version, performance_schema: true };
        assert_eq!(AvailabilityRule::StatementHistogram.available(server), histogram);
        assert_eq!(AvailabilityRule::Jobs.available(server), jobs);
        assert_eq!(AvailabilityRule::GroupReplication.available(server), group);
        assert_eq!(AvailabilityRule::Galera.available(server), galera);
    }
    assert_eq!(operations::replication_query(Flavor::Mysql, "8.0.21"), "SHOW SLAVE STATUS");
    assert_eq!(operations::replication_query(Flavor::Mysql, "8.0.22"), "SHOW REPLICA STATUS");
    assert_eq!(operations::replication_query(Flavor::Mariadb, "5.5.5-10.5.1-MariaDB"), "SHOW ALL REPLICAS STATUS");
}

/// A join by the exact name alone uses no key, so the server would compare each table with all others.
#[test]
fn a_read_of_two_views_lists_the_tables_of_one_of_them_first() {
    let statements = [
        catalog::INNODB_LEAVES.into(),
        catalog::auto_increment_query(Flavor::Mysql, "8.4.0", HeldTables::LeftOut),
        catalog::auto_increment_query(Flavor::Mysql, "8.4.0", HeldTables::Asked),
        catalog::auto_increment_query(Flavor::Mariadb, "11.8.0-MariaDB", HeldTables::LeftOut),
        catalog::tables_query(Flavor::Mysql, "8.4.0", HeldTables::LeftOut),
        catalog::tables_query(Flavor::Mariadb, "11.8.0-MariaDB", HeldTables::LeftOut),
        catalog::foreign_keys_query(),
    ];
    for sql in statements {
        assert_eq!(sql.matches("information_schema.").count(), 2, "{sql}");
        assert_eq!(sql.matches("JOIN (SELECT DISTINCT CAST(TABLE_NAME AS BINARY) AS exact_name").count(), 1, "{sql}");
        assert_eq!(sql.matches("exact_name = CAST(").count(), 1, "{sql}");
        assert_eq!(catalog::schema_parameters(&sql, "Sales"), vec![Value::from("Sales"); 2], "{sql}");
    }
    let one = catalog::Kind::Columns.query(Flavor::Mysql, "8.4.0", 7, HeldTables::LeftOut);
    assert_eq!(catalog::schema_parameters(&one, "Sales"), [Value::from("Sales")]);
}

/// Each view of the statement has the condition, so that the server opens no other table for any of them.
#[test]
fn a_part_of_a_list_names_its_tables_in_each_view_and_binds_every_name() {
    use catalog::{Kind, OfTables};
    let new = ["Orders".to_owned(), "a,b'?".to_owned()];
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        for (kind, views) in [(Kind::Tables, 2), (Kind::Indexes, 1)] {
            let every = kind.query(flavor, "10.6.19", 17, HeldTables::LeftOut);
            for (of, condition, bound) in [
                (OfTables::Every, "", vec![]),
                (
                    OfTables::Between("a", "b"),
                    " AND CAST(TABLE_NAME AS BINARY) BETWEEN CAST(? AS BINARY) AND CAST(? AS BINARY)",
                    vec![Value::from("a"), Value::from("b")],
                ),
                (
                    OfTables::These(&new),
                    " AND LOCATE(CONCAT(',', HEX(TABLE_NAME), ','), ?) > 0",
                    vec![Value::from(",4F7264657273,612C62273F,")],
                ),
            ] {
                let (sql, parameters) = of.part_of(&every, "Sales");
                assert_eq!(sql.matches(&format!("CAST(? AS BINARY){condition}")).count(), views, "{sql}");
                assert_eq!(sql.matches('?').count(), parameters.len(), "{sql}");
                let once = [vec![Value::from("Sales")], bound].concat();
                assert_eq!(parameters, vec![once; views].concat());
            }
        }
    }
}

#[test]
fn catalog_sql_keeps_values_bound() {
    let sql = catalog::Kind::Indexes.query(Flavor::Mysql, "8.0.19", 17, HeldTables::LeftOut);
    assert!(sql.contains("IS_VISIBLE") && sql.contains("TABLE_SCHEMA=CAST(? AS BINARY)"));
    assert!(sql.ends_with("LIMIT 17") && !sql.contains("EXPRESSION"));
    let mariadb = catalog::Kind::Indexes.query(Flavor::Mariadb, "10.11.9", 17, HeldTables::LeftOut);
    assert!(mariadb.contains("IGNORED") && !mariadb.contains("IS_VISIBLE"));
}

fn event_read() -> jobs::EventsRead {
    let member = SharedResourceIdentity {
        engine: ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("instance"),
        native: NativeIdentity::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
    };
    let database = DatabaseIdentity::server(ID, "orders", "localhost", 3306, None);
    let at = instant(CLOCK);
    let source = SourceId::parse(jobs::SOURCE).unwrap();
    jobs::EventsRead {
        description: CollectionDescriptionFields {
            target: database.into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: None },
            source: source.clone(),
            observation: ObservationFrame::Snapshot {
                observed_from: instant("2026-03-01T10:00:00Z"),
                observed_until: instant("2026-03-01T10:00:01Z"),
                records: 1,
                sources: vec![StateSourceCoverage::collected(jobs::SOURCE.into(), 1)],
            },
            continuity: SourceContinuity::Unverified,
            scope: jobs::JobsScope {
                scheduler_setting: Some(jobs::MysqlEventSchedulerSetting::On),
                scheduler_observed_at: at.clone(),
                database_event_visibility: true,
                layout: jobs::MysqlEventCatalogLayout::Available,
                session_time_zone: Some("+00:00".into()),
                database_writable: true,
            },
        },
        rows: vec![Sample {
            source,
            key: "event-observation".into(),
            observed_at: at.clone(),
            row: jobs::MysqlScheduledEvent {
                observed_at: at,
                schema: "orders".into(),
                name: "roll_up".into(),
                status: Some(jobs::MysqlEventStatus::Enabled),
                event_type: Some(jobs::MysqlEventType::Recurring),
                time_zone: Some("UTC".into()),
                interval_value: Some("1".into()),
                interval_field: Some("DAY".into()),
                execute_at_without_offset: None,
                starts_without_offset: None,
                ends_without_offset: None,
                last_started_without_offset: Some("2026-02-28T10:00:00".into()),
                created_without_offset: None,
                altered_without_offset: None,
            },
        }],
        read_complete: true,
    }
}

#[test]
fn event_scheduler_projects_a_job_control_without_inventing_a_run() {
    let read = event_read();
    let budget = CollectionBudget::default();
    let roster = Roster::new([&culprit_mysql_portable::PROFILE], &[]).unwrap();
    let rows = jobs::project(&read, &roster, &budget, 12).unwrap();
    let [row] = rows.as_slice() else {
        panic!("expected one job");
    };
    assert_eq!(row.source(), jobs::SOURCE);
    assert_eq!(row.observation_key(), "event-observation");
    assert_eq!(row.job_id(), None);
    assert_eq!(row.state(), None);
    assert_eq!(row.occurred_at(), None);
    assert!(row.metrics.iter().any(|metric| metric.text.as_deref() == Some("2026-02-28T10:00:00")));
    assert!(!jobs::events_query(Flavor::Mysql).contains("EVENT_DEFINITION"));
    assert!(!jobs::events_query(Flavor::Mariadb).contains("DEFINER"));
    assert!(jobs::events_query(Flavor::Mysql).contains("@@GLOBAL.server_uuid"));
    assert!(jobs::events_query(Flavor::Mariadb).contains("@@GLOBAL.server_uid"));
    assert!(jobs::supported_layout(
        jobs::COLUMNS.iter().map(|(name, clock)| (*name, if *clock { "datetime" } else { "varchar" }))
    ));
    assert!(!jobs::supported_layout(jobs::COLUMNS.iter().map(|(name, _)| (*name, "varchar"))));

    let mut foreign_db = read.clone();
    foreign_db.rows[0].row.schema = "another_database".into();
    assert!(jobs::project(&foreign_db, &roster, &budget, 12).is_err());
    let mut invisible = read.clone();
    invisible.description.scope.database_event_visibility = false;
    assert!(jobs::project(&invisible, &roster, &budget, 12).is_err());
    let empty = Roster::new([], &[]).unwrap();
    assert!(jobs::project(&read, &empty, &budget, 12).is_err());
}

#[test]
fn scheduled_event_bounds_native_display_text_and_keeps_evidence_keys_strict() {
    let mut read = event_read();
    let budget = CollectionBudget::default();
    read.rows[0].row.name = format!("{}\n", "夜".repeat(85));
    read.rows[0].row.interval_field = Some("\t".into());
    assert!(jobs::validate_frame(&read, &budget).is_ok());

    for name in [String::new(), "a\0b".into(), "夜".repeat(86)] {
        read.rows[0].row.name = name;
        assert!(jobs::validate_frame(&read, &budget).is_err());
    }

    read.rows[0].row.name = "event\n".into();
    read.rows[0].key = "receipt\n".into();
    assert!(jobs::validate_frame(&read, &budget).is_err());
}

#[test]
fn empty_digest_slots_do_not_count_toward_workload_or_its_start_time() {
    use crate::digest_history::{DigestList, DigestOverview, LeastWork};
    let columns = workload::known_digest_columns();
    let overview = DigestOverview::sql(&columns);
    assert!(overview.contains("MIN(IF(COUNT_STAR>0,FIRST_SEEN,NULL))"));
    assert!(overview.contains("SUM(IF(DIGEST IS NULL,COUNT_STAR,0))"));
    for sql in [
        overview,
        LeastWork::sql(&columns, 100),
        workload::digest_query(&columns),
        workload::statement_definitions_query(&columns, &DigestList::Every, 129, 1024),
        workload::statement_counters_query(&columns, false, &DigestList::Every, 129).unwrap(),
        workload::summary_query(&columns, 128).unwrap(),
        crate::scan::signals::digest_errors_sql(2),
    ] {
        assert!(sql.contains("SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST IS NOT NULL AND COUNT_STAR>0"), "{sql}");
    }
    assert!(catalog::SERVER_SETS_SQL.contains("WHERE COUNT_STAR>0"));
}

#[test]
fn native_distribution_bounds_and_population_remain_exact_and_independent() {
    let summary = workload::SummaryRow {
        schema: "orders".into(),
        digest: DIGEST.into(),
        observed_at: instant(CLOCK),
        p95_ps: Some(Counter::new(900_000_000_000)),
        p99_ps: None,
        invalid_native_values: false,
    }
    .distribution()
    .unwrap();
    assert_eq!(summary.population.sample_count(), None);
    assert_eq!(summary.p95.unwrap().upper_ms(), Some(900.0));
    let row = workload::HistogramRow {
        schema: "orders".into(),
        digest: DIGEST.into(),
        observed_at: instant(CLOCK),
        low_ps: Counter::new(0),
        high_ps: Counter::new(u64::MAX),
        runs: Counter::new(9_007_199_254_740_993),
    };
    let requested = [DIGEST.into()];
    let points = workload::histogram_observations(std::slice::from_ref(&row), "orders", &requested, 1).unwrap();
    assert_eq!(points[0].distribution.population.sample_count(), Some(9_007_199_254_740_993));
    assert_eq!(points[0].observed_at.as_str(), CLOCK);
    assert!(workload::histogram_observations(&[], "orders", &requested, 1).unwrap().is_empty());
    assert!(workload::histogram_observations(&[row.clone(), row.clone()], "orders", &requested, 1).is_err());
    let mut wrong_schema = row;
    wrong_schema.schema = "another_database".into();
    assert!(workload::histogram_observations(&[wrong_schema], "orders", &requested, 1).is_err());
    let sql = workload::histogram_query(&requested, 1).unwrap();
    assert!(!sql.contains(DIGEST));
    assert!(sql.contains("SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST IN (?)") && sql.ends_with("LIMIT 2"));
}

#[test]
fn check_verdicts_require_their_native_amount_and_attribution() {
    let quiet = crate::galera::ClusterHealth {
        ready: None,
        connected: Some(true),
        primary_component: Some(true),
        local_state: Some("Synced".into()),
        flow_control_paused: Some(0.0),
        ..Default::default()
    };
    assert!(checks::cluster_check_words(&quiet).is_none());
    let mut busy = quiet.clone();
    busy.flow_control_paused = Some(0.1);
    let (words, _, actionability) = checks::cluster_check_words(&busy).unwrap();
    assert_eq!(actionability, Actionability::Information);
    assert!(words.fix.unwrap().sql.is_none());
    let mut down = quiet;
    down.ready = Some(false);
    assert_eq!(
        {
            let (_, severity, actionability) = checks::cluster_check_words(&down).unwrap();
            (severity, actionability)
        },
        (Severity::Medium, Actionability::NeedsAttention)
    );

    let group = |members: Option<u32>| crate::galera::ClusterHealth {
        absent_members: Some(vec![]),
        none_to_spare: members,
        ..Default::default()
    };
    assert!(checks::cluster_check_words(&group(None)).is_none());
    for (members, title, loss) in [
        (1, "The replication group has only one member", "If this server fails, no other member takes over."),
        (2, "The replication group has only 2 members", "If one of them fails, the rest is no majority"),
    ] {
        let (words, severity, actionability) = checks::cluster_check_words(&group(Some(members))).unwrap();
        assert_eq!((words.title.as_str(), severity), (title, Severity::Low));
        assert_eq!(actionability, Actionability::NeedsAttention);
        assert!(words.summary.starts_with(loss), "{}", words.summary);
    }

    let query = checks::LockQuery {
        id: "q".into(),
        handle: culprit_check_kit::statement_handle::Handle::Query,
        total_time_ms: 1_000.0,
        lock_time_ms: 900.0,
        eligible: true,
    };
    let input = |queries| checks::LockInput {
        counter_hours: Some(10.0),
        waits: Some(100.0),
        waits_are_per_hour: false,
        total_ms: Some(10_000_000.0),
        avg_ms: Some(5.0),
        workload_hours: None,
        workload_ms: None,
        queries,
    };
    assert_eq!(checks::decide_row_lock_waits(&input(&[])).unwrap().verdict(), Severity::Low);
    let queries = [query];
    assert_eq!(checks::decide_row_lock_waits(&input(&queries)).unwrap().verdict(), Severity::Medium);
    let empty_queries = [];
    let mut no_window = input(&empty_queries);
    no_window.counter_hours = Some(0.5);
    assert!(checks::decide_row_lock_waits(&no_window).is_none());
}

#[test]
fn histogram_advice_needs_a_catalog_target_a_fixed_guess_and_an_alternative() {
    let candidate = |filtered, has_alternative| crate::histograms::HistogramQuery {
        id: "q".into(),
        position: 0,
        total_time_ms: 10_000.0,
        steps: vec![crate::histograms::HistogramStep {
            schema: "sales".into(),
            table: "orders".into(),
            rows: Some(12_000.0),
            predicate_columns: vec!["customer".into()],
            index_key_parts: vec![],
            estimated_filtered_percent: Some(filtered),
            conditions: 1,
            one_table_scan: true,
            has_possible_key: has_alternative,
            ordering_columns: vec![],
        }],
    };

    for (guess, alternatives, strategy, existing_schema, sql_fragment) in [
        (10.0, true, HistogramStrategy::AnalyzeUpdateHistogram, None, Some("UPDATE HISTOGRAM ON")),
        (10.0, true, HistogramStrategy::AnalyzeUpdateHistogram, Some("archive"), Some("UPDATE HISTOGRAM ON")),
        (10.0, true, HistogramStrategy::AnalyzeUpdateHistogram, Some("sales"), None),
        (100.0, true, HistogramStrategy::AnalyzePersistent, None, Some("PERSISTENT FOR COLUMNS")),
        (25.0, true, HistogramStrategy::AnalyzeUpdateHistogram, None, None),
        (10.0, false, HistogramStrategy::AnalyzeUpdateHistogram, None, None),
    ] {
        let queries = [candidate(guess, alternatives)];
        let existing = existing_schema.map(|schema| culprit_model::catalog::ColumnHistogram {
            schema: schema.into(),
            table: "orders".into(),
            column: "customer".into(),
            kind: None,
            buckets: None,
        });
        let catalog = crate::histograms::HistogramCatalog { indexes: &[], histograms: Some(existing.as_slice()) };
        let cases = crate::histograms::decide_missing_histograms(&queries, &catalog, strategy, |_| {
            Some(crate::histograms::QueryImpact {
                share: 0.1,
                per_day_ms: Some(1_000.0),
                measured_grade: Severity::Medium,
            })
        });
        if let Some(sql_fragment) = sql_fragment {
            let case = cases.into_iter().next().unwrap();
            assert_eq!(case.severity, Severity::Medium);
            let sql = crate::histograms::histogram_sql(&case.histogram_strategy, "sales", "orders", &case.columns);
            let profile = &culprit_mysql_portable::PROFILE;
            let render = |disclosure| sql.render(disclosure, profile.dialect(), profile.grammar()).unwrap();
            let sql = render(culprit_model::AdviceDisclosure::Granted);
            assert_eq!(render(culprit_model::AdviceDisclosure::Redacted), sql);
            assert!(sql.contains(sql_fragment) && sql.contains("`sales`.`orders`"));
        } else {
            assert!(cases.is_empty());
        }
    }
}

#[test]
fn group_rows_bind_the_native_observer_source_and_clock() {
    use crate::group_replication::{GroupRow, MysqlGroupMember, MysqlGroupReplicationPoint};

    let observer = "aaaaaaaa-0000-4000-8000-000000000001";
    let group = "bbbbbbbb-0000-4000-8000-000000000002";
    let remote = "cccccccc-0000-4000-8000-000000000003";
    let row = GroupRow {
        observer: observer.to_owned(),
        point: MysqlGroupReplicationPoint::Member(Box::new(MysqlGroupMember {
            group_id: group.to_owned(),
            member_id: remote.to_owned(),
            address: Some("db3:3306".to_owned()),
            observed_at: CLOCK.to_owned(),
            channel: "transactions".to_owned(),
            state: "ONLINE".to_owned(),
            role: None,
            version: None,
        })),
    };
    assert!(row.validate_for(group, observer).is_ok());
    assert_eq!(row.point.observed_at(), CLOCK);
    assert_eq!(row.point.source(), operations::GROUP_MEMBERS_SOURCE);
    assert!(row.validate_for(group, remote).is_err());
    assert!(row.validate_for(remote, observer).is_err());
}

/// Without an order the server picks which rows a limit keeps, and the next capture can have other ones. Counters start
/// with the most expensive ones.
#[test]
fn a_list_with_a_limit_has_the_same_first_rows_each_time() {
    use crate::reads::native::operational;
    use catalog::Kind::*;
    for (flavor, version) in [(Flavor::Mysql, "8.4.0"), (Flavor::Mariadb, "11.8.0-MariaDB")] {
        for kind in [
            Tables,
            Indexes,
            Columns,
            ForeignKeys,
            Checks,
            Objects,
            Triggers,
            Partitions,
            Statistics,
            Histograms,
            Sequences,
        ] {
            let sql = kind.query(flavor, version, 7, HeldTables::LeftOut);
            assert!(sql.ends_with(" LIMIT 7") && sql.matches("ORDER BY ").count() == 1, "{sql}");
        }
        let sequences = Sequences.query(flavor, version, 7, HeldTables::LeftOut);
        let [begin, end] = match flavor {
            Flavor::Mysql => {
                [" ORDER BY IF(held.its_name IS NULL, t.AUTO_INCREMENT, NULL)/CASE ", " DESC, name LIMIT 7"]
            }
            // MariaDB is asked for some of its tables at a time, so the parts follow the order of the tables.
            Flavor::Mariadb => [" ORDER BY CAST(t.TABLE_NAME AS BINARY)", " LIMIT 7"],
        };
        assert!(sequences.contains(begin) && sequences.ends_with(end), "{sequences}");
        for kind in [operational::Kind::Waits, operational::Kind::Files, operational::Kind::Tables] {
            let sql = kind.query(flavor, version, 7, operational::Way::Usual);
            assert!(sql.contains("SUM_TIMER_WAIT DESC") && sql.ends_with("_NAME LIMIT 7"), "{sql}");
        }
        let transactions = operational::Kind::Transactions.query(flavor, version, 7, operational::Way::Usual);
        assert!(transactions.ends_with("ORDER BY trx_started, trx_id LIMIT 7"), "the oldest ones: {transactions}");
    }
}

/// The second of two captures left out counters or digests. Without all rows it's no end of an interval: a digest that it
/// doesn't have can still be there, and hasn't started again when the next capture has it.
#[test]
fn a_capture_that_was_cut_is_not_compared_with_the_one_before() {
    use crate::digest_history::{MYSQL_DIGEST_SOURCE, reads_digests};
    use culprit_model::coverage::{CostliestPart, SourcePart};
    let whole = |source: &str| StateSourceCoverage::collected(source.into(), 5);
    let cut = |source: &str| whole(source).with_part(Some(SourcePart::FirstRows { of: None }));
    for source in [operations::GLOBAL_STATUS, operations::INNODB_METRICS] {
        assert!(operations::complete_counter_source(&[whole(source)], source));
        assert!(!operations::complete_counter_source(&[cut(source)], source));
    }
    assert!(reads_digests(&[whole(MYSQL_DIGEST_SOURCE)]));
    assert!(!reads_digests(&[cut(MYSQL_DIGEST_SOURCE)]));
    // A read that chose the costliest digests ended in good order, and has exact numbers for each of them.
    let costliest = SourcePart::Costliest(CostliestPart { read: 5, of: 9 });
    assert!(reads_digests(&[whole(MYSQL_DIGEST_SOURCE).with_part(Some(costliest))]));
}
