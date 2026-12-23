use std::collections::BTreeSet;

use culprit_model::{
    Counter, DatabaseIdentity, ErrorCode, HistogramStrategy, NativeIdentity, Roster, Severity, SharedResourceIdentity,
    SharedResourceKind, SourceContinuity, StateSourceCoverage, UtcInstant, finding::Actionability, sections::JobRow,
};
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionDescriptionFields, ObservationFrame, Sample, SourcePartition,
};

use crate::{
    ID, catalog, checks, jobs, operations,
    reads::{self, Availability, DeclaredRead, Flavor, ReadScope, ServerFeatures},
    workload,
};

mod reports;

const DIGEST: &str = "0123456789abcdef0123456789abcdef";
const CLOCK: &str = "2026-03-01T10:00:00.123456Z";

fn instant(value: &str) -> UtcInstant {
    UtcInstant::parse(value).unwrap()
}

#[test]
fn inventories_match_the_existing_coverage_names_and_have_unique_typed_routes() {
    let names = reads::sources::ALL.iter().map(|source| source.name).collect::<Vec<_>>();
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
            "tables",
            "columns",
            "indexes",
            "foreign_keys",
            "settings",
            "waits",
            "global status",
            "open transactions",
            "signals",
            "query errors",
            "histograms",
            "file latency",
            "connections",
            "server variables",
            "replication",
        ]
    );
    let mut datasets = BTreeSet::new();
    for read in reads::READS {
        assert!(datasets.insert(read.dataset as u8), "duplicate read for {:?}", read.dataset);
        assert_eq!(read.source_id().unwrap(), read.source);
        assert!(read.bounded(&CollectionBudget::default()).unwrap().validate().is_ok());
    }
    assert_eq!(reads::READS.len(), 29);
    for &(dataset, id, revision) in reads::RECIPES {
        assert!(datasets.contains(&(dataset as u8)), "{id}");
        assert!(revision > 0);
    }
    assert_eq!(jobs::ScheduledEvents::READ.bounded(&CollectionBudget::upper_limits()).unwrap().max_queries, 25);
    assert_eq!(reads::Activity::READ.bounded(&CollectionBudget::upper_limits()).unwrap().max_snapshot_rows, 500);
}

fn features(flavor: Flavor, version: &str) -> ServerFeatures<'_> {
    ServerFeatures { flavor, version, performance_schema: true, slow_log_table: true, quantile_columns: false }
}

#[test]
fn availability_uses_the_native_product_version_and_observed_columns() {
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
        let server = features(flavor, version);
        assert_eq!(reads::HistogramBuckets::READ.availability.available(server), histogram);
        assert_eq!(jobs::ScheduledEvents::READ.availability.available(server), jobs);
        assert_eq!(reads::GroupReplication::READ.availability.available(server), group);
        assert_eq!(reads::Galera::READ.availability.available(server), galera);
    }
    let mariadb = features(Flavor::Mariadb, "10.11.9-MariaDB");
    assert_eq!(reads::SummaryQuantiles::READ.availability.available(mariadb), Unsupported);
    assert_eq!(
        reads::SummaryQuantiles::READ.availability.available(ServerFeatures { quantile_columns: true, ..mariadb }),
        Available
    );
    assert_eq!(
        reads::SlowLog::READ.availability.available(ServerFeatures { performance_schema: false, ..mariadb }),
        Available
    );
    assert_eq!(operations::replication_query(Flavor::Mysql, "8.0.21"), "SHOW SLAVE STATUS");
    assert_eq!(operations::replication_query(Flavor::Mysql, "8.0.22"), "SHOW REPLICA STATUS");
    assert_eq!(operations::replication_query(Flavor::Mariadb, "5.5.5-10.5.1-MariaDB"), "SHOW ALL REPLICAS STATUS");
}

#[test]
fn catalog_sql_keeps_values_bound_and_settings_are_allowlisted() {
    let sql = catalog::Kind::Indexes.query(Flavor::Mysql, "8.0.19", 17);
    assert!(sql.contains("IS_VISIBLE") && sql.contains("TABLE_SCHEMA=CAST(? AS BINARY)"));
    assert!(sql.ends_with("LIMIT 17") && !sql.contains("EXPRESSION"));
    let mariadb = catalog::Kind::Indexes.query(Flavor::Mariadb, "10.11.9", 17);
    assert!(mariadb.contains("IGNORED") && !mariadb.contains("IS_VISIBLE"));
    let sql = operations::settings_query(Flavor::Mysql);
    assert!(sql.contains("SHOW GLOBAL VARIABLES") && sql.contains("'sort_buffer_size'"));
    assert!(!sql.contains("password") && !sql.contains("init_connect") && !sql.contains("'userstat'"));
    let sort_buffer = operations::SettingRow { name: "SORT_BUFFER_SIZE".into(), value: None };
    assert_eq!(sort_buffer.compiled_default(Flavor::Mysql), Some("262144"));
    assert_eq!(sort_buffer.compiled_default(Flavor::Mariadb), Some("2097152"));
    assert!(!operations::SettingRow { name: "password".into(), value: None }.valid_for(Flavor::Mysql));
}

fn event_read() -> CapturedRead<jobs::ScheduledEvents> {
    let member = SharedResourceIdentity {
        engine: ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("instance"),
        native: NativeIdentity::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
    };
    let database = DatabaseIdentity::server(ID, "orders", "localhost", 3306, None);
    let at = instant(CLOCK);
    let source = jobs::ScheduledEvents::READ.source_id().unwrap();
    CapturedRead::<jobs::ScheduledEvents> {
        description: CollectionDescriptionFields {
            target: database.clone().into(),
            partition: SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: None },
            source: source.clone(),
            observation: ObservationFrame::Snapshot {
                observed_from: instant("2026-03-01T10:00:00Z"),
                observed_until: instant("2026-03-01T10:00:01Z"),
                records: 1,
                sources: vec![StateSourceCoverage::collected(jobs::SOURCE.into(), 1)],
            },
            continuity: SourceContinuity::Unverified,
            scope: jobs::JobsScope {
                native: ReadScope {
                    database: Some(database),
                    member: Some(member),
                    flavor: Flavor::Mysql,
                    group_id: None,
                },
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
    assert!(sql.contains("SCHEMA_NAME=? AND DIGEST IN (?)") && sql.ends_with("LIMIT 2"));

    let slow = workload::SlowLogRow {
        database: "orders".into(),
        observed_at: instant(CLOCK),
        elapsed_ms: 3.0,
        lock_ms: None,
        rows_sent: None,
        rows_examined: None,
        statement: None,
    };
    let sampled = workload::captured_slow_log(&[slow], "orders").unwrap().unwrap();
    assert_eq!(sampled.population.sample_count(), Some(1));
    assert_eq!(sampled.p50.unwrap().upper_ms(), Some(3.0));
}

#[test]
fn check_verdicts_require_their_native_amount_and_attribution() {
    let quiet = crate::galera::ClusterHealth {
        ready: None,
        connected: Some(true),
        primary_component: Some(true),
        local_state: Some("Synced".into()),
        flow_control_paused: Some(0.0),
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
    assert_eq!(
        reads::HistogramBuckets::READ.require(features(Flavor::Mariadb, "11.6.1")).unwrap_err().code,
        ErrorCode::Unsupported
    );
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
            let redacted = render(culprit_model::AdviceDisclosure::Redacted);
            assert!(!redacted.contains("sales"));
            assert!(redacted.contains("`orders`") && redacted.contains("`customer`"));
            let sql = render(culprit_model::AdviceDisclosure::Granted);
            assert!(sql.contains(sql_fragment) && sql.contains("`sales`.`orders`"));
        } else {
            assert!(cases.is_empty());
        }
    }
}

#[test]
fn group_rows_bind_the_native_observer_source_and_clock_before_disclosure() {
    use crate::group_replication::{GroupRow, MysqlGroupMember, MysqlGroupReplicationPoint};
    use crate::reads::GroupReplication;

    let observer = "aaaaaaaa-0000-4000-8000-000000000001";
    let group = "bbbbbbbb-0000-4000-8000-000000000002";
    let remote = "cccccccc-0000-4000-8000-000000000003";
    let mut scope = ReadScope {
        flavor: Flavor::Mysql,
        database: None,
        member: Some(crate::instance::resource(Flavor::Mysql, observer).unwrap()),
        group_id: Some(group.to_owned()),
    };
    let row = GroupRow {
        observer: observer.to_owned(),
        point: MysqlGroupReplicationPoint::Member(Box::new(MysqlGroupMember {
            group_id: group.to_owned(),
            member_id: remote.to_owned(),
            observed_at: CLOCK.to_owned(),
            channel: "transactions".to_owned(),
            state: "ONLINE".to_owned(),
            role: None,
            version: None,
        })),
    };
    assert!(GroupReplication::valid_row(&scope, &row));
    assert_eq!(GroupReplication::observed_clock(&row), Some(CLOCK));
    assert_eq!(GroupReplication::expected_sample_source(&row), operations::GROUP_MEMBERS_SOURCE);
    assert!(!GroupReplication::valid_row(&scope, &row.clone().into_shared(|_| "hidden".to_owned())));
    assert!(GroupReplication::valid_row(&scope, &row));
    scope.member = Some(crate::instance::resource(Flavor::Mysql, remote).unwrap());
    assert!(!GroupReplication::valid_row(&scope, &row));
    scope.member = Some(crate::instance::resource(Flavor::Mysql, observer).unwrap());
    scope.group_id = Some(remote.to_owned());
    assert!(!GroupReplication::valid_row(&scope, &row));
}
