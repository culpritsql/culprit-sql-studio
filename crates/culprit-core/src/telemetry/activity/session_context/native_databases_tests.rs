use super::{ActivityKey, ActivitySessionContext, SessionNativeContext};
use crate::telemetry::CapturedActivity;
use culprit_model::NativeActivityIdentity;
use culprit_model::identity::SessionLifecycle;
use culprit_mysql_knowledge::session_context::MysqlSessionContext;
use culprit_postgres_knowledge::family::activity_point::BackendSample;

fn fixture_context(native: SessionNativeContext, idle: bool) -> (ActivityKey, ActivitySessionContext) {
    let postgres = matches!(native, SessionNativeContext::Postgres(_));
    let key = ActivityKey {
        session: NativeActivityIdentity {
            id: "42".into(),
            generation: if postgres { "2020-01-01T11:50:00.000001Z" } else { "1001" }.into(),
        },
        request: (!idle).then(|| NativeActivityIdentity {
            id: if postgres { "statement" } else { "3" }.into(),
            generation: if postgres { "2020-01-01T11:59:59.000001Z" } else { "4" }.into(),
        }),
        transaction: None,
    };
    (
        key,
        ActivitySessionContext {
            lifecycle: if idle { SessionLifecycle::Idle } else { SessionLifecycle::Running },
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: Some(Box::new(native)),
        },
    )
}
fn postgres() -> BackendSample {
    BackendSample {
        database_oid: Some("42".into()),
        database_name: Some("db".into()),
        backend_type: Some("client backend".into()),
    }
}
fn mysql() -> MysqlSessionContext {
    MysqlSessionContext {
        default_database: Some("session-default".into()),
        request_schema: Some("statement-default".into()),
        thread_type: Some("FOREGROUND".into()),
        thread_name: Some("thread/sql/one_connection".into()),
    }
}

#[test]
fn backend_database_and_utc_generation_roundtrip_without_unacquired_session_counters_or_library() {
    let (mut key, context) = fixture_context(SessionNativeContext::Postgres(postgres()), false);
    assert!(context.is_valid_for(&key, false));
    key.session.id = "native-node/42".into();
    assert!(context.is_valid_for(&key, false), "source-owned YSQL namespace does not become a borrowed physical PID");
    let restored: ActivitySessionContext = serde_json::from_slice(&serde_json::to_vec(&context).unwrap()).unwrap();
    assert_eq!(restored, context);
    let Some(SessionNativeContext::Postgres(native)) = restored.native.as_deref() else { panic!() };
    assert_eq!(native.database_oid.as_deref(), Some("42"));
    assert!(native.is_client_backend());
    assert!(restored.login_age_ms.is_none() && restored.client_library.is_none());
}

#[test]
fn native_null_zero_and_worker_backend_kind_remain_raw_without_establishing_client_database_identity() {
    for oid in [None, Some("0"), Some("4294967295")] {
        let mut native = postgres();
        native.database_oid = oid.map(str::to_owned);
        let (key, context) = fixture_context(SessionNativeContext::Postgres(native), true);
        assert!(context.is_valid_for(&key, true));
        assert_eq!(
            serde_json::from_slice::<ActivitySessionContext>(&serde_json::to_vec(&context).unwrap()).unwrap(),
            context
        );
    }
    for kind in [
        None,
        Some("parallel worker"),
        Some("autovacuum worker"),
        Some("yb-conn-mgr worker connection"),
        Some("future native kind"),
    ] {
        let mut native = postgres();
        native.backend_type = kind.map(str::to_owned);
        assert!(!native.is_client_backend());
        let (key, context) = fixture_context(SessionNativeContext::Postgres(native), false);
        assert!(context.is_valid_for(&key, false));
    }
}

#[test]
fn malformed_backend_oid_or_unzoned_generation_refuses_binding_without_overriding_generic_metadata() {
    for invalid in ["-1", "042", "42.0", "4294967296"] {
        let mut native = postgres();
        native.database_oid = Some(invalid.into());
        let (key, context) = fixture_context(SessionNativeContext::Postgres(native), false);
        assert!(!context.is_valid_for(&key, false), "{invalid}");
    }
    let (mut key, mut context) = fixture_context(SessionNativeContext::Postgres(postgres()), false);
    key.session.generation = "2020-01-01T11:50:00".into();
    assert!(!context.is_valid_for(&key, false));
    key.session.generation = "2020-01-01T11:50:00.000000Z".into();
    context.login_age_ms = Some("1".into());
    assert!(
        context.is_valid_for(&key, false),
        "a separately recorded generic clock age is not the native elapsed counter"
    );
}

#[test]
fn mutable_thread_default_and_bound_statement_schema_remain_distinct_with_unknown_connection_age() {
    let (key, context) = fixture_context(SessionNativeContext::Mysql(mysql()), false);
    assert!(context.is_valid_for(&key, false));
    let restored: ActivitySessionContext = serde_json::from_slice(&serde_json::to_vec(&context).unwrap()).unwrap();
    let Some(SessionNativeContext::Mysql(native)) = restored.native.as_deref() else { panic!() };
    assert_eq!(native.default_database.as_deref(), Some("session-default"));
    assert_eq!(native.request_schema.as_deref(), Some("statement-default"));
    assert!(native.is_client_thread(Some("Query")));
    assert!(restored.login_age_ms.is_none());
    let mut missing = serde_json::to_value(&context).unwrap();
    missing["native"]["data"].as_object_mut().unwrap().remove("default_database");
    assert!(serde_json::from_value::<ActivitySessionContext>(missing).is_err());
}

#[test]
fn native_thread_class_and_type_are_required_for_client_eligibility_independently_of_labels() {
    for (kind, name, command, expected) in [
        (Some("FOREGROUND"), Some("thread/sql/one_connection"), Some("Query"), true),
        (Some("FOREGROUND"), Some("thread/sql/one_connection"), Some("Sleep"), true),
        (Some("BACKGROUND"), Some("thread/sql/one_connection"), Some("Query"), false),
        (Some("FOREGROUND"), Some("thread/sql/slave_sql"), Some("Query"), false),
        (Some("FOREGROUND"), None, Some("Query"), false),
        (None, Some("thread/sql/one_connection"), Some("Query"), false),
        (Some("FOREGROUND"), Some("thread/sql/one_connection"), Some("Binlog Dump"), false),
        (Some("FOREGROUND"), Some("thread/sql/one_connection"), Some("future command"), false),
    ] {
        let mut native = mysql();
        native.thread_type = kind.map(str::to_owned);
        native.thread_name = name.map(str::to_owned);
        assert_eq!(native.is_client_thread(command), expected, "{kind:?}/{name:?}/{command:?}");
    }
}

#[test]
fn missing_default_never_borrows_statement_schema_and_idle_rows_cannot_retain_previous_event_as_current() {
    let mut native = mysql();
    native.default_database = None;
    let (key, context) = fixture_context(SessionNativeContext::Mysql(native), false);
    assert!(context.is_valid_for(&key, false));
    let (mut key, mut context) = fixture_context(SessionNativeContext::Mysql(mysql()), false);
    key.session.generation = "0".into();
    assert!(!context.is_valid_for(&key, false));
    key.session.generation = "1001".into();
    key.request = None;
    context.lifecycle = SessionLifecycle::Idle;
    assert!(!context.is_valid_for(&key, true), "a previous current-schema value is not an idle current request");
}

#[test]
fn session_native_context_delegates_generation_authority_to_each_engine_owner() {
    use culprit_protocol::activity::ActivitySession;

    let (mut pg_key, pg_ctx) = fixture_context(SessionNativeContext::Postgres(postgres()), false);
    assert!(pg_ctx.has_session_generation_authority(&pg_key));
    for bad in ["", "2020-01-01T11:50:00", "not-a-generation"] {
        pg_key.session.generation = bad.into();
        assert!(!pg_ctx.has_session_generation_authority(&pg_key), "postgres {bad:?}");
    }

    let (mut mysql_key, mysql_ctx) = fixture_context(SessionNativeContext::Mysql(mysql()), false);
    assert!(mysql_ctx.has_session_generation_authority(&mysql_key));
    for bad in ["", "0", "not-a-generation"] {
        mysql_key.session.generation = bad.into();
        assert!(!mysql_ctx.has_session_generation_authority(&mysql_key), "mysql {bad:?}");
    }

    let absent: Option<Box<ActivitySessionContext>> = None;
    for sentinel in ["", "1900-01-01T00:00:00", "1900-01-01 00:00:00", "1900-01-01t00:00:00", "1900-01-01"] {
        let mut key = pg_key.clone();
        key.session.generation = sentinel.into();
        assert!(!absent.has_session_generation_authority(&key), "absent {sentinel:?}");
        let mut no_native = pg_ctx.clone();
        no_native.native = None;
        assert!(!no_native.has_session_generation_authority(&key), "no_native {sentinel:?}");
    }
}

#[test]
fn session_generation_authority_refuses_absent_context_absent_native_unknown_engine_and_malformed_keys() {
    use crate::telemetry::{
        ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, activity::tests::request,
        activity_frame::tests as frames,
    };
    use culprit_clickhouse_knowledge::evidence::clickhouse_running_actor;
    use culprit_model::{DatabaseIdentity, EngineId};
    use culprit_mssql::activity::session_context::{MssqlSessionContext, MssqlSessionTimeTokens};

    const MSSQL_GEN: &str = "2020-01-01T07:00:00.1533333";
    const PG_GEN: &str = "2020-01-01T11:50:00.000001Z";
    const MYSQL_GEN: &str = "1001";
    let clickhouse_key = clickhouse_running_actor("reader", "query-1", "75000000").unwrap();
    let clickhouse_gen = clickhouse_key.session.generation.as_str();

    let with_context = |mut row: ActivityObservation, lifecycle: SessionLifecycle| {
        row.session_context = Some(Box::new(ActivitySessionContext {
            lifecycle,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        }));
        row
    };
    let scoped_authority = |engine: EngineId, row: &ActivityObservation| -> bool {
        let mut source = frames::source(1);
        source.target = if engine == culprit_portable_roster::engine_ids::SQLITE {
            DatabaseIdentity::file(engine, "sample", "/fixtures/sample.sqlite".into()).into()
        } else {
            DatabaseIdentity::server(engine, "sample", "fixture.invalid", 1433, None).into()
        };
        let frame =
            ActivityFrameEvidence::new(&source, &[ActivityFrameRow { observation: row, reference: None }], true)
                .unwrap();
        frame.has_session_generation_authority(&row.key.session)
    };

    // Unscoped check stays deny-by-default whenever session_context or native details are absent.
    for generation in ["", "0", "not-a-generation", "1900-01-01T00:00:00", MSSQL_GEN, PG_GEN, MYSQL_GEN, clickhouse_gen]
    {
        let mut row = request("42");
        row.key.session.generation = generation.into();
        assert!(!row.has_session_generation_authority(), "unscoped absent context {generation:?}");
        for lifecycle in [
            SessionLifecycle::Running,
            SessionLifecycle::Idle,
            SessionLifecycle::Unknown,
            SessionLifecycle::PoolResetPrelogin,
            SessionLifecycle::Connecting,
        ] {
            let no_native = with_context(row.clone(), lifecycle);
            assert!(
                !no_native.has_session_generation_authority(),
                "unscoped absent native {lifecycle:?} {generation:?}"
            );
        }
    }

    // Unknown engine id and SQLite (which declares no session-generation rule) always refuse when native is absent.
    for engine in [EngineId::from_static("unknown-seventh-engine"), culprit_portable_roster::engine_ids::SQLITE] {
        for generation in ["not-a-generation", "0", MSSQL_GEN, PG_GEN, MYSQL_GEN, clickhouse_gen] {
            let mut row = request("42");
            row.key.session.generation = generation.into();
            assert!(!scoped_authority(engine.clone(), &row), "{engine} absent context {generation:?}");
            assert!(
                !scoped_authority(engine.clone(), &with_context(row, SessionLifecycle::Unknown)),
                "{engine} absent native {generation:?}"
            );
        }
    }

    // Each real engine refuses malformed generations and accepts only its own valid generation through the scoped check.
    let cases: &[(EngineId, ActivityKey, &[&str])] = &[
        (
            culprit_portable_roster::engine_ids::MSSQL,
            ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: MSSQL_GEN.into() },
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "request-1".into() }),
                transaction: None,
            },
            &["not-a-generation", "0", "1900-01-01T00:00:00", "1900-01-01 00:00:00", PG_GEN, MYSQL_GEN, clickhouse_gen],
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: PG_GEN.into() },
                request: Some(NativeActivityIdentity { id: "statement".into(), generation: PG_GEN.into() }),
                transaction: None,
            },
            &["not-a-generation", "0", "1900-01-01T00:00:00", MSSQL_GEN, MYSQL_GEN, clickhouse_gen],
        ),
        (
            culprit_portable_roster::engine_ids::YUGABYTE,
            ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: PG_GEN.into() },
                request: Some(NativeActivityIdentity { id: "statement".into(), generation: PG_GEN.into() }),
                transaction: None,
            },
            &["not-a-generation", "0", "1900-01-01T00:00:00", MSSQL_GEN, MYSQL_GEN, clickhouse_gen],
        ),
        (
            culprit_portable_roster::engine_ids::MYSQL,
            ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: MYSQL_GEN.into() },
                request: Some(NativeActivityIdentity { id: "3".into(), generation: "4".into() }),
                transaction: None,
            },
            &["not-a-generation", "0", "01", "1900-01-01T00:00:00", MSSQL_GEN, PG_GEN, clickhouse_gen],
        ),
        (
            culprit_portable_roster::engine_ids::CLICKHOUSE,
            clickhouse_key.clone(),
            &["not-a-generation", "0", "1900-01-01T00:00:00", MSSQL_GEN, PG_GEN, MYSQL_GEN],
        ),
    ];

    for (engine, valid_key, bad_generations) in cases {
        let mut valid_row = request("42");
        valid_row.key = valid_key.clone();
        assert!(!valid_row.has_session_generation_authority(), "{engine} unscoped absent context must refuse");
        assert!(scoped_authority(engine.clone(), &valid_row), "{engine} scoped absent context must accept valid key");
        let valid_no_native = with_context(valid_row.clone(), SessionLifecycle::Unknown);
        assert!(!valid_no_native.has_session_generation_authority(), "{engine} unscoped absent native must refuse");
        assert!(
            scoped_authority(engine.clone(), &valid_no_native),
            "{engine} scoped absent native must accept valid key"
        );
        for refused in [SessionLifecycle::PoolResetPrelogin, SessionLifecycle::Connecting] {
            assert!(
                !scoped_authority(engine.clone(), &with_context(valid_row.clone(), refused)),
                "{engine} {refused:?} must refuse"
            );
        }
        for bad in *bad_generations {
            let mut bad_row = valid_row.clone();
            bad_row.key.session.generation = (*bad).into();
            assert!(!scoped_authority(engine.clone(), &bad_row), "{engine} absent context must refuse {bad:?}");
            assert!(
                !scoped_authority(engine.clone(), &with_context(bad_row, SessionLifecycle::Unknown)),
                "{engine} absent native must refuse {bad:?}"
            );
        }
    }

    // Native MSSQL context also rejects non-datetime2 strings even when login_established is set.
    let mut mssql_row = request("42");
    mssql_row.key.session.generation = "not-a-generation".into();
    mssql_row.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mssql(MssqlSessionContext {
            native_state: "Running".into(),
            login_established: true,
            tds_protocol_version: None,
            elapsed_ms: None,
            session_database_id: None,
            session_database_name: None,
            request_database_id: None,
            times: MssqlSessionTimeTokens {
                login_without_offset: "not-a-generation".into(),
                last_request_start_without_offset: None,
                last_request_end_without_offset: None,
            },
            has_current_request: true,
            request_connection_id: None,
            idle_connection: None,
        }))),
    }));
    assert!(!mssql_row.has_session_generation_authority());

    // Scoped check also refuses when native details belong to a different engine than the frame/profile.
    let (pg_key, pg_ctx) = fixture_context(SessionNativeContext::Postgres(postgres()), false);
    let mut pg_row = request("42");
    pg_row.key = pg_key;
    pg_row.session_context = Some(Box::new(pg_ctx));
    assert!(pg_row.has_session_generation_authority_for_engine(&culprit_portable_roster::engine_ids::POSTGRES));
    assert!(pg_row.has_session_generation_authority_for_engine(&culprit_portable_roster::engine_ids::YUGABYTE));
    assert!(!pg_row.has_session_generation_authority_for_engine(&culprit_portable_roster::engine_ids::MSSQL));
    assert!(!pg_row.has_session_generation_authority_for_engine(&culprit_portable_roster::engine_ids::MYSQL));

    // Direct profile/engine scoped checks refuse empty generations and unknown engine IDs.
    let mut empty_row = request("42");
    empty_row.key.session.generation.clear();
    for engine in culprit_portable_roster::builtin_roster().engines() {
        assert!(
            !engine.spec().has_established_session_generation(
                &empty_row.key.session.id,
                &empty_row.key.session.generation,
                empty_row.key.request.as_ref().map(|request| (request.id.as_str(), request.generation.as_str())),
                empty_row.key.transaction.as_deref(),
            ),
            "{}",
            engine.id()
        );
        assert!(!empty_row.has_session_generation_authority_for_profile(engine.spec()), "{}", engine.id());
    }
    let unknown_id = EngineId::from_static("unknown-seventh-engine");
    let mut valid_mssql = request("42");
    valid_mssql.key.session.generation = MSSQL_GEN.into();
    assert!(!valid_mssql.has_session_generation_authority_for_engine(&unknown_id));
}

#[test]
fn session_database_stamps_preserve_backend_identity_and_distinguish_thread_from_statement_schema() {
    use culprit_model::{SensitiveKind, StampLookup};

    for session in [SessionNativeContext::Postgres(postgres()), SessionNativeContext::Mysql(mysql())] {
        let (key, mut context) = fixture_context(session, false);
        assert!(context.is_valid_for(&key, false));
        let stamps = crate::redact::visit::test_stamps::stamps_for(|visit| {
            context.native.as_deref().unwrap().visit_sensitive(visit);
        });
        let lookup = stamps.lookup();
        let token = |name| lookup.token(SensitiveKind::DatabaseName, name).unwrap().as_str();
        context.redact_for_sharing(|native| native.redact_for_sharing(&lookup));
        assert!(context.is_valid_for(&key, false));
        match context.native.as_deref().unwrap() {
            SessionNativeContext::Postgres(postgres) => {
                assert_eq!(postgres.database_name.as_deref(), Some(token("db")));
                assert_eq!(postgres.database_oid.as_deref(), Some("42"));
                assert!(postgres.is_client_backend());
            }
            SessionNativeContext::Mysql(mysql) => {
                assert_eq!(mysql.default_database.as_deref(), Some(token("session-default")));
                assert_eq!(mysql.request_schema.as_deref(), Some(token("statement-default")));
                assert_ne!(mysql.default_database, mysql.request_schema);
                assert!(mysql.is_client_thread(Some("Query")));
            }
            SessionNativeContext::Mssql(_) => unreachable!(),
        }
        let mut reopened: ActivitySessionContext =
            serde_json::from_slice(&serde_json::to_vec(&context).unwrap()).unwrap();
        reopened.redact_for_sharing(|native| native.redact_for_sharing(&StampLookup::shared()));
        assert_eq!(reopened, context);
    }
}
