//! Failed document reads through the built-in providers under the Stats grant.

use super::*;
use culprit_model::{
    ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;

fn assert_parse_error(failed: bool, body: &Value, message: &str, tool: &str) {
    assert_parse_failure(failed, body, "internal", message, tool);
}

fn assert_parse_failure(failed: bool, body: &Value, code: &str, message: &str, tool: &str) {
    assert!(failed, "{tool}: {body}");
    assert!(!body.to_string().contains("marker-plan"), "{tool}: {body}");
    let failure = &body["error"];
    assert_eq!(failure["code"], code, "{tool}: {body}");
    assert_eq!(failure["message"], message, "{tool}: {body}");
}

const MALFORMED_PLAN_JSON: &str = "{\n  \"statement\": \"marker-plan\",}";

fn postgres_fields(fields: impl IntoIterator<Item = (&'static str, u32, i16)>) -> Vec<u8> {
    let mut payload = vec![0, 0];
    let mut count = 0u16;
    for (name, oid, width) in fields {
        count += 1;
        payload.extend(name.as_bytes());
        payload.extend([0; 7]); // Terminator, relation OID and attribute.
        payload.extend(oid.to_be_bytes());
        payload.extend(width.to_be_bytes());
        payload.extend((-1i32).to_be_bytes());
        payload.extend(0u16.to_be_bytes());
    }
    payload[..2].copy_from_slice(&count.to_be_bytes());
    payload
}

async fn postgres_row(socket: &mut TcpStream, fields: &[(&'static str, &str)]) {
    let metadata = postgres_fields(fields.iter().map(|(name, _)| (*name, 25, -1)));
    postgres_reply(socket, b'T', &metadata).await;
    let mut row = u16::try_from(fields.len()).unwrap().to_be_bytes().to_vec();
    for (_, value) in fields {
        row.extend(u32::try_from(value.len()).unwrap().to_be_bytes());
        row.extend(value.as_bytes());
    }
    postgres_reply(socket, b'D', &row).await;
    postgres_reply(socket, b'C', b"SELECT 1\0").await;
}

#[derive(Debug, PartialEq, Eq)]
enum PostgresRead {
    Observation,
    PrivilegeCheck,
    Explain,
}

async fn postgres_plan_read(listener: &TcpListener, expected: PostgresRead) {
    let mut socket = postgres_login(listener).await;
    let mut observed = PostgresRead::Observation;
    let mut text_array_param = false;
    let observed_at = "2026-11-15T10:00:00.000003Z";
    while let Ok(tag) = socket.read_u8().await {
        let size = socket.read_u32().await.unwrap() as usize;
        let mut payload = vec![0; size - 4];
        socket.read_exact(&mut payload).await.unwrap();
        match tag {
            b'Q' => {
                let sql = std::str::from_utf8(&payload).unwrap();
                if sql.contains("EXPLAIN (FORMAT JSON, VERBOSE) SELECT 1") {
                    assert_eq!(observed, PostgresRead::PrivilegeCheck, "EXPLAIN requires the planner privilege check");
                    postgres_row(&mut socket, &[("QUERY PLAN", MALFORMED_PLAN_JSON)]).await;
                    observed = PostgresRead::Explain;
                } else if sql.contains("AS elevated") {
                    assert_eq!(observed, PostgresRead::Observation);
                    // The catalog read uses the simple protocol. A boolean is text here, and a
                    // missing row cannot prove that the fixture login has ordinary privileges.
                    postgres_reply(&mut socket, b'T', &postgres_fields([("elevated", 16, 1)])).await;
                    postgres_reply(&mut socket, b'D', &[0, 1, 0, 0, 0, 1, b'f']).await;
                    postgres_reply(&mut socket, b'C', b"SELECT 1\0").await;
                    observed = PostgresRead::PrivilegeCheck;
                } else if sql.contains("pg_catalog.version() AS build") {
                    postgres_row(
                        &mut socket,
                        &[
                            ("build", "PostgreSQL 18.0"),
                            ("database_oid", "16384"),
                            ("database", "db"),
                            ("version", "180000"),
                            ("block_bytes", "8192"),
                            ("standby", "f"),
                            ("started_at", "2026-11-14T00:00:00Z"),
                            ("observed_at", observed_at),
                            ("full_visibility", "t"),
                            ("replay_pause_requested_access", "f"),
                            ("replay_pause_state_access", "f"),
                        ],
                    )
                    .await;
                } else if sql.contains("AS system_identifier") {
                    postgres_row(
                        &mut socket,
                        &[
                            ("address", "127.0.0.1"),
                            ("port", "5432"),
                            ("system_identifier", "42"),
                            ("observed_at", observed_at),
                        ],
                    )
                    .await;
                } else if sql.contains("AS current_sql") {
                    postgres_row(
                        &mut socket,
                        &[
                            ("observed_at", observed_at),
                            ("pid", "42"),
                            ("backend_type", "client backend"),
                            ("backend_start", "2026-11-15T08:00:00.000001Z"),
                            ("query_start", "2026-11-15T09:00:00.000002Z"),
                            ("database_oid", "16384"),
                            ("database", "db"),
                            ("state", "active"),
                            ("elapsed_ms", "2000"),
                            ("current_sql", "SELECT 1"),
                        ],
                    )
                    .await;
                } else if sql.contains("FROM stamp LEFT JOIN LATERAL") {
                    postgres_row(
                        &mut socket,
                        &[
                            ("observed_at", observed_at),
                            ("pid", "42"),
                            ("backend_start", "2026-11-15T08:00:00.000001Z"),
                            ("query_start", "2026-11-15T09:00:00.000002Z"),
                            ("database_oid", "16384"),
                            ("database", "db"),
                            ("backend_type", "client backend"),
                            ("state", "active"),
                            ("elapsed_ms", "2000"),
                        ],
                    )
                    .await;
                } else {
                    postgres_reply(&mut socket, b'C', b"SELECT 0\0").await;
                }
                postgres_reply(&mut socket, b'Z', b"I").await;
            }
            b'P' => {
                text_array_param = payload.windows(2).any(|window| window == b"$1");
                postgres_reply(&mut socket, b'1', &[]).await;
            }
            b'D' => {
                if text_array_param {
                    let mut params = 1u16.to_be_bytes().to_vec();
                    params.extend(1009u32.to_be_bytes()); // TEXT[]
                    postgres_reply(&mut socket, b't', &params).await;
                    postgres_reply(&mut socket, b'T', &postgres_fields([("pid", 25, -1)])).await;
                } else {
                    postgres_reply(&mut socket, b't', &[0, 0]).await;
                    postgres_reply(&mut socket, b'n', &[]).await;
                }
            }
            b'B' => postgres_reply(&mut socket, b'2', &[]).await,
            b'E' => postgres_reply(&mut socket, b'C', b"SELECT 0\0").await,
            b'C' => postgres_reply(&mut socket, b'3', &[]).await,
            b'S' => postgres_reply(&mut socket, b'Z', b"I").await,
            b'X' => break,
            _ => panic!("unexpected PostgreSQL message {tag:?}"),
        }
    }
    assert_eq!(observed, expected, "malformed JSON only belongs to the authorized EXPLAIN response");
}

async fn assert_stats_plan_read(f: &Fixture, message: &str) {
    assert_stats_plan_failure(f, "internal", message).await;
}

async fn assert_stats_plan_failure(f: &Fixture, code: &str, message: &str) {
    f.ws.set_agent_access("native-demo", AgentAccess::Stats).unwrap();
    let s = server(f, Options::default());
    for tool in ["explain", "plan_insights"] {
        let (failed, body) = call(&s, tool, json!({"connection":"native-demo","sql":"SELECT 1"})).await;
        assert_parse_failure(failed, &body, code, message, tool);
        if code == "invalid_input" {
            assert_eq!(body["error"]["hint"], "invalid syntax at line 2, column 30", "{tool}: {body}");
        }
    }
    for row in f.ws.audit_log(20).unwrap() {
        assert!(!serde_json::to_string(&row).unwrap().contains("marker-plan"), "{row:?}");
    }
}

#[tokio::test]
async fn postgres_and_yugabyte_plan_parse_errors_are_safe_with_stats_access() {
    for (tag, engine, scheme, code, message) in [
        ("postgres-plan", culprit_portable_roster::engine_ids::POSTGRES, "postgres", "internal", POSTGRES_PARSE_ERROR),
        (
            "yugabyte-plan",
            culprit_portable_roster::engine_ids::YUGABYTE,
            "yugabyte",
            "invalid_input",
            "YSQL returned malformed plan JSON",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let f = fixture_with_native_source(tag, engine, |_| {
            format!("{scheme}://fixture@127.0.0.1:{port}/db?sslmode=disable")
        });
        let peer = tokio::spawn(async move {
            for _ in 0..2 {
                postgres_plan_read(&listener, PostgresRead::Explain).await;
            }
        });
        assert_stats_plan_failure(&f, code, message).await;
        tokio::time::timeout(Duration::from_secs(5), peer).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn postgres_query_progress_withholds_the_unstructured_parser_note_from_stats() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_live_sessions("postgres-progress", culprit_portable_roster::engine_ids::POSTGRES, |_| {
        format!("postgres://fixture@127.0.0.1:{port}/db?sslmode=disable")
    });
    let peer = tokio::spawn(async move {
        // Live session resolution on Stats, then native observation, login privilege check, and read-only plan.
        use PostgresRead::{Explain, Observation, PrivilegeCheck};
        for expected in [Observation, Observation, PrivilegeCheck, Explain] {
            postgres_plan_read(&listener, expected).await;
        }
    });
    f.ws.set_agent_access("native-demo", AgentAccess::Stats).unwrap();
    let s = server(&f, Options::default());
    let (failed, body) = call(&s, "query_progress", json!({"connection":"native-demo","session":"42"})).await;
    assert!(!failed, "{body}");
    assert!(!body.to_string().contains("marker-plan"), "{body}");
    // Our own sentence stays, and the parser's words in it don't.
    assert!(body["note"].as_str().unwrap().ends_with("Its plan couldn't be shown: [redacted]"), "{body}");
    assert!(body["plan"].is_null(), "{body}");
    tokio::time::timeout(Duration::from_secs(5), peer).await.unwrap().unwrap();
}

const MALFORMED_PLAN_XML: &str = "<ShowPlanXML>\n<marker-plan value='marker-plan'></wrong></ShowPlanXML>";

#[tokio::test]
async fn sql_server_stored_plan_errors_are_safe_with_stats_access() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_native_source("mssql-plan", culprit_portable_roster::engine_ids::MSSQL, |_| {
        format!("Server=127.0.0.1,{port};Database=fixture;User ID=fixture;Encrypt=false")
    });
    let peer = tokio::spawn(async move {
        use tds_plan::{Cell::*, row, rpc, session};
        let at = "2026-10-11T12:05:01Z";
        for _ in 0..2 {
            let mut socket = session(&listener).await;
            rpc(&mut socket, "DATALENGTH(p.query_plan) AS source_bytes").await;
            let bytes = (MALFORMED_PLAN_XML.encode_utf16().count() * 2) as i64;
            row(&mut socket, &[("id", Int(9)), ("source_bytes", Int(bytes))]).await;
            rpc(&mut socket, "p.engine_version, p.compatibility_level").await;
            row(
                &mut socket,
                &[
                    ("id", Int(9)),
                    ("source_bytes", Int(bytes)),
                    ("query_id", Int(7)),
                    ("definition_plan_id", Int(9)),
                    ("context_settings_id", Int(1)),
                    ("object_id", Int(0)),
                    ("query_hash", Text("0x0123456789ABCDEF")),
                    ("plan_hash", Text("0xFEDCBA9876543210")),
                    ("query_initial_compile_at", Text(at)),
                    ("plan_initial_compile_at", Text(at)),
                    ("encrypted", Int(0)),
                    ("restricted", Int(0)),
                    ("payload", Text(MALFORMED_PLAN_XML)),
                ],
            )
            .await;
        }
    });
    f.ws.set_agent_access("native-demo", AgentAccess::Stats).unwrap();
    let s = server(&f, Options::default());
    for tool in ["query_plan", "plan_insights"] {
        let (failed, body) = call(&s, tool, json!({"connection":"native-demo","query_id":"7","plan_id":"9"})).await;
        assert_parse_failure(failed, &body, "invalid_input", SHOWPLAN_PARSE_ERROR, tool);
    }
    tokio::time::timeout(Duration::from_secs(5), peer).await.unwrap().unwrap();
}

#[tokio::test]
async fn sql_server_native_deadlock_read_keeps_malformed_documents_out_of_the_stats_report() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_native_source("mssql-deadlock", culprit_portable_roster::engine_ids::MSSQL, |_| {
        format!("Server=127.0.0.1,{port};Database=fixture;User ID=fixture;Encrypt=false")
    });
    let peer = tokio::spawn(async move {
        use tds_plan::{Cell::*, row, rpc, session};
        let mut socket = session(&listener).await;
        let at = "2026-10-11T12:10:00Z";
        let path = "/var/opt/mssql/log/system_health.xel";
        rpc(&mut socket, "AS edition,DB_NAME() AS db").await;
        row(&mut socket, &[("edition", Int(3)), ("db", Text("fixture")), ("observed_at", Text(at))]).await;
        rpc(&mut socket, "sys.server_event_session_fields").await;
        row(
            &mut socket,
            &[
                ("observed_at", Text(at)),
                ("event_session_id", Int(1)),
                ("max_dispatch_latency", Int(120_000)),
                ("target_id", Int(1)),
                ("target_package", Text("package0")),
                ("file_path_type", Text("nvarchar")),
                ("file_path_bytes", Int(82)),
                ("file_path", Text(path)),
                ("max_file_size_mb", Int(5)),
                ("max_rollover_files", Int(4)),
            ],
        )
        .await;
        let file = "/var/opt/mssql/log/system_health_0_132223320000000000.xel";
        rpc(&mut socket, "AS written_later").await;
        row(&mut socket, &[("path", Text(file)), ("bytes", Int(1024 * 1024)), ("written_later", Int(0))]).await;
        rpc(&mut socket, "object_name=N'xml_deadlock_report'").await;
        row(
            &mut socket,
            &[
                ("number", Int(1)),
                ("file_name", Text(file)),
                ("file_offset", Int(98_304)),
                ("timestamp_utc", Text("2026-10-11T12:05:01Z")),
                ("is_cut", Int(0)),
                ("event_xml", Text(MALFORMED_DEADLOCK)),
            ],
        )
        .await;
    });
    f.ws.set_agent_access("native-demo", AgentAccess::Stats).unwrap();
    let (failed, body) = call(&server(&f, Options::default()), "deadlocks", json!({"connection":"native-demo"})).await;
    assert!(!failed, "{body}");
    assert!(!body.to_string().contains("marker-plan"), "{body}");
    assert!(body["deadlocks"].as_array().unwrap().is_empty(), "{body}");
    assert!(body["note"].as_str().unwrap().contains("couldn't read SQL Server's system_health event files"), "{body}");
    tokio::time::timeout(Duration::from_secs(5), peer).await.unwrap().unwrap();
}

#[tokio::test]
async fn sql_server_last_actual_plan_errors_are_safe_with_stats_access() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_native_source("mssql-actual-plan", culprit_portable_roster::engine_ids::MSSQL, |_| {
        format!("Server=127.0.0.1,{port};Database=fixture;User ID=fixture;Encrypt=false")
    });
    let peer = tokio::spawn(async move {
        use tds_plan::{Cell::*, row, rpc, session};
        let mut socket = session(&listener).await;
        let at = "2020-01-01T06:00:00Z";
        let authority = [
            ("edition", Int(5)),
            ("major", Int(16)),
            ("server_version", Text("16.0.1234.5")),
            ("compatibility_level", Int(150)),
            ("reader_login", Text("fixture")),
            ("reader_user", Text("fixture")),
            ("database_wide", Int(1)),
            ("database_name", Text("fixture")),
            ("incarnation", Text("logical-guid")),
            ("physical_incarnation", Text("physical-guid")),
            ("replica_id", Text("91487244-730d-4b83-8e49-d482241c7288")),
            ("database_edition", Text("Hyperscale")),
            ("updateability", Text("READ_WRITE")),
            ("observed_at", Text(at)),
            ("native_observed_at", Text("2020-01-01T08:00:00")),
            ("session_id", Null),
            ("selected_database_id", Int(7)),
            ("catalog_database_id", Int(7)),
            ("catalog_database_name", Text("fixture")),
            ("database_created_without_offset", Text("2019-01-01T04:00:00.3066667")),
            ("database_file_guid", Text("native-file-guid")),
            ("database_file_create_lsn", Text("0")),
            ("database_guid", Null),
            ("recovery_fork_guid", Null),
            ("local_process_id", Int(11)),
            ("local_started_ticks", Int(100)),
            ("local_now_ticks", Int(1000)),
            ("local_started_without_offset", Text("2020-01-01T04:00:00")),
            ("local_epoch_visible", Int(1)),
        ];
        rpc(&mut socket, "AS server_name").await;
        row(&mut socket, &[("edition", Int(5)), ("major", Text("16")), ("observed_at", Text(at))]).await;
        rpc(&mut socket, "AS selected_database_id").await;
        row(&mut socket, &authority).await;
        rpc(&mut socket, "AS last_actual").await;
        row(
            &mut socket,
            &[("metadata_visibility", Int(1)), ("last_actual", Int(1)), ("live_xml", Int(1)), ("profiles", Int(1))],
        )
        .await;
        rpc(&mut socket, "LAST_QUERY_PLAN_STATS").await;
        row(&mut socket, &[("value", Int(1))]).await;
        rpc(&mut socket, "dm_exec_query_plan_stats").await;
        row(
            &mut socket,
            &[
                ("plan_handle", Text("0x0102")),
                ("sql_handle", Text("0x0304")),
                ("statement_start_offset", Int(0)),
                ("statement_end_offset", Int(-1)),
                ("creation_time", Text("2020-01-01T10:00:00.003")),
                ("plan_generation_num", Int(1)),
                ("database_id", Int(7)),
                ("query_hash", Text("0x0123456789ABCDEF")),
                ("execution_count", Int(2)),
                ("source_text_bytes", Int(16)),
                ("text_complete", Int(1)),
                ("text_prefix", Text("SELECT 1")),
                ("engine_internal", Int(0)),
                ("cloud_internal", Int(0)),
                ("plan_bytes", Int((MALFORMED_PLAN_XML.encode_utf16().count() * 2) as i64)),
                ("query_plan", Text(MALFORMED_PLAN_XML)),
                ("encrypted", Int(0)),
                ("module_database_id", Null),
                ("module_object_id", Null),
                ("module_number", Null),
                ("last_start_without_offset", Text("2020-01-01T08:00:00.003")),
                ("last_start_at", Text("2020-01-01T06:00:00Z")),
                ("query_store_query_id", Int(7)),
                ("query_store_definition_plan_id", Int(9)),
                ("query_store_context_settings_id", Int(1)),
                ("query_store_object_id", Int(0)),
                ("query_store_query_hash", Text("0x0123456789ABCDEF")),
                ("query_store_plan_hash", Text("0xFEDCBA9876543210")),
                ("query_store_query_initial_compile_at", Text(at)),
                ("query_store_plan_initial_compile_at", Text(at)),
            ],
        )
        .await;
        rpc(&mut socket, "sys.dm_exec_plan_attributes(selected.plan_handle)").await;
        row(&mut socket, &[("plan_handle", Text("0x0102")), ("sql_handle", Text("0x0304"))]).await;
        rpc(&mut socket, "AS selected_database_id").await;
        row(&mut socket, &authority).await;
    });
    f.ws.set_agent_access("native-demo", AgentAccess::Stats).unwrap();
    let (failed, body) = call(
        &server(&f, Options::default()),
        "last_actual_plan",
        json!({"connection":"native-demo","query_id":"7","plan_id":"9"}),
    )
    .await;
    assert_parse_failure(failed, &body, "invalid_input", SHOWPLAN_PARSE_ERROR, "last_actual_plan");
    tokio::time::timeout(Duration::from_secs(5), peer).await.unwrap().unwrap();
}

mod tds_plan {
    use super::*;

    pub(super) enum Cell<'a> {
        Int(i64),
        Null,
        Text(&'a str),
    }

    pub(super) async fn session(listener: &TcpListener) -> TcpStream {
        let mut socket = tds::login(listener).await;
        tds::reply(&mut socket, &tds::DONE).await;
        assert!(tds::batch(&mut socket).await.contains("SET LOCK_TIMEOUT"));
        tds::reply(&mut socket, &tds::DONE).await;
        socket
    }

    pub(super) async fn rpc(socket: &mut TcpStream, sql_fragment: &str) {
        let source = tds::packet(socket, 0x03).await;
        let expected = utf16(sql_fragment);
        assert!(
            source.windows(expected.len()).any(|window| window == expected),
            "missing {sql_fragment} in the native read"
        );
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    pub(super) async fn row(socket: &mut TcpStream, fields: &[(&str, Cell<'_>)]) {
        let mut tokens = vec![0x81]; // COLMETADATA.
        tokens.extend(u16::try_from(fields.len()).unwrap().to_le_bytes());
        for (name, value) in fields {
            tokens.extend([0; 6]); // User type and flags.
            match value {
                Cell::Int(_) => tokens.push(0x7f),                                 // BIGINT.
                Cell::Null => tokens.extend([0x26, 8]),                            // Nullable BIGINT.
                Cell::Text(_) => tokens.extend([0xe7, 0x00, 0x10, 0, 0, 0, 0, 0]), // NVARCHAR and collation.
            }
            tokens.push(u8::try_from(name.encode_utf16().count()).unwrap());
            tokens.extend(utf16(name));
        }
        tokens.push(0xd1); // ROW.
        for (_, value) in fields {
            match value {
                Cell::Int(value) => tokens.extend(value.to_le_bytes()),
                Cell::Null => tokens.push(0),
                Cell::Text(value) => {
                    let bytes = utf16(value);
                    tokens.extend(u16::try_from(bytes.len()).unwrap().to_le_bytes());
                    tokens.extend(bytes);
                }
            }
        }
        tokens.extend(tds::DONE);
        tds::reply(socket, &tokens).await;
    }
}

#[tokio::test]
async fn mysql_plan_parse_error_is_safe_with_stats_access() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_native_source("mysql-plan", culprit_portable_roster::engine_ids::MYSQL, |_| {
        format!("mysql://fixture@127.0.0.1:{port}/db?sslmode=disabled")
    });
    let peer = tokio::spawn(async move {
        for _ in 0..4 {
            mysql_wire::serve(&listener, Some(MALFORMED_PLAN_JSON)).await;
        }
    });
    assert_stats_plan_read(&f, MYSQL_PARSE_ERROR).await;
    // A saved statement must have a genuine MySQL owner throughout the report,
    // including its recommendations and any sibling native plans.
    let mut snapshot: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    snapshot.connection = "native-demo".into();
    snapshot.identity = None;
    let workload = snapshot.workload.as_mut().unwrap();
    workload.kind = Some(culprit_model::WorkloadKind::QueryLog);
    let query = &mut workload.queries[0];
    query.text = "SELECT 1".into();
    query.plan = None;
    query.plan_id = None;
    query.plan_history = None;
    query.plans.clear();
    let id = query.id.clone();
    let owner = f.ws.roster().require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let saved = culprit_core::analysis::analyze_admitted(snapshot, &[], f.ws.roster(), owner).unwrap();
    reports::save_for_connection(&f.ws, "native-demo", &saved).unwrap();
    let s = server(&f, Options::default());
    for tool in ["query_plan", "plan_insights"] {
        let (failed, body) = call(&s, tool, json!({"connection":"native-demo","query_id":id})).await;
        assert_parse_error(failed, &body, MYSQL_PARSE_ERROR, tool);
    }
    tokio::time::timeout(Duration::from_secs(5), peer).await.unwrap().unwrap();
}

#[tokio::test]
async fn mysql_query_progress_withholds_the_unstructured_parser_note_from_stats() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = fixture_with_live_sessions("mysql-progress", culprit_portable_roster::engine_ids::MYSQL, |_| {
        format!("mysql://fixture@127.0.0.1:{port}/db?sslmode=disabled")
    });
    let peer = tokio::spawn(mysql_progress_peer::serve(listener));
    f.ws.set_agent_access("native-demo", AgentAccess::Stats).unwrap();
    let s = server(&f, Options::default());
    let (failed, body) = call(&s, "query_progress", json!({"connection":"native-demo","session":"7"})).await;
    assert!(!failed, "{body}");
    assert!(!body.to_string().contains("marker-plan"), "{body}");
    // Our own sentence stays, and the parser's words in it don't.
    assert!(body["note"].as_str().unwrap().ends_with("Its plan couldn't be shown: [redacted]"), "{body}");
    assert!(body["plan"].is_null(), "{body}");
    tokio::time::timeout(Duration::from_secs(5), peer).await.unwrap().unwrap();
}

mod mysql_progress_peer {
    use super::*;
    use mysql_wire::{EOF, OK, SERVER_VERSION, column_definition, login, packet, reply, result};

    pub(super) async fn serve(listener: TcpListener) {
        // The first connection serves the live read that looks for the session, the second the progress itself.
        let listener = std::sync::Arc::new(listener);
        serve_one(listener.clone(), false).await;
        serve_one(listener, true).await;
    }

    async fn serve_one(listener: std::sync::Arc<TcpListener>, expect_plan: bool) {
        let (mut socket, _) = listener.accept().await.unwrap();
        login(&mut socket).await;
        let control = mysql_wire::control(&listener).await;
        let mut prepared = std::collections::BTreeMap::new();
        let mut next = 1u32;
        let mut sent = false;
        while let Ok((sequence, payload)) = packet(&mut socket).await {
            assert_eq!(sequence, 0);
            let (&command, args) = payload.split_first().unwrap();
            match command {
                1 => break,
                3 => {
                    let sql = std::str::from_utf8(args).unwrap();
                    query(&mut socket, sql, false).await;
                    sent |= sql.contains("EXPLAIN FORMAT=JSON FOR CONNECTION 7");
                }
                0x16 => {
                    let sql = std::str::from_utf8(args).unwrap();
                    assert!(
                        !sql.contains("FOR CONNECTION"),
                        "MySQL can't prepare a question about another session: {sql}"
                    );
                    prepare(&mut socket, next, sql.bytes().filter(|byte| *byte == b'?').count()).await;
                    prepared.insert(next, sql.to_owned());
                    next += 1;
                }
                0x17 => {
                    let id = u32::from_le_bytes(args[..4].try_into().unwrap());
                    let sql = &prepared[&id];
                    query(&mut socket, sql, true).await;
                }
                0x19 => (),
                _ => panic!("unexpected MySQL command {command:#x}"),
            }
        }
        assert_eq!(sent, expect_plan, "the real observation must request the native plan");
        control.await.unwrap();
    }

    async fn prepare(socket: &mut TcpStream, id: u32, params: usize) {
        let mut accepted = vec![0];
        accepted.extend(id.to_le_bytes());
        accepted.extend(0u16.to_le_bytes());
        accepted.extend(u16::try_from(params).unwrap().to_le_bytes());
        accepted.extend([0; 3]);
        reply(socket, 1, &accepted).await;
        if params != 0 {
            for index in 0..params {
                reply(socket, u8::try_from(index + 2).unwrap(), &column_definition("?")).await;
            }
            reply(socket, u8::try_from(params + 2).unwrap(), EOF).await;
        }
    }

    async fn query(socket: &mut TcpStream, sql: &str, binary: bool) {
        let fields: &[(&str, Option<&str>)] = if sql.contains("AS database_name") {
            &[
                ("database_name", Some("db")),
                ("names_case", Some("0")),
                ("folded_name", Some("db")),
                ("server_id", Some("1")),
                ("server_name", Some("fixture")),
                ("connection_id", Some("1")),
                ("version", Some(SERVER_VERSION)),
                ("login", Some("fixture@localhost")),
                ("performance_schema", Some("1")),
                ("read_only", Some("0")),
                ("innodb_read_only", Some("0")),
                ("observed_at", Some("2020-01-01T06:00:00Z")),
            ]
        } else if sql.contains("SELECT VERSION()") {
            &[("version", Some(SERVER_VERSION))]
        } else if sql.contains("AS server_uuid") {
            &[("server_uuid", Some("f54a461c-0001-4000-8000-000000000001"))]
        } else if sql.contains("AS observed_second") {
            &[("observed_second", Some("1577858400")), ("uptime", Some("100"))]
        } else if sql.contains("performance_schema.setup_consumers") {
            result(
                socket,
                &["name", "enabled"],
                &[
                    &[Some("global_instrumentation"), Some("YES")],
                    &[Some("thread_instrumentation"), Some("YES")],
                    &[Some("events_statements_current"), Some("YES")],
                    &[Some("events_stages_current"), Some("NO")],
                ],
                binary,
            )
            .await;
            return;
        } else if sql.contains("AS now") {
            &[("now", Some("2020-01-01T06:00:00Z"))]
        } else if sql.contains("information_schema.PROCESSLIST") {
            &[
                ("id", Some("7")),
                ("user_name", Some("fixture")),
                ("host", Some("client")),
                ("db", Some("db")),
                ("command", Some("Query")),
                ("seconds", Some("0")),
                ("state", Some("executing")),
                ("info", Some("SELECT 1")),
                ("ms", None),
                ("progress", None),
                ("stage", None),
                ("max_stage", None),
                ("trx_ms", None),
                ("thread_id", Some("107")),
                ("statement_thread_id", Some("107")),
                ("thread_type", Some("FOREGROUND")),
                ("thread_name", Some("thread/sql/one_connection")),
                ("instrumented", Some("YES")),
                ("event_id", Some("3")),
                ("timer_start", Some("4")),
                ("elapsed_ps", Some("10000000000")),
                ("end_event_id", None),
                ("request_db", Some("db")),
                ("query_hash", Some("native-digest")),
                ("statement_event", Some("statement/sql/select")),
                ("observed_at", Some("2020-01-01T06:00:00.000000Z")),
            ]
        } else if sql.contains("trx_state='LOCK WAIT'")
            || sql.contains("data_lock_waits")
            || sql.contains("metadata_locks")
            || sql.contains("setup_instruments")
            || sql.contains("events_statements_history")
            || sql.contains("INNODB_LOCK_WAITS")
            || sql.contains("PROCESSLIST_COMMAND = 'Sleep'")
        {
            result(socket, &["id"], &[], binary).await;
            return;
        } else if sql.contains("events_statements_current") {
            &[
                ("id", Some("7")),
                ("thread_id", Some("107")),
                ("statement_thread_id", Some("107")),
                ("thread_type", Some("FOREGROUND")),
                ("thread_name", Some("thread/sql/one_connection")),
                ("db", Some("db")),
                ("user_name", Some("fixture")),
                ("host", Some("client")),
                ("command", Some("Query")),
                ("state", Some("executing")),
                ("seconds", Some("0")),
                ("instrumented", Some("YES")),
                ("event_id", Some("3")),
                ("timer_start", Some("4")),
                ("end_event_id", None),
                ("request_db", Some("db")),
                ("query_hash", Some("native-digest")),
                ("statement_event", Some("statement/sql/select")),
                ("observed_at", Some("2020-01-01T06:00:00Z")),
                ("sql_text", Some("SELECT 1")),
                ("sql_text_bytes", Some("8")),
                ("elapsed_ps", Some("10000000000")),
                ("rows_examined", Some("1")),
                ("rows_sent", Some("0")),
                ("created_tmp_tables", Some("0")),
                ("created_tmp_disk_tables", Some("0")),
                ("sort_merge_passes", None),
            ]
        } else if sql.contains("EXPLAIN FORMAT=JSON FOR CONNECTION 7") {
            &[("EXPLAIN", Some(MALFORMED_PLAN_JSON))]
        } else {
            assert!(
                sql.contains("SET SESSION") || sql.contains("@@") || sql.starts_with("USE "),
                "unexpected MySQL read: {sql}"
            );
            reply(socket, 1, OK).await;
            return;
        };
        let (columns, values): (Vec<_>, Vec<_>) = fields.iter().copied().unzip();
        result(socket, &columns, &[&values], binary).await;
    }
}

const POSTGRES_PARSE_ERROR: &str =
    "PostgreSQL returned a plan Culprit cannot read: invalid syntax at line 2, column 30";
const MYSQL_PARSE_ERROR: &str = "The server returned a plan Culprit cannot read: invalid syntax at line 2, column 30";
const SHOWPLAN_PARSE_ERROR: &str = "Could not read the SQL Server plan XML: mismatched XML tags at line 2, column 34";
const MALFORMED_DEADLOCK: &str = "<deadlock>\n<marker-plan value='marker-plan'></wrong></deadlock>";

#[tokio::test]
async fn malformed_saved_plan_keeps_its_value_out_of_the_stats_response_and_audit_row() {
    let f = fixture("saved-plan-shape");
    f.ws.set_agent_access("replay-demo", AgentAccess::Stats).unwrap();
    let dir = f.ws.reports().directory("replay-demo").unwrap();
    let id = reports::latest_summary(&dir, None).unwrap().unwrap().id;
    let path = dir.join(format!("{id}.json"));
    let mut stored: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    stored.as_object_mut().unwrap().remove("_culprit_store");
    stored.as_object_mut().unwrap().remove("evidence");
    let query = stored["snapshot"]["workload"]["queries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|query| query["plan"]["root"]["id"].is_number())
        .unwrap();
    let query_id = query["id"].as_str().unwrap().to_owned();
    query["plan"]["root"]["id"] = json!("marker-plan");
    let bytes = serde_json::to_vec(&stored).unwrap();
    assert!(serde_json::from_slice::<Report>(&bytes).unwrap_err().to_string().contains("marker-plan"));
    std::fs::write(&path, bytes).unwrap();

    let s = server(&f, Options::default());
    let expected = format!("{} is not a Culprit report: invalid data", path.display());
    assert_eq!(reports::load(&path).unwrap_err().message, expected);
    let filename = format!("{id}.json");
    for tool in ["query_plan", "plan_insights"] {
        let (failed, body) = call(&s, tool, json!({"connection":"replay-demo","query_id":query_id})).await;
        assert!(failed, "{tool}: {body}");
        assert!(!body.to_string().contains("marker-plan"), "{tool}: {body}");
        assert_eq!(body["error"]["code"], "invalid_input", "{body}");
        assert_eq!(body["error"]["message"], "This file is invalid or too large.", "{body}");
        assert_eq!(body["error"]["class"], "io.corrupt", "{body}");
        assert!(body["error"]["hint"].is_null(), "{body}");
        assert!(!body.to_string().contains(&filename), "{tool}: {body}");
    }
    let rows = f.ws.audit_log(20).unwrap();
    for tool in ["query_plan", "plan_insights"] {
        let entry = rows.iter().find(|entry| entry.tool == tool).expect("a failed saved-plan read is audited");
        let serialized = serde_json::to_string(entry).unwrap();
        assert!(!serialized.contains("marker-plan"), "{entry:?}");
        assert!(!serialized.contains(&filename), "audit row leaked the report filename: {entry:?}");
        assert!(!serialized.contains(&path.display().to_string()), "audit row leaked filesystem path: {entry:?}");
        assert!(
            entry.message.as_deref().is_some_and(|m| m == "invalid_input" || m.starts_with("invalid_input: ")),
            "audit row must record typed error code (and optional catalog key only): {entry:?}"
        );
    }
}

// The built-in file reader deliberately absorbs this failure into its unavailable note.
// Exercise the same parser across MCP's error boundary using a reader that returns the failure.
struct DeadlockDocument;

#[async_trait]
impl culprit_workspace::ScanSource for DeadlockDocument {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::MSSQL)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        unreachable!("the fixture only reads a deadlock document")
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        unreachable!("the fixture only reads a deadlock document")
    }
}

#[async_trait]
impl ProviderReads for DeadlockDocument {
    async fn deadlocks_in(
        &self,
        since_hours: f64,
        _engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<culprit_model::deadlock::DeadlockReport> {
        Ok(culprit_model::deadlock::DeadlockReport {
            since_hours,
            deadlocks: culprit_mssql_portable::plan::deadlocks::parse_deadlock_xml(MALFORMED_DEADLOCK, "fixture")?,
            ..Default::default()
        })
    }
}

#[async_trait]
impl culprit_workspace::QuerySession for DeadlockDocument {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        unreachable!("the fixture only reads a deadlock document")
    }
    async fn live(&self) -> Result<LiveState> {
        unreachable!("the fixture only reads a deadlock document")
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        unreachable!("the fixture only reads a deadlock document")
    }
}

impl Provider for DeadlockDocument {}

#[tokio::test]
async fn deadlock_parser_failure_is_safe_in_the_stats_response() {
    let f = fixture_with_factory("deadlock-parser", Some(Arc::new(|_, _| Ok(Box::new(DeadlockDocument)))));
    f.ws.set_agent_access("replay-demo", AgentAccess::Stats).unwrap();
    let (failed, body) = call(&server(&f, Options::default()), "deadlocks", json!({"connection":"replay-demo"})).await;
    assert!(failed, "{body}");
    assert!(!body.to_string().contains("marker-plan"), "{body}");
    assert_eq!(
        body["error"],
        json!({
            "code":"invalid_input",
            "message":"This isn't a deadlock graph Culprit can read: mismatched XML tags at line 2, column 34",
            "hint":null
        })
    );
}
