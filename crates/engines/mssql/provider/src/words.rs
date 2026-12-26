//! What the SQL Server provider says to a person, word for word: connection and permission errors with their hints,
//! the notes and locked-capability reasons a scan records, signal labels, and the names of what it measures. These
//! pin the English as the catalog speaks it.

use std::collections::HashMap;

use culprit_model::{AuthKind, Coverage, Error, resources::Signal};
use culprit_protocol::connection::ConnectionSpec;

use crate::probe::{Probe, QueryStoreProbe, QueryStoreState};

fn said(error: &Error) -> String {
    match &error.hint {
        Some(hint) => format!("{} | {hint}", error.message),
        None => error.message.clone(),
    }
}

fn signals(signals: &[Signal]) -> String {
    signals
        .iter()
        .cloned()
        .map(|mut signal| {
            signal.render_messages();
            format!("{}: {}", signal.label, signal.healthy.as_deref().unwrap_or("-"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn spec() -> ConnectionSpec {
    ConnectionSpec {
        host: "db.example.com".into(),
        user: Some("reader".into()),
        password: Some("secret".into()),
        ..Default::default()
    }
}

#[test]
fn connection_errors() {
    let refused = |s: &ConnectionSpec| said(&crate::conn::build_config(s).unwrap_err());
    assert_eq!(refused(&ConnectionSpec { host: " ".into(), ..spec() }), "A SQL Server host is required");
    assert_eq!(
        refused(&ConnectionSpec { user: None, ..spec() }),
        "SQL Server password authentication needs a user name"
    );
    let entra = ConnectionSpec { auth: AuthKind::ENTRA, ..spec() };
    assert_eq!(refused(&entra), "Microsoft Entra ID tokens are only sent to Azure SQL hosts");
    let azure = ConnectionSpec { host: "shop.database.windows.net".into(), ..entra };
    assert_eq!(refused(&azure), "No Microsoft Entra ID token is available | Sign in with `az login`, then try again.");
    let mut trusting = ConnectionSpec { token: Some("t".into()), ..azure };
    trusting.options.insert("trustServerCertificate".into(), "true".into());
    assert_eq!(
        refused(&trusting),
        "Microsoft Entra ID authentication needs a verified server certificate | Remove \
         TrustServerCertificate=true: the token would otherwise be readable by anyone in the middle"
    );
    assert_eq!(
        refused(&ConnectionSpec { auth: AuthKind::AWS_IAM, ..spec() }),
        "Amazon RDS for SQL Server does not support IAM database authentication | Use password authentication for \
         this connection"
    );
    assert_eq!(
        refused(&ConnectionSpec { auth: AuthKind::NONE, ..spec() }),
        "SQL Server needs either password or Microsoft Entra ID authentication"
    );
    assert_eq!(
        said(&crate::conn::redirect_refused()),
        "Refusing a redirect from an Azure SQL gateway to a host outside Azure SQL"
    );
    assert_eq!(
        said(&crate::conn::redirect_requires_readonly()),
        "Refusing a SQL Server redirect because this connection did not request read-only intent"
    );
    assert_eq!(said(&crate::conn::redirect_invalid_port()), "Refusing a SQL Server redirect with an invalid port");
    assert_eq!(
        said(&crate::conn::redirect_invalid_target()),
        "Refusing a SQL Server redirect to an invalid target host"
    );
    assert_eq!(said(&crate::conn::redirected_twice()), "SQL Server redirected twice");
}

#[test]
fn driver_and_server_errors() {
    use tiberius::error::Error as T;
    let mapped = |e: T| said(&crate::conn::map_error(e));
    assert_eq!(
        mapped(T::Io { kind: std::io::ErrorKind::TimedOut, message: "timed out".into() }),
        "SQL Server did not respond in time | Check the host, port and \
         firewall, or whether the server is under heavy load."
    );
    assert_eq!(
        mapped(T::Io { kind: std::io::ErrorKind::ConnectionRefused, message: "connection refused".into() }),
        "Could not reach SQL Server | Check the host and port, and that the server accepts TCP \
         connections from this machine."
    );
    assert_eq!(
        mapped(T::Tls("unknown issuer".into())),
        "TLS handshake failed | If this is a development server with a self-signed certificate, set \
         TrustServerCertificate=true."
    );
    assert_eq!(mapped(T::Routing { host: "worker.example".into(), port: 11000 }), "SQL Server redirected twice");
    let server = |code: u32, message: &str| said(&crate::conn::server_error(code, message.into()));
    assert_eq!(
        server(18456, "Login failed for user 'reader'."),
        "Database operation failed: Permission denied (code 18456) | Check the user name and password, and that SQL authentication is enabled \
         on the server."
    );
    assert_eq!(
        server(18456, "Login failed for user '<token-identified principal>'."),
        "Database operation failed: Permission denied (code 18456) | This Microsoft Entra identity has no user in the \
         database. Ask an admin to run CREATE USER [you@company.com] FROM EXTERNAL PROVIDER;"
    );
    assert_eq!(
        server(4060, "Cannot open database"),
        "Database operation failed: Other failure (code 4060) | Check the database name and that this login has a user in it."
    );
    assert_eq!(
        server(40615, "Cannot open server"),
        "Database operation failed: Permission denied (code 40615) | Your IP address is not allowed by the server firewall. Add it under the server's \
         networking settings."
    );
    assert_eq!(
        server(40613, "Database is not currently available"),
        "Database operation failed: Unavailable (code 40613) | The database is temporarily unavailable or throttled. Try again in a \
         few seconds."
    );
    assert_eq!(
        server(1222, "Lock request time out period exceeded."),
        "Database operation failed: Timed out (code 1222) | Another session has locked something that this statement \
         needs, for example to change a table or a procedure. Culprit waits only a short time for a lock. Try again later."
    );
    assert_eq!(
        server(300, "VIEW SERVER STATE permission was denied"),
        "Database operation failed: Permission denied (code 300) | Grant the monitoring permission: GRANT VIEW DATABASE STATE TO \
         [<user>]; on Azure SQL Database, or GRANT VIEW SERVER STATE TO [<login>]; on SQL Server."
    );
    assert_eq!(
        server(15151, "The object does not exist or you do not have permission."),
        "Database operation failed: Other failure (code 15151) | Check the referenced object's name and database."
    );
    assert_eq!(server(208, "Invalid object name 'x'."), "Database operation failed: Object missing (code 208)");
}

#[test]
fn statement_and_plan_errors() {
    use crate::statement::*;
    assert_eq!(
        said(&crate::conn::server_error(137, "Must declare the scalar variable \"@P1\".".into())),
        "Database operation failed: Other failure (code 137)"
    );
    assert_eq!(
        said(&crate::conn::server_error(102, "This syntax is only allowed for parameterized queries.".into())),
        "Database operation failed: Syntax error (code 102)"
    );
    assert_eq!(
        said(&best_plan(&[]).unwrap_err()),
        "SQL Server returned no plan for this statement | It builds no plan for a statement that reads no table \
         (SELECT 1, a variable assignment) or only declares or sets something. Explain a query that reads a table."
    );
    assert_eq!(result_messages(0), vec!["The statement completed without returning rows.".to_string()]);
    assert!(result_messages(1).is_empty());
    assert_eq!(result_messages(3), vec!["The batch returned 3 result sets; showing the first.".to_string()]);
    assert_eq!(result_messages(1234), vec!["The batch returned 1234 result sets; showing the first.".to_string()]);
    assert_eq!(changed_committed(0), "0 rows changed, committed.");
    assert_eq!(changed_committed(1), "1 row changed, committed.");
    assert_eq!(changed_committed(12345), "12345 rows changed, committed.");
    assert_eq!(committed(), "Committed.");

    let plan_error = |xml: &str| {
        let error = culprit_mssql_knowledge::plan_capture::parse(xml).unwrap_err();
        assert_eq!(error.code, culprit_model::ErrorCode::InvalidInput, "{xml}");
        said(&error)
    };
    assert!(plan_error("not xml").starts_with("Could not read the SQL Server plan XML: "));
    assert!(
        said(&culprit_mssql_knowledge::plan_capture::statement_types("not xml").unwrap_err())
            .starts_with("Could not read the SQL Server plan XML: ")
    );
    assert_eq!(plan_error("<ShowPlanXML/>"), "The plan XML contains no statement with a query plan");
    assert_eq!(
        plan_error("<ShowPlanXML><StmtSimple><QueryPlan/></StmtSimple></ShowPlanXML>"),
        "The query plan has no operators"
    );
}

#[test]
fn actual_plans_progress_and_sessions() {
    use crate::actual::*;
    assert_eq!(
        said(&culprit_mssql_knowledge::query_store::identity::definition_id("not an id").unwrap_err()),
        "Query Store ids are numbers"
    );
    assert_eq!(
        said(&cache_unreadable()),
        "This login can't read the plan cache | Grant the monitoring permission: GRANT VIEW DATABASE STATE TO \
         [<user>]; on Azure SQL Database, or GRANT VIEW SERVER STATE TO [<login>]; on SQL Server."
    );
    assert_eq!(
        said(&needs_2019()),
        "Keeping the last actual plan needs SQL Server 2019 or newer | Measure the query instead: open it in the \
         editor with real values and use Analyze."
    );
    assert_eq!(
        said(&not_kept()),
        "SQL Server isn't keeping actual plans for this database | Turn on LAST_QUERY_PLAN_STATS (ALTER DATABASE \
         SCOPED CONFIGURATION SET LAST_QUERY_PLAN_STATS = ON;), let the query run once, then look again."
    );
    assert_eq!(
        said(&no_matching_plan()),
        "No matching retained actual plan is available for this query right now | The plan may have left the cache, or SQL Server may not expose a reliable link to this Query Store entry."
    );
    assert_eq!(
        culprit_mssql_knowledge::request_work::progress::CommandCompletion::basis("BACKUP DATABASE"),
        "SQL Server's own estimate for BACKUP DATABASE"
    );
    assert_eq!(
        no_profiling(),
        "Per-operator progress needs lightweight query profiling: on by default since SQL Server 2019 \
         (LIGHTWEIGHT_QUERY_PROFILING), trace flag 7412 on 2016 SP1 and 2017. Culprit shows the estimated plan and \
         how long the statement has been running."
    );
    use crate::live::*;
    assert_eq!(
        said(&cancel_unsupported()),
        "SQL Server can't stop another session's statement without ending the session | End the session instead; \
         its open transaction rolls back."
    );
    assert_eq!(said(&session_gone(51)), "Session 51 is gone");
    assert_eq!(said(&own_session(52)), "Session 52 is Culprit's own");
    assert_eq!(said(&system_session(5)), "Session 5 is a SQL Server system session");
    assert_eq!(
        said(&culprit_mssql_knowledge::resources::scan_pressure::sample::waits_unreadable(
            "GRANT VIEW SERVER STATE TO [reader];".into()
        )),
        "Sampling waits needs permission to read the server's wait statistics | GRANT VIEW SERVER STATE TO [reader];"
    );
}

fn probe() -> Probe {
    Probe {
        version: "16.0.4135.4".into(),
        capabilities: crate::probe::observed(3, Some(16), false),
        edition: "Standard Edition (64-bit)".into(),
        database: "shop".into(),
        data_bytes: None,
        can_view_database_state: Some(false),
        can_view_server_state: Some(false),
        can_showplan: Some(false),
        can_view_definition: Some(false),
        login: "reader".into(),
        user: "reader".into(),
        started_at: Ok(None),
        query_store: QueryStoreProbe::Present(QueryStoreState {
            actual: "READ_WRITE".into(),
            options: Default::default(),
        }),
    }
}

fn reasons(missing: &[culprit_model::MissingCapability]) -> String {
    missing
        .iter()
        .map(|m| {
            format!(
                "{:?}: {} | {}",
                m.capability,
                m.reason,
                m.present_fix(culprit_model::AdviceDisclosure::Granted, &culprit_mssql_portable::PROFILE)
                    .unwrap()
                    .as_deref()
                    .unwrap_or("-")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn what_a_login_can_read() {
    assert_eq!(
        Probe { capabilities: crate::probe::observed(3, Some(18), false), ..probe() }.product(),
        "SQL Server (version 18)"
    );
    let (_, missing) = crate::probe::expected_capabilities(&probe());
    assert_eq!(
        reasons(&missing),
        "IntervalHistory: Reading Query Store in full needs VIEW DATABASE PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
TableStats: Reading table statistics in full needs VIEW DATABASE PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
IndexUsage: Reading index usage counters in full needs VIEW SERVER PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
MissingIndexes: Reading missing-index requests in full needs VIEW SERVER PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
WaitStats: Reading wait statistics in full needs VIEW SERVER PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
Sessions: Reading the connected sessions and what they run in full needs VIEW SERVER PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
EstimatedPlans: This login cannot request estimated plans. | GRANT SHOWPLAN TO [reader];"
    );
    let off = Probe {
        query_store: QueryStoreProbe::Present(QueryStoreState {
            actual: "READ_ONLY_REQUESTED".into(),
            options: Default::default(),
        }),
        can_view_database_state: Some(true),
        can_view_server_state: Some(true),
        can_showplan: Some(true),
        can_view_definition: Some(true),
        ..probe()
    };
    assert_eq!(
        reasons(&crate::probe::expected_capabilities(&off).1),
        "IntervalHistory: Query Store reports the state “READ_ONLY_REQUESTED” on this database. | ALTER DATABASE CURRENT SET QUERY_STORE = \
         ON (OPERATION_MODE = READ_WRITE);"
    );
    let unknown = Probe {
        query_store: QueryStoreProbe::Failed(culprit_model::Error::new(
            culprit_model::ErrorCode::QueryFailed,
            culprit_model::message!("provider.mssql.capability.query_store_options"),
        )),
        can_view_database_state: Some(true),
        can_view_server_state: Some(true),
        can_showplan: Some(true),
        ..probe()
    };
    assert_eq!(
        reasons(&crate::probe::expected_capabilities(&unknown).1),
        "IntervalHistory: Query Store options could not be read. | -"
    );
}

#[test]
fn what_a_scan_notes() {
    use crate::collect::*;
    let account = |probe: &Probe| {
        let mut c = Coverage::default();
        query_store_account(&mut c, probe);
        let outcomes: Vec<String> =
            c.outcomes().into_iter().map(|o| o.reason.unwrap_or_default().to_string()).collect();
        let (_, missing, _) = c.finish();
        format!("{}\n{}", outcomes.join("\n"), reasons(&missing))
    };
    assert_eq!(
        account(&Probe {
            query_store: QueryStoreProbe::UnsupportedVersion,
            capabilities: crate::probe::observed(3, Some(12), false),
            ..probe()
        }),
        "Query Store requires SQL Server 2016 or later and a user database.
IntervalHistory: Query Store is not available here; it needs SQL Server 2016 or later and a user database. | -"
    );
    assert_eq!(
        account(&Probe {
            query_store: QueryStoreProbe::Present(QueryStoreState {
                actual: "OFF".into(),
                options: Default::default()
            }),
            ..probe()
        }),
        "Query Store is OFF on this database.
IntervalHistory: Query Store is off on this database, so workload history is limited to what is still in the plan cache. \
         | ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);"
    );
    assert_eq!(unparsed_plans(3).render(), "3 Query Store plans could not be parsed");
    assert_eq!(unparsed_plans(1).render(), "1 Query Store plan could not be parsed");
    let mut c = Coverage::default();
    server_state_unreadable(&mut c, &probe());
    let read = c.outcomes().len();
    let closed = c.on_platforms(&["SQL Server 2022+"]).closed();
    let words: Vec<_> = closed.iter().map(|closed| closed.message().render()).collect();
    assert_eq!(closed.iter().map(|closed| closed.sources.len()).sum::<usize>(), read);
    let [server, database] = &words[..] else { panic!("one sentence for each right: {words:?}") };
    assert!(server.starts_with("This login lacks VIEW SERVER PERFORMANCE STATE. Without it, these can't be read"));
    assert!(database.starts_with("This login lacks VIEW DATABASE PERFORMANCE STATE. Without it, these can't be read"));

    let mut c = Coverage::default();
    not_asked(&mut c, &probe(), &culprit_mssql_knowledge::sources::PLAN_CACHE);
    index_usage_unreadable(&mut c, &probe());
    server_state_unreadable(&mut c, &probe());
    let reason = "Reading plan cache statistics in full needs VIEW SERVER PERFORMANCE STATE (SQL Server 2022+)";
    assert!(c.outcomes()[0].reason_text().unwrap().starts_with(reason), "this part doesn't know its server");
    assert_eq!(
        reasons(&c.on_platforms(&["SQL Server 2022+"]).finish().1),
        "PlanCache: Reading plan cache statistics in full needs VIEW SERVER PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
IndexUsage: Reading index usage counters in full needs VIEW SERVER PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
MissingIndexes: Reading missing-index requests in full needs VIEW SERVER PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];
WaitStats: Reading wait statistics in full needs VIEW SERVER PERFORMANCE STATE, which this login lacks. | GRANT VIEW SERVER PERFORMANCE STATE TO [reader];"
    );
    assert_eq!(
        crate::workload::waits_grant(),
        "Grant VIEW DATABASE STATE (VIEW DATABASE PERFORMANCE STATE on SQL Server 2022+)."
    );
    assert_eq!(
        crate::workload::waits_not_captured(),
        "Query Store wait capture is disabled or could not be established; missing wait categories are unknown."
    );
}

#[test]
fn deadlock_sources() {
    use crate::deadlocks::*;
    use culprit_mssql_portable::plan::deadlocks::parse_deadlock_xml;
    assert_eq!(database_session(), "Database-scoped deadlock event session");
    assert_eq!(
        database_session_unreadable(&"Invalid object name").render(),
        "Culprit couldn't read the configured deadlock event session (Invalid object name). Check its setup or import a deadlock graph (.xdl)."
    );
    assert_eq!(system_health_files(), "system_health event files");
    assert_eq!(
        culprit_model::t!("provider.mssql.deadlocks.configured_file_recent"),
        "Read from configured system_health event files; the retained history may be incomplete."
    );
    assert_eq!(
        culprit_model::t!("provider.mssql.deadlocks.configured_file_unavailable"),
        "Culprit couldn't read the event file of SQL Server's system_health session. It needs one file that the session names by its file name alone or by its full path."
    );
    let unreadable = said(&parse_deadlock_xml("not xml", "pasted").unwrap_err());
    assert!(unreadable.starts_with("This isn't a deadlock graph Culprit can read: "), "{unreadable}");
    assert_eq!(
        said(&parse_deadlock_xml("<graph/>", "pasted").unwrap_err()),
        "No <deadlock> element found | Save the deadlock graph from SSMS or system_health as .xdl XML."
    );
}

#[test]
fn changes_and_spaces() {
    use culprit_mssql_knowledge::catalog::changes::CatalogChangeAction;
    let lines: Vec<String> = ["U", "V", "P", "FN", "TR"]
        .into_iter()
        .flat_map(|kind| {
            [CatalogChangeAction::Created, CatalogChangeAction::Changed].into_iter().flat_map(move |action| {
                [None, Some("sales.orders")]
                    .into_iter()
                    .map(move |parent| action.title(kind, "audit", "sales.audit", parent).render())
            })
        })
        .collect();
    assert_eq!(
        lines.join("\n"),
        "Table sales.audit was created
Table sales.audit was created
Table sales.audit was altered (its columns, constraints or indexes)
Table sales.audit was altered (its columns, constraints or indexes)
View sales.audit was created
View sales.audit was created
View sales.audit was altered
View sales.audit was altered
Procedure sales.audit was created
Procedure sales.audit was created
Procedure sales.audit was altered
Procedure sales.audit was altered
Function sales.audit was created
Function sales.audit was created
Function sales.audit was altered
Function sales.audit was altered
Trigger sales.audit was created
Trigger audit on sales.orders was created
Trigger sales.audit was altered
Trigger audit on sales.orders was altered"
    );
    use culprit_mssql_knowledge::resources::space::{SpaceAllocationKind, filegroup_name, log_name, tempdb_name};
    assert_eq!(log_name("shop"), "shop transaction log");
    assert_eq!(filegroup_name("shop", "PRIMARY"), "shop data filegroup PRIMARY");
    assert_eq!(tempdb_name(), "tempdb data files (whole instance)");
    assert_eq!(
        [SpaceAllocationKind::UserObjects, SpaceAllocationKind::InternalObjects, SpaceAllocationKind::VersionStore]
            .map(SpaceAllocationKind::label),
        ["User objects", "Internal objects", "Version store (tempdb)"]
    );
}

#[test]
fn server_signals() {
    use crate::pressure::*;
    let counters: HashMap<String, f64> = [
        ("Batch Requests/sec", 3_600_000.0),
        ("SQL Compilations/sec", 400_000.0),
        ("SQL Re-Compilations/sec", 40_000.0),
        ("Page life expectancy", 1200.0),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    assert_eq!(
        signals(&counter_signals(&counters, false, None)),
        "Plans compiled: The counter lifetime is unknown, so this ratio does not establish compilation pressure.
Plans recompiled: -
Page life expectancy: how long a page stays in memory once read: five minutes or more is healthy; under a minute means pages leave memory soon after they're read, often because of large scans"
    );
    let shared = "covers every database on the server behind this one (its elastic pool's, if it has one), so it isn't graded here";
    assert_eq!(
        signals(&counter_signals(&counters, true, Some(36_000.0))),
        format!(
            "Batch requests (whole server): {shared}
Plans compiled (whole server): {shared}
Plans recompiled (whole server): {shared}
Page life expectancy (whole server): {shared}"
        )
    );
    assert_eq!(
        signals(&resource_signals(&crate::resources::Summary {
            data_io_accounting: culprit_model::resources::DataIoAccounting::DataFiles,
            data_io: Some(40.0),
            data_io_peak: Some(86.43),
            memory: Some(70.0),
        })),
        "Data-file I/O: The native percentage covers reads and writes against data files relative to the data-I/O limit. Average use of this database's I/O limit; peak 86.4%. The individual resource samples establish whether pressure was sustained.
Memory in use: of its memory limit; a full cache is normal, so it isn't graded"
    );
    let totals: HashMap<String, (f64, f64, f64)> =
        [("THREADPOOL".to_string(), (5000.0, 100.0, 3.0)), ("RESOURCE_SEMAPHORE".to_string(), (2000.0, 50.0, 2.0))]
            .into_iter()
            .collect();
    let scheduling = "Scheduling share of recorded waits: Share of recorded waiting spent ready to run before being scheduled. This is not CPU utilization; the ratio alone does not establish CPU pressure.";
    assert_eq!(
        signals(&wait_total_signals(&totals, false)),
        format!(
            "{scheduling}
Recorded worker wait time (whole instance): -
Recorded memory-grant wait time (whole instance): -"
        )
    );
    assert_eq!(
        signals(&wait_total_signals(&totals, true)),
        format!(
            "{scheduling}
Recorded worker wait time: -
Recorded memory-grant wait time: -"
        )
    );
    assert_eq!(
        signals(&[
            pending_grants_signal(0.0),
            threadpool_now_signal(0.0),
            version_store_signal(1024.0),
            oldest_transaction_signal(30.0),
        ]),
        "Waiting for memory: 0 is healthy
Tasks in this database without a worker: One observation; sample again to establish whether the queue persists
Version store (tempdb): small, and shrinking when transactions end
Oldest open transaction: seconds or minutes, not hours"
    );
    let rates: HashMap<&str, f64> =
        [("Batch Requests/sec", 100.0), ("SQL Compilations/sec", 20.0), ("SQL Re-Compilations/sec", 2.0)]
            .into_iter()
            .collect();
    assert_eq!(
        signals(&sampled_signals(|name| rates.get(name).copied(), 10.0, 100.0, false)),
        format!(
            "Batch requests: -
Plans compiled (whole instance): -
Recompiles: -
{scheduling}"
        )
    );
    assert_eq!(signals(&sampled_signals(|name| rates.get(name).copied(), 10.0, 100.0, true)), scheduling);
    assert_eq!(
        sample_method("sys.dm_os_wait_stats", 15),
        "Difference of two readings of sys.dm_os_wait_stats 15 s apart"
    );
    assert!(sample_notes(true).is_empty());
    assert_eq!(
        sample_notes(false),
        vec![
            "These wait counters cover the whole SQL Server instance, including other databases; they do not \
             establish pressure in the selected database."
                .to_string()
        ]
    );
    use crate::signals::*;
    let context = "Only user queries retained by this database's Query Store; first compile 2026-10-01T00:00:00, most recent 2026-10-02T00:00:00. Counts cover those entries' history, not the selected runtime window. Compilation duration is elapsed time, not measured CPU usage.";
    assert_eq!(
        signals(&compile_signals(10.0, 50.0, "2026-10-01T00:00:00", "2026-10-02T00:00:00")),
        format!("Compiles recorded: {context}\nCompilation time: {context}")
    );
    assert_eq!(
        signals(&connection_reuse_signals(Some(1000.0), Some(9000.0), false)),
        "Connections served from a pool: above 90% when the application pools connections"
    );
    assert_eq!(
        signals(&connection_reuse_signals(Some(1000.0), Some(9000.0), true)),
        format!("Connections served from a pool (whole server): {shared}")
    );
}

#[test]
fn no_readable_showplan_keeps_the_first_safe_failure_and_the_recovery_hint() {
    let bad = "<ShowPlanXML>\n<private-plan-sample></wrong>".to_owned();
    for candidates in [vec![bad.clone(), "<ShowPlanXML/>".into()], vec!["<ShowPlanXML/>".into(), bad.clone()]] {
        let error = crate::statement::best_plan(&candidates).unwrap_err();
        assert_eq!(error.code, culprit_model::ErrorCode::Unsupported);
        let hint = error.hint.as_deref().unwrap();
        assert_eq!(
            hint,
            "Could not read the SQL Server plan XML: mismatched XML tags at line 2, column 22\nIt builds no plan for a statement that reads no table (SELECT 1, a variable assignment) or only declares or sets something. Explain a query that reads a table."
        );
        assert!(!serde_json::to_string(&error).unwrap().contains("private-plan-sample"));
    }
    let valid = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" EstimateRows="10" EstimatedTotalSubtreeCost="1" /></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    assert!(crate::statement::best_plan(&[bad, valid.into()]).is_ok());
}
