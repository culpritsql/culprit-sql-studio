use std::time::Instant;

use culprit_model::{Error, ErrorCode, Result, format, interactive::ResultSet, t};
use culprit_mssql_knowledge::plan_capture::MssqlPlan;
use futures_util::TryStreamExt;
use tiberius::QueryItem;

use crate::conn::{MsClient, execute, map_error};
use crate::interactive::Progress;
use crate::statement_origin::OWN_QUERY_MARKER;
use crate::value::to_json;
use culprit_mssql_knowledge::plan_capture as mssql;

/// Column name SQL Server gives the XML plan returned by SET SHOWPLAN_XML / SET STATISTICS XML.
const SHOWPLAN_COLUMN_MARKER: &str = "Showplan";

/// The person's SQL as sent to run: marked as Culprit's own after each statement keyword, so what Query Store records of
/// it stays out of the application's workload. What they wrote, and what they get back, stays theirs. SHOWPLAN
/// (estimated plans, statement types) compiles without running, and Query Store records none of it: that text goes
/// unmarked.
fn marked(sql: &str) -> String {
    culprit_mssql_portable::mark_mssql_statements(sql, OWN_QUERY_MARKER)
}

/// A plan document as the person's own SQL would have produced it, without the markers [`marked`] added.
fn unmarked(xml: String) -> (String, bool) {
    let added = format!(" {OWN_QUERY_MARKER}");
    if xml.contains(&added) { (xml.replace(&added, ""), false) } else { (xml, true) }
}

pub(crate) async fn estimated_plan(client: &mut MsClient, sql: &str, progress: &Progress) -> Result<MssqlPlan> {
    execute(client, "SET SHOWPLAN_XML ON").await.map_err(map_error)?;
    let documents = collect_plans(client, sql, progress).await;
    progress.go_on()?;
    let reset = execute(client, "SET SHOWPLAN_XML OFF").await;
    let documents = documents?;
    reset.map_err(map_error)?;
    best_plan(&documents)
}

/// The server's own reading of a batch, without running it: SHOWPLAN compiles every statement and executes none.
pub(crate) async fn statement_types(
    client: &mut MsClient,
    sql: &str,
    progress: &Progress,
) -> Result<Option<Vec<String>>> {
    const SHOWPLAN_DENIED: u32 = 262;
    match execute(client, "SET SHOWPLAN_XML ON").await {
        Ok(_) => {}
        Err(tiberius::error::Error::Server(token)) if token.code() == SHOWPLAN_DENIED => return Ok(None),
        Err(error) => return Err(map_error(error)),
    }
    let documents = collect_plans(client, sql, progress).await;
    progress.go_on()?;
    let reset = execute(client, "SET SHOWPLAN_XML OFF").await;
    let documents = documents?;
    reset.map_err(map_error)?;
    let mut types = Vec::new();
    for xml in &documents {
        types.extend(mssql::statement_types(xml)?);
    }
    Ok(Some(types))
}

/// Runs the statement to measure it. SQL Server has no read-only transactions, so it always runs inside one that is
/// rolled back: a write measured on a non-production connection changes nothing (the Workspace never lets a write
/// reach here on production).
pub(crate) async fn actual_plan(client: &mut MsClient, sql: &str, progress: &Progress) -> Result<MssqlPlan> {
    execute(client, "SET STATISTICS XML ON").await.map_err(map_error)?;
    let documents = collect_plans(client, &measured_batch(&marked(sql)), progress).await;
    progress.go_on()?;
    let rollback = execute(client, "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION").await;
    let reset = execute(client, "SET STATISTICS XML OFF").await;
    let documents = documents?;
    rollback.map_err(map_error)?;
    reset.map_err(map_error)?;
    let own: Vec<_> = documents.into_iter().filter(|xml| !is_wrapper_plan(xml)).map(unmarked).collect();
    best_plan_documents(own.iter().map(|(xml, positioned)| (xml.as_str(), *positioned))).map(|mut plan| {
        plan.facts_mut().execution_protection =
            Some(culprit_model::plan_facts::ExecutionProtection::RolledBackTransaction);
        plan
    })
}

const WRAPPER_START: &str = "SET XACT_ABORT ON; BEGIN TRANSACTION;";
const WRAPPER_END: &str = "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;";

/// The statement inside a transaction that is always rolled back, so a read or measured run changes nothing.
pub(crate) fn measured_batch(sql: &str) -> String {
    let trimmed = sql.trim();
    if trimmed.starts_with(WRAPPER_START) && trimmed.ends_with(WRAPPER_END) {
        return sql.to_string();
    }
    format!("{WRAPPER_START}\n{sql}\n;{WRAPPER_END}")
}

/// Run a read inside a transaction that is always rolled back, including explicit cleanup if the batch errors.
pub(crate) async fn run_read_only(
    client: &mut MsClient,
    sql: &str,
    limit: usize,
    progress: &Progress,
) -> Result<ResultSet> {
    let result = run(client, &measured_batch(sql), limit, progress).await;
    if result.is_err() && progress.go_on().is_ok() {
        let _ = execute(client, WRAPPER_END).await;
    }
    result
}

/// Plan documents STATISTICS XML returns for Culprit's own transaction handling rather than the user's statement.
fn is_wrapper_plan(xml: &str) -> bool {
    let statements: Vec<&str> =
        xml.split("StatementText=\"").skip(1).filter_map(|rest| rest.split('"').next()).map(str::trim).collect();
    !statements.is_empty()
        && statements.iter().all(|s| {
            let upper = s.to_ascii_uppercase();
            upper.starts_with("IF @@TRANCOUNT")
                || upper.starts_with("SET XACT_ABORT")
                || upper.starts_with("BEGIN TRAN")
        })
}

/// Advice for application statements copied with their parameter declarations or without their parameter values.
fn statement_error(native: tiberius::error::Error) -> Error {
    let code = native.code();
    let mut error = map_error(native);
    let (message, hint) = match code {
        Some(1050) => (
            culprit_model::message!("provider.mssql.statement.parameter_list"),
            culprit_model::message!("provider.mssql.statement.parameter_list.hint"),
        ),
        Some(137) => (
            culprit_model::message!("provider.mssql.statement.undeclared_unnamed"),
            culprit_model::message!("provider.mssql.statement.undeclared.hint"),
        ),
        _ => return error,
    };
    error.code = ErrorCode::InvalidInput;
    error.with_message(message).with_hint(hint)
}

/// Every plan document the batch produced; SHOWPLAN returns one per batch, STATISTICS XML one per statement.
async fn collect_plans(client: &mut MsClient, sql: &str, progress: &Progress) -> Result<Vec<String>> {
    let mut stream = client.simple_query(sql).await.map_err(statement_error)?.into_row_stream();
    let mut documents = Vec::new();
    while let Some(row) = stream.try_next().await.map_err(statement_error)? {
        progress.row()?;
        let is_plan = row.columns().first().is_some_and(|c| c.name().contains(SHOWPLAN_COLUMN_MARKER));
        if !is_plan {
            continue;
        }
        if let Some((_, data)) = row.cells().next()
            && let serde_json::Value::String(xml) = to_json(data)
        {
            documents.push(xml);
        }
    }
    Ok(documents)
}

pub(crate) fn best_plan(documents: &[String]) -> Result<MssqlPlan> {
    best_plan_documents(documents.iter().map(|xml| (xml.as_str(), true)))
}

fn best_plan_documents<'a>(documents: impl Iterator<Item = (&'a str, bool)>) -> Result<MssqlPlan> {
    let mut first_failure = None;
    let mut first_parser_failure = None;
    let best = documents
        .filter_map(|(xml, positioned)| {
            let result = mssql::parse_statement_observed(xml, None, positioned, |failure| {
                first_parser_failure.get_or_insert(failure);
            });
            match result {
                Ok(plan) => Some(plan),
                Err(error) => {
                    first_failure.get_or_insert_with(|| error.message_source());
                    None
                }
            }
        })
        .max_by(|a, b| a.total_cost.total_cmp(&b.total_cost));
    best.ok_or_else(|| {
        let next_step = culprit_model::message!("provider.mssql.statement.no_plan.hint");
        let reason = first_parser_failure
            .map(|failure| culprit_model::message!("provider.mssql.plan.unreadable", error = failure.message()))
            .or(first_failure);
        let hint = match reason {
            Some(reason) => culprit_model::i18n::Message::sequence(vec![reason, next_step], "\n"),
            None => next_step,
        };
        Error::new(ErrorCode::Unsupported, culprit_model::message!("provider.mssql.statement.no_plan")).with_hint(hint)
    })
}

/// Retain bounded display rows and drain the batch, including late errors and write completion.
pub(crate) async fn run(client: &mut MsClient, sql: &str, limit: usize, progress: &Progress) -> Result<ResultSet> {
    let started = Instant::now();
    let mut stream = client.simple_query(marked(sql)).await.map_err(statement_error)?;
    let mut columns: Vec<String> = Vec::new();
    let mut rows = Vec::new();
    let mut budget = culprit_model::limits::ResultBudget::new(limit);
    let mut result_sets = 0usize;
    let mut first_index: Option<usize> = None;
    while let Some(item) = stream.try_next().await.map_err(statement_error)? {
        match item {
            QueryItem::Metadata(meta) => {
                result_sets += 1;
                if first_index.is_none() {
                    first_index = Some(meta.result_index());
                    columns = meta.columns().iter().map(|c| c.name().to_string()).collect();
                }
            }
            QueryItem::Row(row) => {
                progress.row()?;
                if Some(row.result_index()) != first_index {
                    continue;
                }
                if budget.truncated() {
                    continue;
                }
                let bytes = row.cells().fold(0usize, |n, (_, data)| {
                    n.saturating_add(match data {
                        tiberius::ColumnData::String(Some(s)) => s.len(),
                        tiberius::ColumnData::Binary(Some(b)) => b.len().saturating_mul(2).saturating_add(2),
                        tiberius::ColumnData::Xml(Some(xml)) => AsRef::<str>::as_ref(xml.as_ref()).len(),
                        _ => 64,
                    })
                });
                if !budget.retain(culprit_model::limits::row_bytes(row.columns().len(), bytes)) {
                    continue;
                }
                rows.push(row.cells().map(|(_, data)| to_json(data)).collect());
            }
        }
    }
    let mut messages = result_messages(result_sets);
    messages.extend(budget.notice());
    Ok(ResultSet {
        columns,
        rows,
        truncated: budget.truncated(),
        elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
        messages,
    })
}

/// What a batch's result sets say beside the rows shown: none returned, or more than the one shown.
pub(crate) fn result_messages(result_sets: usize) -> Vec<String> {
    let mut messages = Vec::new();
    if result_sets == 0 {
        messages.push(t!("provider.mssql.statement.no_rows"));
    }
    if result_sets > 1 {
        messages.push(t!(
            "provider.mssql.statement.result_sets",
            n = result_sets,
            count = format::digits(result_sets.to_string())
        ));
    }
    messages
}

/// A write that changed `affected` rows, committed (SQL Server runs it in autocommit).
pub(crate) fn changed_committed(affected: u64) -> String {
    t!("provider.mssql.statement.changed", n = affected, count = format::digits(affected.to_string()))
}

/// A statement that returned rows, committed.
pub(crate) fn committed() -> String {
    t!("provider.mssql.statement.committed")
}

/// A statement that changes data and returns no rows (INSERT/UPDATE/DELETE/MERGE without OUTPUT, DDL): run it through
/// the RPC path, which reports how many rows each statement touched. It runs in autocommit, so it is committed.
pub(crate) async fn run_changes(client: &mut MsClient, sql: &str) -> Result<ResultSet> {
    let started = Instant::now();
    let done = client.execute(marked(sql), &[]).await.map_err(statement_error)?;
    let affected: u64 = done.rows_affected().iter().sum();
    Ok(ResultSet {
        columns: Vec::new(),
        rows: Vec::new(),
        truncated: false,
        elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
        messages: vec![changed_committed(affected)],
    })
}

/// Whether a statement can return rows, so the results grid is worth reading (SELECT, OUTPUT clauses, procedures).
pub(crate) fn returns_rows(sql: &str, engine: culprit_model::Engine) -> bool {
    let verb = culprit_model::sql::check_for_grammar(sql, engine).verb;
    let output = sql.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|w| w.eq_ignore_ascii_case("OUTPUT"));
    output
        || !matches!(verb.as_str(), "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "TRUNCATE" | "CREATE" | "ALTER" | "DROP")
}

#[cfg(test)]
mod changes_tests {
    use super::returns_rows;

    #[test]
    fn writes_without_output_take_the_count_path() {
        assert!(!returns_rows("UPDATE shop.orders SET status = 'x' WHERE id = 1", crate::conn::standalone_owner()));
        assert!(!returns_rows("delete from t where id = 1", crate::conn::standalone_owner()));
        assert!(returns_rows("UPDATE t SET a = 1 OUTPUT inserted.id WHERE id = 1", crate::conn::standalone_owner()));
        assert!(returns_rows("SELECT 1", crate::conn::standalone_owner()));
        assert!(returns_rows("EXEC dbo.report", crate::conn::standalone_owner()));
        assert!(returns_rows("DECLARE @x int = 1; SELECT @x", crate::conn::standalone_owner()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires a disposable SQL Server and CULPRIT_PREVIEW_MSSQL_PORT / PASSWORD"]
    async fn live_table_preview_cancels_timed_out_and_dropped_requests() {
        use culprit_protocol::CollectionStop;
        let mut spec = culprit_protocol::connection::ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(std::env::var("CULPRIT_PREVIEW_MSSQL_PORT").unwrap().parse().unwrap()),
            database: Some("master".into()),
            user: Some("sa".into()),
            password: Some(std::env::var("CULPRIT_PREVIEW_MSSQL_PASSWORD").unwrap().into()),
            ..Default::default()
        };
        spec.options.insert("encrypt".into(), "false".into());
        // The isolated loopback fixture uses SQL Server's generated development certificate.
        spec.options.insert("trustServerCertificate".into(), "true".into());
        let provider = crate::MssqlProvider::new(&spec).unwrap();
        let mut observer = provider.pool.connect(crate::conn::SessionKind::User).await.unwrap();
        // A finite serial read that outlasts the preview deadline regardless of the fixture's catalog size.
        let waiting = "WITH steps AS (
                           SELECT 1 AS n UNION ALL SELECT n + 1 FROM steps WHERE n < 100000000
                       ) SELECT MAX(n) AS culprit_preview_cancel_test FROM steps OPTION (MAXRECURSION 0)";
        let started = std::time::Instant::now();
        let error = provider.preview(waiting, 100).await.unwrap_err();
        assert!(started.elapsed() < culprit_model::limits::OBSERVE_TIMEOUT);
        async fn active(client: &mut crate::conn::MsClient) -> f64 {
            crate::conn::query_one(client, "SELECT COUNT(*) AS active FROM sys.dm_exec_requests r CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t WHERE r.session_id <> @@SPID AND t.text LIKE '%culprit_preview_cancel_test%'").await.unwrap().f64("active").unwrap()
        }
        assert_eq!(active(&mut observer).await, 0.0, "The timed-out server request kept running");
        match CollectionStop::from_error(&error) {
            CollectionStop::TimedOut => {
                let result = provider.preview("SELECT 42 AS answer", 100).await.unwrap();
                assert_eq!(result.rows[0][0], serde_json::json!(42));
            }
            CollectionStop::CancellationUnconfirmed => {
                let denied = provider.preview("SELECT 42 AS answer", 100).await.unwrap_err();
                assert_eq!(CollectionStop::from_error(&denied), CollectionStop::CancellationUnconfirmed);
            }
            _ => panic!("unexpected preview outcome: {error:?}"),
        }
        // Exercise caller drop independently of the first owner's cancellation acknowledgement.
        let worker = crate::MssqlProvider::new(&spec).unwrap();
        let caller = tokio::spawn(async move { worker.preview(waiting, 100).await });
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while active(&mut observer).await == 0.0 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("The cancellation test must reach an active server request");
        caller.abort();
        let _ = caller.await;
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while active(&mut observer).await > 0.0 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("A dropped caller left its server request running");
    }

    #[test]
    fn the_persons_sql_is_marked_as_sent_and_its_plan_reads_as_written() {
        assert_eq!(marked("SELECT id FROM shop.orders"), "SELECT /* culprit */ id FROM shop.orders");
        let plan = r#"<StmtSimple StatementText="UPDATE /* culprit */ shop.orders SET note = ''" />"#.to_string();
        assert_eq!(unmarked(plan).0, r#"<StmtSimple StatementText="UPDATE shop.orders SET note = ''" />"#);
    }

    #[test]
    fn measuring_always_rolls_back() {
        let batch = measured_batch("UPDATE shop.orders SET note = '' WHERE id = 1");
        assert!(batch.starts_with("SET XACT_ABORT ON; BEGIN TRANSACTION;"));
        assert!(batch.contains("\nUPDATE shop.orders SET note = '' WHERE id = 1\n"));
        assert!(batch.ends_with("IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;"));
        assert_eq!(measured_batch(&batch), batch, "wrapping is idempotent");
        let error =
            culprit_model::sql::read_only_statement_for_grammar(&batch, crate::conn::standalone_owner()).unwrap_err();
        assert_eq!(
            error.detail,
            Some(culprit_model::ErrorDetail::Statement(culprit_model::error_detail::StatementProblem::Multiple))
        );
    }

    #[test]
    fn only_the_users_statement_plan_is_kept() {
        let wrapper = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtCond StatementText="IF @@TRANCOUNT &gt; 0" /></Statements></Batch></BatchSequence></ShowPlanXML>"#;
        let users = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="UPDATE shop.orders SET note = ''" /></Statements></Batch></BatchSequence></ShowPlanXML>"#;
        assert!(is_wrapper_plan(wrapper));
        assert!(!is_wrapper_plan(users));
        assert!(!is_wrapper_plan("<ShowPlanXML/>"), "no statement text: keep it and let parsing decide");
    }
}

#[cfg(test)]
mod parser_diagnostics_tests {
    use super::*;

    #[test]
    fn measured_xml_rewrites_remove_positions_only_for_changed_cells() {
        let shown = "<ShowPlanXML>\n<orders></wrong>".to_string();
        let (original, positioned) = unmarked(shown);
        let error = best_plan_documents(std::iter::once((original.as_str(), positioned))).unwrap_err();
        assert!(error.hint.unwrap().contains("mismatched XML tags at line 2, column 9"));

        let rewritten = format!("<ShowPlanXML>\n<orders attr=\" {OWN_QUERY_MARKER}\"></wrong>");
        let (rewritten, positioned) = unmarked(rewritten);
        assert!(!positioned);
        let error = best_plan_documents(std::iter::once((rewritten.as_str(), positioned))).unwrap_err();
        let hint = error.hint.unwrap();
        assert!(hint.contains("XML: mismatched XML tags\n"), "{hint}");
        assert!(!hint.contains("line 2"), "{hint}");
    }
}
