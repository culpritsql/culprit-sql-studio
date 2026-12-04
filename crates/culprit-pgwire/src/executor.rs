//! Shared PostgreSQL-wire SQL execution, planning, and HypoPG virtual-index session management.
//! Contains zero engine-specific heap table enrichment or YSQL pool error policies.
use std::time::Instant;

use culprit_core::{ConnectionSpec, Environment, Error, ExplainMode, Plan, PlanKind, Result, ResultSet, t};
use tokio_postgres::{Client, types::Type};

use crate::{
    connect::{Connector, EXECUTION, INTERACTIVE, SessionLimits, SettledClient, map_error, sql_state},
    generic,
    helpers::leading_keyword,
    results,
    rows::{query, query_one, tagged},
    trust,
};

const CURSOR: &str = "culprit_rows";

pub struct SqlExecutor {
    connector: Connector,
    environment: Environment,
}

impl SqlExecutor {
    pub fn with_connector(spec: &ConnectionSpec, connector: Connector) -> Self {
        Self::from_connector(connector, spec.environment)
    }

    pub fn from_connector(connector: Connector, environment: Environment) -> Self {
        Self { connector, environment }
    }

    pub fn connector(&self) -> &Connector {
        &self.connector
    }

    pub async fn read_with_limits(&self, sql: &str, limit: usize, limits: SessionLimits) -> Result<ResultSet> {
        let statement = culprit_core::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?;
        let session = self.connector.connect_settled(limits).await?;
        let outcome = async {
            let client = session.client();
            let started = Instant::now();
            client.batch_execute(&tagged("BEGIN READ ONLY")).await.map_err(map_error)?;
            let result = run_in_transaction(client, statement, limit, true).await;
            let rollback = client.batch_execute(&tagged("ROLLBACK")).await;
            let mut result = result?;
            rollback.map_err(map_error)?;
            result.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            Ok(result)
        }
        .await;
        session.finish(outcome).await
    }

    pub async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.read_with_limits(sql, limit, EXECUTION).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.read_with_limits(
            sql,
            limit,
            SessionLimits { statement_timeout: culprit_core::limits::PREVIEW_TIMEOUT, catalog_path: false },
        )
        .await
    }

    pub async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_core::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?;
        let session = self.connector.connect_settled(EXECUTION).await?;
        let outcome = async {
            let client = session.client();
            let started = Instant::now();
            client.batch_execute(&tagged("SET default_transaction_read_only = off")).await.map_err(map_error)?;
            let mut result = run_in_transaction(client, statement, limit, false).await?;
            result.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            result.messages.push(t!("provider.postgres.result.committed"));
            Ok(result)
        }
        .await;
        session.finish(outcome).await
    }

    /// Explain or measure `sql` using the caller's `analyze_option` (`"BUFFERS"` or `"DIST"`),
    /// returning `(Plan, Option<SettledClient>)` so a heap-backed caller can enrich estimated plans on the same settled session.
    pub async fn explain_with_option(
        &self,
        sql: &str,
        mode: ExplainMode,
        analyze_option: &'static str,
    ) -> Result<(Plan, Option<SettledClient>)> {
        let statement = culprit_core::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?;
        match mode {
            ExplainMode::Estimated => {
                let session = self.connector.connect_settled(INTERACTIVE).await?;
                let outcome = async {
                    let client = session.client();
                    let parameters = parameter_count(client, statement).await?;
                    let elevated = trust::elevated(client).await?;
                    if parameters == 0 {
                        trust::begin(&mut &*client, elevated).await?;
                        let explained = explain_text(
                            client,
                            self.connector.owner(),
                            &format!("EXPLAIN (FORMAT JSON, VERBOSE) {statement}"),
                            PlanKind::Estimated,
                            statement,
                        )
                        .await;
                        trust::end(&mut &*client).await;
                        explained
                    } else {
                        let json =
                            generic::plan_json(&mut &*client, statement, server_version(client).await?, elevated)
                                .await?;
                        parse_explain(&json, PlanKind::Generic, statement, self.connector.owner())
                    }
                }
                .await;
                match outcome {
                    Ok(plan) => Ok((plan, Some(session))),
                    Err(err) => Err(session.finish::<Plan>(Err(err)).await.unwrap_err()),
                }
            }
            ExplainMode::Analyze => {
                let session = self.connector.connect_settled(EXECUTION).await?;
                let outcome = async {
                    let client = session.client();
                    let begin = if self.environment.is_production() { "BEGIN READ ONLY" } else { "BEGIN READ WRITE" };
                    client.batch_execute(&tagged(begin)).await.map_err(map_error)?;
                    let result = async {
                        if parameter_count(client, statement).await? > 0 {
                            return Err(Error::invalid(t!("provider.postgres.error.analyze_parameters")));
                        }
                        explain_text(
                            client,
                            self.connector.owner(),
                            &format!("EXPLAIN (ANALYZE, {analyze_option}, VERBOSE, FORMAT JSON) {statement}"),
                            PlanKind::Actual,
                            statement,
                        )
                        .await
                    }
                    .await;
                    let rollback = client.batch_execute(&tagged("ROLLBACK")).await;
                    let mut plan = result?;
                    rollback.map_err(map_error)?;
                    plan.facts_mut().execution_protection =
                        Some(culprit_core::plan_facts::ExecutionProtection::RolledBackTransaction);
                    Ok((plan, None))
                }
                .await;
                session.finish(outcome).await
            }
        }
    }

    fn hypopg_statements(&self, namespace: &str) -> (String, String) {
        let schema = self.connector.dialect().quote(namespace);
        (format!("SELECT {schema}.hypopg_reset()"), format!("SELECT * FROM {schema}.hypopg_create_index($1)"))
    }

    /// Run a HypoPG virtual-index explain on `client` (already opened and preflight-checked by the provider).
    pub async fn hypothetical_on_client(&self, client: &Client, sql: &str, indexes: &[String]) -> Result<Plan> {
        let grammar = self.connector.owner().grammar();
        let statement = culprit_core::sql::single_statement_for_grammar(sql, grammar)?;
        let hypopg_schema = query_one(
            client,
            "SELECT n.nspname AS schema FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'hypopg'",
        )
        .await?
        .map(|r| r.string("schema"));
        let Some(ext_schema) = hypopg_schema else {
            return Err(Error::new(culprit_core::ErrorCode::Unsupported, t!("provider.postgres.error.no_hypopg"))
                .with_hint(t!("provider.postgres.error.no_hypopg_hint")));
        };
        let (reset_sql, create_sql) = self.hypopg_statements(&ext_schema);
        let mut cleanup_needed = false;
        let result = async {
            let elevated = trust::elevated(client).await?;
            trust::begin(&mut &*client, elevated).await?;
            cleanup_needed = true;
            let registered = async {
                client.batch_execute(&tagged(&reset_sql)).await.map_err(map_error)?;
                let mut virtual_names = Vec::new();
                for raw_idx in indexes {
                    let idx_stmt = culprit_core::sql::single_statement_for_grammar(raw_idx, grammar)?;
                    if !culprit_core::sql::creates_index_for_grammar(idx_stmt, grammar) {
                        return Err(Error::invalid(t!("provider.postgres.error.not_create_index")));
                    }
                    let cleaned = strip_concurrently_keyword(idx_stmt);
                    let rows = client.query(&tagged(&create_sql), &[&cleaned]).await.map_err(map_error)?;
                    if rows.is_empty() {
                        return Err(Error::invalid(t!(
                            "provider.postgres.error.no_virtual_index",
                            statement = idx_stmt
                        )));
                    }
                    for row in rows {
                        if let Ok(name) = row.try_get::<_, String>("indexname").or_else(|_| row.try_get::<_, String>(1))
                        {
                            virtual_names.push(name);
                        }
                    }
                }
                Ok(virtual_names)
            }
            .await;
            trust::end(&mut &*client).await;
            let virtual_names = registered?;
            let parameters = parameter_count(client, statement).await?;
            let mut plan = if parameters == 0 {
                trust::begin(&mut &*client, elevated).await?;
                let explained = explain_text(
                    client,
                    self.connector.owner(),
                    &format!("EXPLAIN (FORMAT JSON, VERBOSE) {statement}"),
                    PlanKind::Estimated,
                    statement,
                )
                .await;
                trust::end(&mut &*client).await;
                explained?
            } else {
                let json =
                    generic::plan_json(&mut &*client, statement, server_version(client).await?, elevated).await?;
                parse_explain(&json, PlanKind::Generic, statement, self.connector.owner())?
            };
            if !virtual_names.is_empty() {
                plan.edit_portable(|plan| {
                    plan.facts.virtual_indexes = virtual_names.clone();
                    plan.props.insert("VirtualIndexes".into(), virtual_names.join(", "));
                    Ok(())
                })?;
            }
            Ok(plan)
        }
        .await;
        if cleanup_needed {
            let _ = client.batch_execute(&tagged(&reset_sql)).await;
        }
        result
    }
}

pub async fn parameter_count(client: &Client, statement: &str) -> Result<usize> {
    match client.prepare(&tagged(statement)).await {
        Ok(prepared) => Ok(prepared.params().len()),
        Err(e) if sql_state(&e) == Some("42P18") => Ok(1),
        Err(e) => Err(single_statement_error(e)),
    }
}

pub fn single_statement_error(error: tokio_postgres::Error) -> Error {
    if sql_state(&error) == Some("42601")
        && error.as_db_error().is_some_and(|d| d.message().contains("multiple commands"))
    {
        return map_error(error)
            .with_message(culprit_core::message!("provider.postgres.error.one_statement"))
            .with_hint(t!("provider.postgres.error.one_statement_hint"));
    }
    map_error(error)
}

pub async fn server_version(client: &Client) -> Result<u32> {
    let row = query_one(client, "SELECT current_setting('server_version_num') AS v").await?;
    Ok(row.and_then(|r| r.number("v")).unwrap_or(0.0) as u32)
}

async fn explain_text(
    client: &Client,
    owner: culprit_core::ResolvedEngine,
    sql: &str,
    kind: PlanKind,
    statement: &str,
) -> Result<Plan> {
    let rows = query(client, sql).await?;
    let json = rows
        .first()
        .and_then(|r| r.text("QUERY PLAN"))
        .ok_or_else(|| Error::internal(t!("provider.postgres.error.no_plan")))?;
    parse_explain(&json, kind, statement, owner)
}

fn parse_explain(json: &str, kind: PlanKind, statement: &str, owner: culprit_core::ResolvedEngine) -> Result<Plan> {
    use culprit_portable_roster::{AnyNativePlan, PLAN_REGISTRATIONS};
    let value = serde_json::from_str(json).map_err(|error| {
        Error::internal(culprit_core::message!(
            "provider.postgres.plan.unreadable",
            error = culprit_plans::json_parse_message(&error, Some(json.as_bytes()))
        ))
    })?;
    let id = owner.id();
    let plan = if id == culprit_postgres_portable::ID {
        Plan::new(culprit_postgres_portable::plan::from_value(&value, kind, Some(statement), Some(json))?.plan)?
    } else if id == culprit_yugabyte_portable::ID {
        let parsed = culprit_yugabyte_portable::plan::from_value(&value, kind, Some(statement), Some(json))?;
        Plan::from_parts(parsed.plan, parsed.native.map(|facts| AnyNativePlan::Yugabyte(Box::new(facts))))?
    } else {
        return Err(culprit_core::EngineRefusal::InvalidSource.into());
    };
    struct BoundOwner(culprit_core::EngineId);
    impl culprit_model::plan::PlanAdmission for BoundOwner {
        fn admit(&self, id: &culprit_core::EngineId) -> culprit_core::ResolveResult<()> {
            if id == &self.0 { Ok(()) } else { Err(culprit_core::EngineRefusal::InvalidSource) }
        }
    }
    culprit_plans::finish_in(
        plan,
        culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&BoundOwner(id)) },
    )
}

pub async fn run_in_transaction(client: &Client, statement: &str, limit: usize, cursor: bool) -> Result<ResultSet> {
    let prepared = client.prepare(&tagged(statement)).await.map_err(single_statement_error)?;
    if !prepared.params().is_empty() {
        return Err(Error::invalid(t!("provider.postgres.error.parameters"))
            .with_hint(t!("provider.postgres.error.parameters_hint")));
    }
    let columns: Vec<String> = prepared.columns().iter().map(|c| c.name().to_string()).collect();
    let types: Vec<Type> = prepared.columns().iter().map(|c| c.type_().clone()).collect();
    let cursor_friendly = cursor
        && !columns.is_empty()
        && leading_keyword(statement).is_some_and(|k| matches!(k.as_str(), "select" | "with" | "values" | "table"));

    let query = if cursor_friendly {
        client
            .batch_execute(&tagged(&format!("DECLARE {CURSOR} NO SCROLL CURSOR FOR {statement}")))
            .await
            .map_err(map_error)?;
        format!("FETCH FORWARD {} FROM {CURSOR}", limit.min(results::MAX_ROWS).saturating_add(1))
    } else {
        statement.to_string()
    };
    results::collect(client, &tagged(&query), columns, &types, limit).await
}

pub fn strip_concurrently_keyword(stmt: &str) -> String {
    let mut cleaned = String::with_capacity(stmt.len());
    let mut chars = stmt.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        if !in_single && !in_double {
            if c == '-' && chars.peek() == Some(&'-') {
                for ch in chars.by_ref() {
                    if ch == '\n' {
                        cleaned.push('\n');
                        break;
                    }
                }
                continue;
            }
            if c == '/' && chars.peek() == Some(&'*') {
                chars.next();
                while let Some(ch) = chars.next() {
                    if ch == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        break;
                    }
                }
                cleaned.push(' ');
                continue;
            }
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        }
        cleaned.push(c);
    }
    let words: Vec<&str> = cleaned.split_whitespace().collect();
    if let Some(on_pos) = words.iter().position(|w| w.eq_ignore_ascii_case("ON")) {
        let mut head = Vec::with_capacity(on_pos);
        let mut i = 0;
        while i < on_pos {
            if words[i].eq_ignore_ascii_case("CONCURRENTLY") {
                i += 1;
                continue;
            }
            if words[i].eq_ignore_ascii_case("IF")
                && words.get(i + 1).is_some_and(|w| w.eq_ignore_ascii_case("NOT"))
                && words.get(i + 2).is_some_and(|w| w.eq_ignore_ascii_case("EXISTS"))
            {
                i += 3;
                continue;
            }
            head.push(words[i]);
            i += 1;
        }
        let on_byte = words[on_pos].as_ptr() as usize - cleaned.as_ptr() as usize;
        return format!("{} {}", head.join(" "), &cleaned[on_byte..]);
    }
    words.into_iter().filter(|w| !w.eq_ignore_ascii_case("CONCURRENTLY")).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::engine_ids;
    use serde_json::Value;

    #[test]
    fn values_follow_column_types() {
        assert_eq!(results::json_value(Some("t".into()), Some(&Type::BOOL)), Value::Bool(true));
        assert_eq!(results::json_value(Some("42".into()), Some(&Type::INT8)), Value::from(42));
        assert_eq!(results::json_value(Some("1.5".into()), Some(&Type::FLOAT8)), Value::from(1.5));
        assert_eq!(results::json_value(Some("1.50".into()), Some(&Type::NUMERIC)), Value::String("1.50".into()));
        assert_eq!(results::json_value(None, Some(&Type::TEXT)), Value::Null);
    }

    #[test]
    fn statements_are_trimmed() {
        let owner = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES])
            .unwrap()
            .require(&engine_ids::POSTGRES)
            .unwrap();
        let grammar = owner.grammar();
        assert_eq!(culprit_core::sql::single_statement_for_grammar("  select 1 ;  ", grammar).unwrap(), "select 1");
        assert!(culprit_core::sql::single_statement_for_grammar(" ; ", grammar).is_err());
        assert_eq!(
            strip_concurrently_keyword("CREATE INDEX CONCURRENTLY idx_orders_user ON public.orders (user_id)"),
            "CREATE INDEX idx_orders_user ON public.orders (user_id)"
        );
        assert_eq!(
            strip_concurrently_keyword(
                "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_open ON public.orders (user_id) WHERE status = 'in  progress'"
            ),
            "CREATE UNIQUE INDEX idx_orders_open ON public.orders (user_id) WHERE status = 'in  progress'"
        );
    }

    #[test]
    fn extension_sql_uses_the_connectors_wire_dialect() {
        let roster =
            culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES, engine_ids::YUGABYTE, engine_ids::MYSQL])
                .unwrap();
        let make_spec =
            |engine| ConnectionSpec { engine: Some(engine), host: "offline.invalid".into(), ..Default::default() };
        let connector = |spec: &ConnectionSpec| {
            let owner = roster.require(spec.engine.as_ref().unwrap()).unwrap();
            Connector::new_in(culprit_core::ResolvedConnection::open(spec, owner).unwrap())
        };
        let postgres = make_spec(engine_ids::POSTGRES);
        let executor = SqlExecutor::with_connector(&postgres, connector(&postgres).unwrap());
        assert_eq!(executor.hypopg_statements("public").0, "SELECT public.hypopg_reset()");
        assert_eq!(
            executor.hypopg_statements("system_user").1,
            r#"SELECT * FROM "system_user".hypopg_create_index($1)"#
        );

        let ysql = make_spec(engine_ids::YUGABYTE);
        let executor = SqlExecutor::with_connector(&ysql, connector(&ysql).unwrap());
        assert_eq!(executor.hypopg_statements("system_user").0, "SELECT system_user.hypopg_reset()");
        assert_eq!(
            executor.hypopg_statements("nonconcurrently").1,
            r#"SELECT * FROM "nonconcurrently".hypopg_create_index($1)"#
        );

        let error = connector(&make_spec(engine_ids::MYSQL)).err().unwrap();
        assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
        assert_eq!(error.message, culprit_core::t!("collection.invalid_source"));
    }
}
