//! Wire execution and same-session planning with the selected provider policy.
use std::time::Instant;

use crate::policy::DecodePlan;
use culprit_model::{
    Environment, Error, Result,
    interactive::{ExplainMode, ResultSet},
    plan::{ExecutionProtection, NativePlanFacts, PlanKind, PlanWire},
    t,
};
use culprit_pgwire::{WireClient, rows::tagged};
use culprit_protocol::connection::ConnectionSpec;
use tokio_postgres::types::Type;

use crate::{
    connect::{AdmittedSession, Connector, EXECUTION, INTERACTIVE, SessionLimits, map_error, sql_state},
    generic,
    helpers::leading_keyword,
    results,
    rows::{query, query_one},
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
        let statement = culprit_model::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?;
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
            SessionLimits { statement_timeout: culprit_model::limits::PREVIEW_TIMEOUT, catalog_path: false },
        )
        .await
    }

    pub async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?;
        let session = self.connector.connect_settled(EXECUTION).await?;
        let outcome = async {
            let client = session.client();
            let started = Instant::now();
            client.batch_execute(&tagged("SET default_transaction_read_only = off")).await.map_err(map_error)?;
            let mut result = run_in_transaction(client, statement, limit, false).await?;
            result.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            result.messages.push(t!("provider.pgwire.result.committed"));
            Ok(result)
        }
        .await;
        session.finish(outcome).await
    }

    /// Plan or measure one statement. The owner can enrich an estimated plan on the same settled session.
    pub async fn explain<F: NativePlanFacts>(
        &self,
        sql: &str,
        mode: ExplainMode,
        decoder: DecodePlan<F>,
    ) -> Result<(PlanWire<F>, Option<AdmittedSession>)> {
        let statement = culprit_model::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?;
        let analyze_option = self.connector.policy().plan.analyze_option;
        match mode {
            ExplainMode::Estimated => {
                let session = self.connector.connect_settled(INTERACTIVE).await?;
                let outcome = async {
                    let client = session.client();
                    let parameters = parameter_count(client, statement).await?;
                    let elevated = trust::elevated(client).await?;
                    if parameters == 0 {
                        trust::begin(
                            &mut crate::BorrowedQuery(client),
                            elevated,
                            self.connector.policy().plan.withheld,
                        )
                        .await?;
                        let explained = explain_text(
                            client,
                            &self.connector,
                            decoder,
                            &format!("EXPLAIN (FORMAT JSON, VERBOSE) {statement}"),
                            PlanKind::Estimated,
                            statement,
                        )
                        .await;
                        trust::end(&mut crate::BorrowedQuery(client)).await;
                        explained
                    } else {
                        let json = generic::plan_json(
                            &mut crate::BorrowedQuery(client),
                            statement,
                            server_version(client).await?,
                            elevated,
                            &self.connector.policy().plan,
                        )
                        .await?;
                        decode(&self.connector, decoder, &json, PlanKind::Generic, statement)
                    }
                }
                .await;
                match outcome {
                    Ok(plan) => Ok((plan, Some(session))),
                    Err(err) => Err(session.finish::<PlanWire<F>>(Err(err)).await.unwrap_err()),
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
                            return Err(Error::invalid(t!("provider.pgwire.error.analyze_parameters")));
                        }
                        explain_text(
                            client,
                            &self.connector,
                            decoder,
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
                    plan.facts_mut().execution_protection = Some(ExecutionProtection::RolledBackTransaction);
                    Ok((plan, None))
                }
                .await;
                session.finish(outcome).await
            }
        }
    }

    /// Execute a provider-declared virtual-index experiment on its checked session.
    pub async fn virtual_indexes<F: NativePlanFacts>(
        &self,
        session: &AdmittedSession,
        sql: &str,
        indexes: &[String],
        experiment: &VirtualIndexes,
        decoder: DecodePlan<F>,
    ) -> Result<PlanWire<F>> {
        let client = session.client_for(self.connector.policy())?;
        let grammar = self.connector.owner().grammar();
        let statement = culprit_model::sql::single_statement_for_grammar(sql, grammar)?;
        let namespace = query_one(client, experiment.namespace_sql).await?.and_then(|row| row.text("schema"));
        let (reset_sql, create_sql) = (experiment.statements)(namespace.as_deref())?;
        let mut cleanup_needed = false;
        let result = async {
            let elevated = trust::elevated(client).await?;
            trust::begin(&mut crate::BorrowedQuery(client), elevated, self.connector.policy().plan.withheld).await?;
            cleanup_needed = true;
            let registered: Result<Vec<String>> = async {
                client.batch_execute(&tagged(&reset_sql)).await.map_err(map_error)?;
                let mut virtual_names = Vec::new();
                for raw_idx in indexes {
                    let idx_stmt = culprit_model::sql::single_statement_for_grammar(raw_idx, grammar)?;
                    let cleaned = (experiment.candidate)(idx_stmt, grammar)?;
                    let rows = client.query(&create_sql, &[&cleaned]).await.map_err(map_error)?;
                    (experiment.created)(idx_stmt, rows.len())?;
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
            trust::end(&mut crate::BorrowedQuery(client)).await;
            let virtual_names = registered?;
            let parameters = parameter_count(client, statement).await?;
            let mut plan = if parameters == 0 {
                trust::begin(&mut crate::BorrowedQuery(client), elevated, self.connector.policy().plan.withheld)
                    .await?;
                let explained = explain_text(
                    client,
                    &self.connector,
                    decoder,
                    &format!("EXPLAIN (FORMAT JSON, VERBOSE) {statement}"),
                    PlanKind::Estimated,
                    statement,
                )
                .await;
                trust::end(&mut crate::BorrowedQuery(client)).await;
                explained?
            } else {
                let json = generic::plan_json(
                    &mut crate::BorrowedQuery(client),
                    statement,
                    server_version(client).await?,
                    elevated,
                    &self.connector.policy().plan,
                )
                .await?;
                decode(&self.connector, decoder, &json, PlanKind::Generic, statement)?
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

pub async fn parameter_count(client: &WireClient, statement: &str) -> Result<usize> {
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
            .with_message(culprit_model::message!("provider.pgwire.error.one_statement"))
            .with_hint(t!("provider.pgwire.error.one_statement_hint"));
    }
    map_error(error)
}

pub async fn server_version(client: &WireClient) -> Result<u32> {
    let row = query_one(client, "SELECT current_setting('server_version_num') AS v").await?;
    Ok(row.and_then(|r| r.number("v")).unwrap_or(0.0) as u32)
}

pub struct VirtualIndexes {
    pub namespace_sql: &'static str,
    pub statements: fn(Option<&str>) -> Result<(String, String)>,
    pub candidate: fn(&str, &culprit_model::dialect::GrammarProfile) -> Result<String>,
    pub created: fn(&str, usize) -> Result<()>,
}

async fn explain_text<F: NativePlanFacts>(
    client: &WireClient,
    connector: &Connector,
    decoder: DecodePlan<F>,
    sql: &str,
    kind: PlanKind,
    statement: &str,
) -> Result<PlanWire<F>> {
    let json = generic::first_plan(query(client, sql).await?)?;
    decode(connector, decoder, &json, kind, statement)
}

fn decode<F: NativePlanFacts>(
    connector: &Connector,
    decoder: DecodePlan<F>,
    json: &str,
    kind: PlanKind,
    statement: &str,
) -> Result<PlanWire<F>> {
    let owner = connector.owner();
    let plan = decoder(json, kind, statement, owner)?;
    if plan.engine != owner.id() {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Ok(plan)
}

pub async fn run_in_transaction(client: &WireClient, statement: &str, limit: usize, cursor: bool) -> Result<ResultSet> {
    let prepared = client.prepare(&tagged(statement)).await.map_err(single_statement_error)?;
    if !prepared.params().is_empty() {
        return Err(Error::invalid(t!("provider.pgwire.error.parameters"))
            .with_hint(t!("provider.pgwire.error.parameters_hint")));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture as engine_ids;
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
        let owner = crate::fixture::roster().require(&engine_ids::POSTGRES).unwrap();
        let grammar = owner.grammar();
        assert_eq!(culprit_model::sql::single_statement_for_grammar("  select 1 ;  ", grammar).unwrap(), "select 1");
        assert!(culprit_model::sql::single_statement_for_grammar(" ; ", grammar).is_err());
    }
}
