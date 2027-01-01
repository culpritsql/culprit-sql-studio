//! Wire execution and same-session planning with the selected provider policy.
use std::time::Instant;

use crate::policy::{DecodePlan, PlannerRead};
use culprit_model::{
    Environment, Error, Result,
    interactive::{ExplainMode, ResultSet},
    plan::{ExecutionProtection, NativePlanFacts, PlanKind, PlanWire},
    statement_end::{LeftBehind, PersonsStatement},
    t,
};
use culprit_pgwire::{WireClient, rows::tagged};
use culprit_protocol::{connection::ConnectionSpec, text_query::Row};
use tokio_postgres::types::Type;

use crate::{
    QueryRead,
    connect::{
        AdmittedSession, Connector, EXECUTION, INTERACTIVE, SessionLimits, is_cancelled_there, map_error, sql_state,
    },
    generic, results,
    rows::query,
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

    pub async fn read_with_limits(&self, sql: &str, limit: usize, limits: SessionLimits) -> Result<ResultSet> {
        let statement = culprit_model::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?;
        let session = self.connector.connect_settled(limits).await?;
        let sent = PersonsStatement::sent_now(limits.statement_timeout);
        let outcome = session
            .work(async {
                let client = session.client();
                let started = Instant::now();
                client.batch_execute(&tagged("BEGIN READ ONLY")).await.map_err(map_error)?;
                let result = run_in_transaction(client, statement, limit, true).await;
                let rollback = client.batch_execute(&tagged("ROLLBACK")).await;
                let mut result = result?;
                rollback.map_err(map_error)?;
                result.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                Ok(result)
            })
            .await;
        session.finish(outcome).await.map_err(|error| told(sent, error, LeftBehind::OnlyRead))
    }

    pub async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.read_with_limits(sql, limit, EXECUTION).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.read_with_limits(
            sql,
            limit,
            SessionLimits { statement_timeout: culprit_model::limits::PREVIEW_TIMEOUT, own_statements: false },
        )
        .await
    }

    pub async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?;
        let session = self.connector.connect_settled(EXECUTION).await?;
        let sent = PersonsStatement::sent_now(EXECUTION.statement_timeout);
        let outcome = session
            .work(async {
                let client = session.client();
                let started = Instant::now();
                client.batch_execute(&tagged("SET default_transaction_read_only = off")).await.map_err(map_error)?;
                let mut result = run_in_transaction(client, statement, limit, false).await?;
                result.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                result.messages.push(t!("provider.pgwire.result.committed"));
                Ok(result)
            })
            .await;
        session.finish(outcome).await.map_err(|error| {
            let left = self.left_by(statement, &error);
            told(sent, error, left)
        })
    }

    /// Only the server's own answer proves anything.
    fn left_by(&self, statement: &str, error: &Error) -> LeftBehind {
        let is_rolled_back = is_cancelled_there(error) && (self.connector.policy().rolled_back_if_cancelled)(statement);
        if is_rolled_back { LeftBehind::RolledBack } else { LeftBehind::Unknown }
    }

    /// Plan or measure one statement. The owner can enrich an estimated plan on the same settled session.
    pub async fn explain<F: NativePlanFacts>(
        &self,
        sql: &str,
        mode: ExplainMode,
        decoder: DecodePlan<F>,
    ) -> Result<(PlanWire<F>, Option<AdmittedSession>)> {
        let statement = if mode == ExplainMode::Analyze && self.environment.is_production() {
            culprit_model::sql::read_only_statement_for_grammar(sql, self.connector.owner())?
        } else {
            culprit_model::sql::single_statement_for_grammar(sql, self.connector.owner().grammar())?
        };
        // Both are large. The chosen one stays on the heap, because whoever asks has only the stack of a thread.
        match mode {
            ExplainMode::Estimated => Box::pin(self.plan(statement, decoder)).await,
            ExplainMode::Analyze => Box::pin(self.measure(statement, decoder)).await,
        }
    }

    async fn plan<F: NativePlanFacts>(
        &self,
        statement: &str,
        decoder: DecodePlan<F>,
    ) -> Result<(PlanWire<F>, Option<AdmittedSession>)> {
        let session = self.connector.connect_settled(INTERACTIVE).await?;
        let sent = PersonsStatement::sent_now(INTERACTIVE.statement_timeout);
        let outcome = session
            .work(async {
                let client = session.client();
                let parameterized = has_parameters(client, statement).await?;
                let elevated =
                    trust::on_catalog(&mut crate::BorrowedQuery(client), self.connector.policy().plan.elevated).await?;
                self.estimated(client, statement, parameterized, elevated, decoder).await
            })
            .await;
        match outcome.value() {
            Ok(plan) => Ok((plan, Some(session))),
            Err(failed) => Err(told(sent, session.finish(failed).await.unwrap_err(), LeftBehind::OnlyRead)),
        }
    }

    async fn measure<F: NativePlanFacts>(
        &self,
        statement: &str,
        decoder: DecodePlan<F>,
    ) -> Result<(PlanWire<F>, Option<AdmittedSession>)> {
        let session = self.connector.connect_settled(EXECUTION).await?;
        let sent = PersonsStatement::sent_now(EXECUTION.statement_timeout);
        let outcome = session
            .work(async {
                let client = session.client();
                let begin = if self.environment.is_production() { "BEGIN READ ONLY" } else { "BEGIN READ WRITE" };
                client.batch_execute(&tagged(begin)).await.map_err(map_error)?;
                let result = async {
                    if has_parameters(client, statement).await? {
                        return Err(Error::invalid(t!("provider.pgwire.error.analyze_parameters")));
                    }
                    explain_text(
                        client,
                        &self.connector,
                        decoder,
                        &(self.connector.policy().plan.actual)(statement),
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
            })
            .await;
        // A change that was only measured is rolled back in any case.
        session.finish(outcome).await.map_err(|error| told(sent, error, LeftBehind::OnlyRead))
    }

    async fn estimated<F: NativePlanFacts>(
        &self,
        client: &WireClient,
        statement: &str,
        parameterized: bool,
        elevated: bool,
        decoder: DecodePlan<F>,
    ) -> Result<PlanWire<F>> {
        let policy = &self.connector.policy().plan;
        let mut reader = crate::BorrowedQuery(client);
        if parameterized {
            let version = (policy.server_version)(&mut reader).await?;
            let json = generic::plan_json(&mut reader, statement, version, elevated, policy).await?;
            return decode(&self.connector, decoder, &json, PlanKind::Generic, statement);
        }
        trust::begin(&mut reader, elevated, policy).await?;
        let plan = explain_text(
            client,
            &self.connector,
            decoder,
            &(policy.estimated)(statement),
            PlanKind::Estimated,
            statement,
        )
        .await;
        trust::finish(&mut reader, plan).await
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
        let policy = &self.connector.policy().plan;
        let grammar = self.connector.owner().grammar();
        let statement = culprit_model::sql::single_statement_for_grammar(sql, grammar)?;
        let mut reader = crate::BorrowedQuery(client);
        let namespace = (experiment.namespace)(&mut reader).await?;
        let (reset_sql, create_sql) = (experiment.statements)(namespace.as_deref(), self.connector.owner().dialect())?;
        let elevated = trust::on_catalog(&mut reader, policy.elevated).await?;
        trust::begin(&mut reader, elevated, policy).await?;
        let result = async {
            let registered: Result<Vec<String>> = async {
                reader.batch_execute(&reset_sql).await?;
                let mut virtual_names = Vec::new();
                for raw_idx in indexes {
                    let idx_stmt = culprit_model::sql::single_statement_for_grammar(raw_idx, grammar)?;
                    let cleaned = (experiment.candidate)(idx_stmt, grammar)?;
                    let rows = client.query(&create_sql, &[&cleaned]).await.map_err(map_error)?;
                    let projected =
                        rows.iter().map(crate::read::response::project_text_row).collect::<Result<Vec<_>>>()?;
                    virtual_names.extend((experiment.created_names)(idx_stmt, &projected)?);
                }
                Ok(virtual_names)
            }
            .await;
            let virtual_names = trust::finish(&mut reader, registered).await?;
            let parameterized = has_parameters(client, statement).await?;
            let mut plan = self.estimated(client, statement, parameterized, elevated, decoder).await?;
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
        trust::reset_experiment(&mut reader, &reset_sql, result).await
    }
}

fn told(sent: PersonsStatement, error: Error, left: LeftBehind) -> Error {
    let by_server = is_cancelled_there(&error);
    sent.ended(error, by_server, left)
}

/// An indeterminate parameter type proves a placeholder is present but says nothing about its count.
async fn has_parameters(client: &WireClient, statement: &str) -> Result<bool> {
    match client.prepare(&tagged(statement)).await {
        Ok(prepared) => Ok(!prepared.params().is_empty()),
        Err(e) if sql_state(&e) == Some("42P18") => Ok(true),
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

pub type VirtualIndexStatements = fn(Option<&str>, &dyn culprit_model::Dialect) -> Result<(String, String)>;

pub struct VirtualIndexes {
    pub namespace: PlannerRead<Option<String>>,
    pub statements: VirtualIndexStatements,
    pub candidate: fn(&str, &culprit_model::dialect::GrammarProfile) -> Result<String>,
    pub created_names: fn(&str, &[Row]) -> Result<Vec<String>>,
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
        && culprit_model::sql::leading_keyword(statement)
            .is_some_and(|k| matches!(k.as_str(), "select" | "with" | "values" | "table"));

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
    use culprit_model::error_detail::CollectionStop;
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

    /// The server confirms each stop with the same code. The engine and the kind of statement decide what that proves.
    #[tokio::test]
    async fn a_person_reads_what_their_stopped_statement_left() {
        use culprit_model::error::{DatabaseFailure, FailureClass};
        use culprit_pgwire::scripted_server::{Reply, Server};
        let (rolled_back, check) = (
            "The server rolled this statement back. Only what it did outside its own transaction can remain, for example \
             on another server.",
            "The change may have been made, all of it or a part. Check that before you run it again.",
        );
        let stopped = "The statement was stopped before it had finished.";
        let change = "UPDATE stock SET amount = 1";
        let told = |error: &Error| format!("{} {}", error.message, error.hint.as_deref().unwrap_or("-"));
        let started = |engine: culprit_model::EngineId, reply: Reply| async move {
            let is_mine = |sql: &str| sql.contains("stock");
            let server = Server::start(move |sql| if is_mine(sql) { reply.clone() } else { Reply::Empty }).await;
            let connector = crate::connect::loopback_of(engine, server.port);
            (server, SqlExecutor::with_connector(&ConnectionSpec::default(), connector))
        };
        for (engine, statement, left) in [
            (engine_ids::POSTGRES, change, rolled_back),
            (engine_ids::POSTGRES, "CALL move_stock()", check),
            (engine_ids::YUGABYTE, change, check),
        ] {
            let (server, executor) = started(engine.clone(), Reply::RunUntilStopped).await;
            let run = executor.execute(statement, 10);
            let error = culprit_read::stoppable(server.statement_started(), run).await.unwrap().unwrap_err();
            assert_eq!(told(&error), format!("{stopped} {left}"), "{engine}: {statement}");
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
            let run = executor.run("SELECT * FROM stock", 10);
            let error = culprit_read::stoppable(server.statement_started(), run).await.unwrap().unwrap_err();
            assert_eq!(told(&error), format!("{stopped} -"), "{engine}: a read has nothing to undo");

            // Somebody else had it stopped, long before its limit.
            let (_server, executor) = started(engine.clone(), Reply::Refuse("57014")).await;
            let error = executor.execute(statement, 10).await.unwrap_err();
            let words = told(&error);
            assert!(words.starts_with("The server stopped the statement after ") && words.ends_with(left), "{words}");
            let class = error.diagnostic().unwrap().class;
            let class = class.unwrap();
            assert!(matches!(class, FailureClass::Database { kind: DatabaseFailure::Cancelled, .. }), "{class:?}");
        }
        // Nobody confirmed the end, so nothing is said about it.
        let (server, executor) = started(engine_ids::POSTGRES, Reply::RefuseStops).await;
        let run = executor.execute(change, 10);
        let error = culprit_read::stoppable(server.statement_started(), run).await.unwrap().unwrap_err();
        assert_eq!(told(&error), told(&CollectionStop::CancellationUnconfirmed.error()));
    }

    /// The server's error proves that a statement has ended. How long the session then needs says nothing about it.
    #[tokio::test]
    async fn a_person_reads_how_their_statement_ended_although_the_session_gets_ready_late_or_never() {
        use culprit_pgwire::{
            READY_AFTER_ERROR,
            scripted_server::{Reply, Server},
        };
        use culprit_protocol::SourceShutdown;
        use std::time::Duration;
        // Longer than a session has to close after a stop without an answer.
        const LATER: Duration = Duration::from_millis(1_500);
        let change = "UPDATE stock SET amount = 1";
        let check = "The change may have been made, all of it or a part. Check that before you run it again.";
        for later in [LATER, Duration::MAX] {
            let server = Server::start(move |sql| match sql {
                sql if sql.contains("stock") => Reply::ReadyAfter(later, Reply::RunUntilStopped.into()),
                sql if sql.contains("secret") => Reply::ReadyAfter(later, Reply::Refuse("42501").into()),
                _ => Reply::Empty,
            })
            .await;
            let connector = crate::connect::loopback_of(engine_ids::YUGABYTE, server.port);
            let executor = SqlExecutor::with_connector(&ConnectionSpec::default(), connector.clone());
            let run = executor.execute(change, 10);
            let error = culprit_read::stoppable(server.statement_started(), run).await.unwrap().unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled, "{later:?}: {error:?}");
            assert_eq!(error.message, "The statement was stopped before it had finished.");
            assert_eq!(error.hint.as_deref(), Some(check), "how it ended says nothing about what it did");
            assert_eq!(server.stops(), ["asked"], "{later:?}");

            let started = Instant::now();
            let error = executor.execute("DELETE FROM secret", 10).await.unwrap_err();
            assert_eq!(error.code, culprit_model::ErrorCode::PermissionDenied, "{later:?}: {error:?}");
            assert!(started.elapsed() < READY_AFTER_ERROR + Duration::from_secs(1), "{later:?}");
            assert_eq!(server.stops(), ["asked"], "{later:?}: nothing ran that somebody could stop");
            if later == Duration::MAX {
                server.left_behind().await;
            }
            assert_eq!(connector.source_shutdown(), SourceShutdown::Quiescent, "{later:?}");
            executor.run("SELECT 1", 10).await.unwrap();
        }
        // A connection that is lost after the error leaves the same doubt as before.
        let server = Server::start(|sql| match sql.contains("stock") {
            true => Reply::RefuseAndLeave("57P01"),
            false => Reply::Empty,
        })
        .await;
        let connector = crate::connect::loopback_of(engine_ids::YUGABYTE, server.port);
        let executor = SqlExecutor::with_connector(&ConnectionSpec::default(), connector.clone());
        let error = executor.execute(change, 10).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(connector.source_shutdown(), SourceShutdown::Unconfirmed);
    }

    #[tokio::test]
    async fn production_explain_analyze_refuses_non_reads_before_dialing_for_every_wire_owner() {
        use culprit_model::{Engine, ErrorCode, plan::NoNativePlanFacts};
        use culprit_protocol::connection::{ConnectionEndpoint, ConnectionTransport};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct CountingRoute(AtomicUsize);
        #[async_trait::async_trait]
        impl ConnectionTransport for CountingRoute {
            async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(Error::new(ErrorCode::ConnectionFailed, "dialed"))
            }
        }

        fn unreachable_decode(_: &str, _: PlanKind, _: &str, _: Engine) -> Result<PlanWire<NoNativePlanFacts>> {
            unreachable!("transport fails before decoding")
        }

        let roster = crate::fixture::roster();
        for id in [engine_ids::POSTGRES, engine_ids::YUGABYTE] {
            let owner = roster.require(&id).unwrap();
            let route = Arc::new(CountingRoute(AtomicUsize::new(0)));
            let spec = ConnectionSpec {
                engine: Some(id.clone()),
                host: "db.example.test".into(),
                environment: Environment::Production,
                transport: Some(route.clone()),
                ..Default::default()
            };
            let connector = Connector::new_in(&spec, owner, crate::policy::fixture(id.clone())).unwrap();
            let executor = SqlExecutor::with_connector(&spec, connector);
            for statement in [
                "UPDATE orders SET total = 0",
                "DELETE FROM orders",
                "SELECT * FROM orders FOR UPDATE",
                "SELECT pg_advisory_lock(1)",
                "SELECT set_config('work_mem', '64MB', false)",
            ] {
                let error = executor
                    .explain(statement, ExplainMode::Analyze, unreachable_decode)
                    .await
                    .err()
                    .unwrap_or_else(|| panic!("{id}: must refuse `{statement}`"));
                assert_eq!(error.code, ErrorCode::PermissionDenied, "{id}: {statement}");
                assert_eq!(route.0.load(Ordering::SeqCst), 0, "{id}: dialed for `{statement}`");
            }

            let read_err = executor
                .explain("SELECT 1", ExplainMode::Analyze, unreachable_decode)
                .await
                .err()
                .expect("transport stops read");
            assert_eq!(read_err.code, ErrorCode::ConnectionFailed, "{id}: read analyze should reach transport");
            assert_eq!(route.0.swap(0, Ordering::SeqCst), 1, "{id}");

            let estimated_err = executor
                .explain("UPDATE orders SET total = 0", ExplainMode::Estimated, unreachable_decode)
                .await
                .err()
                .expect("transport stops estimated");
            assert_eq!(estimated_err.code, ErrorCode::ConnectionFailed, "{id}: estimated plan should reach transport");
            assert_eq!(route.0.swap(0, Ordering::SeqCst), 1, "{id}");

            let dev_spec = ConnectionSpec { environment: Environment::Development, ..spec };
            let dev_connector = Connector::new_in(&dev_spec, owner, crate::policy::fixture(id.clone())).unwrap();
            let dev_executor = SqlExecutor::with_connector(&dev_spec, dev_connector);
            let dev_err = dev_executor
                .explain("UPDATE orders SET total = 0", ExplainMode::Analyze, unreachable_decode)
                .await
                .err()
                .expect("transport stops non-production analyze");
            assert_eq!(
                dev_err.code,
                ErrorCode::ConnectionFailed,
                "{id}: non-production analyze should reach transport"
            );
            assert_eq!(route.0.load(Ordering::SeqCst), 1, "{id}");
        }
    }
}
