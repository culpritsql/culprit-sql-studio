use super::*;
use culprit_model::error::{Error, Result};

use rmcp::model::JsonObject;
use tokio::sync::mpsc;

/// Distinguish an argument refusal from an operational error, including an operation that returns InvalidInput.
#[derive(Debug)]
pub(crate) enum ToolFailure {
    InvalidArguments(Error),
    Operation(Error),
    RouteOperation(AgentReadFailure),
}

impl ToolFailure {
    pub(super) fn into_error(self) -> Error {
        self.into_failure().into_error()
    }

    pub(crate) fn into_failure(self) -> AgentReadFailure {
        match self {
            Self::Operation(error) | Self::InvalidArguments(error) => AgentReadFailure::Ordinary(error),
            Self::RouteOperation(failure) => failure,
        }
    }
}

impl From<AgentReadFailure> for ToolFailure {
    fn from(failure: AgentReadFailure) -> Self {
        Self::RouteOperation(failure)
    }
}

impl From<Error> for ToolFailure {
    fn from(error: Error) -> Self {
        Self::Operation(error)
    }
}

pub(super) type ToolResult<T> = Result<T, ToolFailure>;

fn invalid_arguments() -> ToolFailure {
    ToolFailure::InvalidArguments(Error::invalid(culprit_model::t!("mcp.error.invalid_arguments")))
}

pub(super) fn validate_argument<T, E>(result: Result<T, E>) -> ToolResult<T> {
    result.map_err(|_| invalid_arguments())
}

/// Bound the whole SQL submission while it is still borrowed JSON. This also protects
/// direct tool calls, which do not pass through the stdio transport's frame limit.
fn check_sql_limits(arguments: &Value) -> ToolResult<()> {
    use culprit_model::sql::lexer::{MAX_SQL_BYTES, MAX_SQL_STATEMENTS};

    let sql = arguments.get("sql").and_then(Value::as_str).unwrap_or_default();
    let mut remaining = MAX_SQL_BYTES.checked_sub(sql.len()).ok_or_else(invalid_arguments)?;
    if let Some(indexes) = arguments.get("with_indexes").and_then(Value::as_array) {
        // The main statement occupies one slot.
        if indexes.len() >= MAX_SQL_STATEMENTS {
            return Err(invalid_arguments());
        }
        for index in indexes {
            let text = index.as_str().ok_or_else(invalid_arguments)?;
            remaining = remaining.checked_sub(text.len()).ok_or_else(invalid_arguments)?;
        }
    }
    Ok(())
}

pub(super) fn validate_timestamp(timestamp: Option<&str>) -> ToolResult<()> {
    if timestamp.is_some_and(|text| culprit_model::changes::epoch(text).is_none()) {
        Err(invalid_arguments())
    } else {
        Ok(())
    }
}

pub(super) fn args<T: serde::de::DeserializeOwned + JsonSchema + 'static>(value: Value) -> ToolResult<T> {
    decode(&value, invalid_arguments)
}

/// Serde also accepts positional structs and externally tagged unit variants. Enforce the JSON representation
/// advertised by the same argument type first. Core still validates the contents of opaque object tokens.
pub(super) fn decode<T: serde::de::DeserializeOwned + JsonSchema + 'static, E>(
    value: &Value,
    invalid: impl FnOnce() -> E,
) -> Result<T, E> {
    let schema = schema_for_type::<T>();
    let fields = schema.get("properties").and_then(Value::as_object);
    if value.as_object().is_none_or(|args| {
        args.iter().any(|(key, value)| {
            fields.and_then(|fields| fields.get(key)).is_some_and(|field| !matches_shape(value, field, &schema))
        })
    }) {
        return Err(invalid());
    }
    T::deserialize(value).map_err(|_| invalid())
}

fn matches_shape(value: &Value, schema: &Value, root: &JsonObject) -> bool {
    if let Some(name) = schema["$ref"].as_str().and_then(|path| path.strip_prefix("#/$defs/")) {
        return root
            .get("$defs")
            .and_then(|defs| defs.get(name))
            .is_some_and(|schema| matches_shape(value, schema, root));
    }
    if let Some(choices) = schema["anyOf"].as_array() {
        return choices.iter().any(|choice| matches_shape(value, choice, root));
    }
    let is_type = |name: &str| match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" | "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    };
    if schema["enum"].as_array().is_some_and(|values| !values.contains(value)) {
        return false;
    }
    let allowed = &schema["type"];
    if allowed.as_str().is_some_and(|name| !is_type(name))
        || allowed.as_array().is_some_and(|types| !types.iter().filter_map(Value::as_str).any(is_type))
    {
        return false;
    }
    if let (Some(items), Some(values)) = (schema.get("items"), value.as_array()) {
        return values.iter().all(|value| matches_shape(value, items, root));
    }
    if let (Some(fields), Some(values)) = (schema["properties"].as_object(), value.as_object()) {
        return values.iter().all(|(key, value)| {
            fields
                .get(key)
                .map_or_else(|| schema["additionalProperties"] != false, |field| matches_shape(value, field, root))
        });
    }
    true
}

pub(crate) enum AuditFields {
    Connection(String),
    Statement(culprit_workspace::agent::AuditStatement),
}

/// Read the submitted connection from the decoded arguments. Tools with zero or two
/// connections have no single audit connection; their handlers validate each applicable name.
pub(super) trait ConnectionArgument {
    fn connection(&self) -> Option<&str>;
}

macro_rules! connection_argument {
    ($($argument:ty),+ $(,)?) => {
        $(impl ConnectionArgument for $argument {
            fn connection(&self) -> Option<&str> {
                Some(&self.connection)
            }
        })+
    };
}

connection_argument!(
    ConnectionArgs,
    DashboardArgs,
    DeadlocksArgs,
    WhatChangedArgs,
    EventsArgs,
    MarkArgs,
    VerifyArgs,
    ExportFindingArgs,
    ScanArgs,
    FindingsArgs,
    FindingArgs,
    TopArgs,
    QueryArgs,
    QueryPlanArgs,
    PlanInsightsArgs,
    ExplainArgs,
    SqlArgs,
    ProgressArgs,
    WaitsArgs,
    SchemaArgs,
    local_captures::LocalCaptureArgs,
);

impl ConnectionArgument for EmptyArgs {
    fn connection(&self) -> Option<&str> {
        None
    }
}

impl ConnectionArgument for DriftArgs {
    fn connection(&self) -> Option<&str> {
        None
    }
}

pub(crate) struct CallArguments {
    pub(super) value: Value,
    audit: Option<mpsc::UnboundedSender<AuditFields>>,
}

pub(super) struct PendingReceipt {
    connection: Option<String>,
    audit: Option<mpsc::UnboundedSender<AuditFields>>,
}

pub(super) struct EngineAdmission(Option<mpsc::UnboundedSender<AuditFields>>);

impl CallArguments {
    pub(crate) fn new(object: JsonObject, native: bool) -> (Self, mpsc::UnboundedReceiver<AuditFields>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (Self { value: Value::Object(object), audit: native.then_some(sender) }, receiver)
    }

    /// Stage one has no access to the workspace or its engines. Checked fields are staged privately. The pool releases them to the audit owner on admission.
    pub(super) fn prepare<T: serde::de::DeserializeOwned + JsonSchema + 'static + ConnectionArgument, V>(
        self,
        check: impl FnOnce(T) -> ToolResult<V>,
    ) -> ToolResult<(V, PendingReceipt)> {
        check_sql_limits(&self.value)?;
        let decoded: T = decode(&self.value, invalid_arguments)?;
        let name = if let Some(name) = decoded.connection() {
            validate_argument(culprit_workspace::store::validate_name(name))?;
            Some(name.to_owned())
        } else {
            None
        };
        let value = check(decoded)?;
        let receipt = PendingReceipt { connection: name, audit: self.audit };
        Ok((value, receipt))
    }

    pub(super) fn checked<T: serde::de::DeserializeOwned + JsonSchema + 'static + ConnectionArgument, V>(
        self,
        check: impl FnOnce(T) -> ToolResult<V>,
    ) -> ToolResult<V> {
        let (value, receipt) = self.prepare(check)?;
        receipt.admit()?;
        Ok(value)
    }

    pub(super) fn decode<T: serde::de::DeserializeOwned + JsonSchema + 'static + ConnectionArgument>(
        self,
    ) -> ToolResult<T> {
        self.checked(Ok)
    }
}

impl PendingReceipt {
    pub(super) fn admit(self) -> ToolResult<EngineAdmission> {
        if let (Some(audit), Some(name)) = (&self.audit, self.connection) {
            audit
                .send(AuditFields::Connection(name))
                .map_err(|_| culprit_model::error_detail::CollectionStop::Cancelled.error())?;
        }
        Ok(EngineAdmission(self.audit))
    }
}

impl EngineAdmission {
    /// Stage two uses only the actual visible connection's dialect. Publish SQL and indexes together after checking both.
    pub(super) fn statement<'a, T>(
        self,
        source: &AgentRead<'_>,
        engine: culprit_model::ResolvedEngine,
        text: &'a str,
        indexes: &[String],
        classify: impl FnOnce(&str, culprit_model::ResolvedEngine) -> T,
    ) -> ToolResult<(&'a str, T)> {
        let grammar = engine.grammar();
        let statement = validate_argument(culprit_model::sql::single_statement_for_grammar(text, grammar))?;
        for index in indexes {
            validate_argument(culprit_model::sql::single_statement_for_grammar(index, grammar))?;
            if !culprit_model::sql::creates_index_for_grammar(index, grammar) {
                return Err(ToolFailure::InvalidArguments(Error::invalid(culprit_model::t!(
                    "engine.execution.not_an_index"
                ))));
            }
        }
        let classification = classify(statement, engine);
        if let Some(audit) = self.0 {
            audit
                .send(AuditFields::Statement(source.audit_statement(text, indexes)?))
                .map_err(|_| culprit_model::error_detail::CollectionStop::Cancelled.error())?;
        }
        Ok((statement, classification))
    }

    pub(super) fn session_in(self, profile: &culprit_model::Profile, session: &str) -> ToolResult<()> {
        validate_argument(profile.validate_session_id(session))
    }
}

/// A selector is ready for route admission only after all mutually exclusive input fields agree.
pub(super) enum PlanSelector {
    Saved { id: String, plan: Option<String> },
    Sql(String),
}

impl PlanInsightsArgs {
    pub(super) fn selection(self) -> ToolResult<(String, PlanSelector)> {
        let selector = match (self.query_id, self.plan_id, self.sql) {
            (Some(id), plan, None) => PlanSelector::Saved { id, plan },
            (None, None, Some(sql)) => PlanSelector::Sql(sql),
            _ => {
                return Err(ToolFailure::InvalidArguments(
                    Error::invalid(culprit_model::t!("mcp.error.plan_insights_args"))
                        .with_hint(culprit_model::t!("mcp.error.plan_insights_args_hint")),
                ));
            }
        };
        Ok((self.connection, selector))
    }
}

impl WhatChangedArgs {
    pub(super) fn request(self) -> ToolResult<(String, culprit_workspace::changes::ChangeRequest)> {
        let request = culprit_workspace::changes::ChangeRequest {
            workload_population: self.workload_population.map(culprit_model::identity::NativeIdentity::new),
            since: self.since,
            recent_hours: self.recent_hours,
            min_executions: self.min_runs,
            ..Default::default()
        };
        validate_argument(request.validate())?;
        validate_timestamp(request.since.as_deref())?;
        Ok((self.connection, request))
    }
}

impl EventsArgs {
    pub(super) fn events(self) -> ToolResult<(String, culprit_workspace::EventsRequest)> {
        let request = culprit_workspace::EventsRequest {
            start: self.since,
            end: self.until,
            hours: self.hours,
            ..Default::default()
        };
        validate_argument(request.range())?;
        Ok((self.connection, request))
    }

    pub(super) fn cloud_metrics(mut self) -> ToolResult<(String, culprit_workspace::EventsRequest)> {
        const DEFAULT_CLOUD_HOURS: f64 = 24.0;
        if self.since.is_none() {
            self.hours.get_or_insert(DEFAULT_CLOUD_HOURS);
        }
        self.events()
    }
}

impl DeadlocksArgs {
    pub(super) fn period(self) -> ToolResult<(String, f64)> {
        const DEFAULT_DEADLOCK_HOURS: f64 = 24.0;
        let hours = self.since_hours.unwrap_or(DEFAULT_DEADLOCK_HOURS);
        validate_argument(culprit_workspace::window::validate_since_hours(hours))?;
        Ok((self.connection, hours))
    }
}

pub(super) enum WaitSelection {
    Live { seconds: u32 },
    Saved { window: Option<u32>, report_id: Option<String> },
}

impl WaitsArgs {
    pub(super) fn selection(self) -> ToolResult<(String, WaitSelection)> {
        const DEFAULT_SAMPLE_SECONDS: u32 = 10;
        let window = window_minutes(self.window.as_deref(), self.window_days)?;
        let seconds = self
            .seconds
            .map(|seconds| {
                validate_argument(culprit_workspace::window::WaitSampleDuration::agent(seconds))
                    .map(|duration| duration.seconds())
            })
            .transpose()?;
        let selection = if self.now.unwrap_or(false) {
            WaitSelection::Live { seconds: seconds.unwrap_or(DEFAULT_SAMPLE_SECONDS) }
        } else {
            WaitSelection::Saved { window, report_id: self.report_id }
        };
        Ok((self.connection, selection))
    }
}
