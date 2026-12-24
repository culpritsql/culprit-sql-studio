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

/// A wrong argument, by its name and by what its parser says about it. Neither repeats what was sent: a caller can put
/// anything into a value or into the name of an unknown argument.
pub(super) fn wrong(field: &str, reason: impl AsRef<str>) -> ToolFailure {
    ToolFailure::InvalidArguments(refusal(field, reason.as_ref()))
}

fn refusal(field: &str, reason: &str) -> Error {
    Error::invalid(culprit_model::t!("mcp.error.argument", field = field, reason = reason))
}

/// Refuse `field` for the reason that its parser gives. The parser hides the value in its reason.
pub(super) fn validate_argument<T>(field: &str, result: Result<T>) -> ToolResult<T> {
    result.map_err(|refused| {
        let Error { message, hint, detail, .. } = refused;
        let mut error = refusal(field, &message);
        error.hint = hint;
        error.detail = detail;
        ToolFailure::InvalidArguments(error)
    })
}

/// Bound the whole SQL submission while it is still borrowed JSON. This also protects
/// direct tool calls, which do not pass through the stdio transport's frame limit.
fn check_sql_limits(arguments: &Value) -> ToolResult<()> {
    use culprit_model::{
        format,
        sql::lexer::{MAX_SQL_BYTES, MAX_SQL_STATEMENTS},
    };

    let too_much = |field| {
        let (bytes, statements) = (format::bytes(MAX_SQL_BYTES as f64), format::count(MAX_SQL_STATEMENTS as f64));
        wrong(field, culprit_model::t!("mcp.error.argument.sql", bytes = bytes, statements = statements))
    };
    let sql = arguments.get("sql").and_then(Value::as_str).unwrap_or_default();
    let mut remaining = MAX_SQL_BYTES.checked_sub(sql.len()).ok_or_else(|| too_much("sql"))?;
    if let Some(indexes) = arguments.get("with_indexes").and_then(Value::as_array) {
        // The main statement occupies one slot.
        if indexes.len() >= MAX_SQL_STATEMENTS {
            return Err(too_much("with_indexes"));
        }
        for index in indexes.iter().filter_map(Value::as_str) {
            remaining = remaining.checked_sub(index.len()).ok_or_else(|| too_much("with_indexes"))?;
        }
    }
    Ok(())
}

/// Check a moment that a caller wrote, with the parser that will read it.
pub(super) fn validate_time(field: &str, text: Option<&str>, reads: impl Fn(&str) -> bool) -> ToolResult<()> {
    match text {
        Some(text) if !reads(text) => Err(wrong(field, culprit_model::t!("mcp.error.argument.time"))),
        _ => Ok(()),
    }
}

fn is_time(text: &str) -> bool {
    culprit_model::parse_utc_instant(text).is_ok()
}

pub(super) fn args<T: serde::de::DeserializeOwned + JsonSchema + 'static>(value: Value) -> ToolResult<T> {
    decode(&value)
}

/// Serde also accepts positional structs and externally tagged unit variants. Enforce the JSON representation
/// advertised by the same argument type first. Core still validates the contents of opaque object tokens.
pub(super) fn decode<T: serde::de::DeserializeOwned + JsonSchema + 'static>(value: &Value) -> ToolResult<T> {
    let schema = schema_for_type::<T>();
    let invalid = || ToolFailure::InvalidArguments(Error::invalid(culprit_model::t!("mcp.error.invalid_arguments")));
    if !value.is_object() {
        return Err(invalid());
    }
    let schema = Value::Object(schema.as_ref().clone());
    check_fields(value, &schema, &schema, "")?;
    // Serde's own words can repeat the value.
    T::deserialize(value).map_err(|_| invalid())
}

/// Check the fields of an object by its schema. `within` is the path of the object, and empty for the arguments.
fn check_fields(value: &Value, schema: &Value, root: &Value, within: &str) -> ToolResult<()> {
    let (Some(fields), Some(values)) = (schema["properties"].as_object(), value.as_object()) else { return Ok(()) };
    let path = |name: &str| if within.is_empty() { name.to_owned() } else { format!("{within}.{name}") };
    for (name, value) in values {
        match fields.get(name) {
            Some(field) => check_shape(value, field, root, &path(name))?,
            None if schema["additionalProperties"] == false => {
                let known = fields.keys().map(|name| format!("`{}`", path(name))).collect::<Vec<_>>().join(", ");
                let message = culprit_model::t!("mcp.error.argument.unknown", fields = known);
                return Err(ToolFailure::InvalidArguments(Error::invalid(message)));
            }
            None => {}
        }
    }
    let required = schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str);
    match required.into_iter().find(|name| !values.contains_key(*name)) {
        Some(name) => {
            let message = culprit_model::t!("mcp.error.argument.missing", field = path(name));
            Err(ToolFailure::InvalidArguments(Error::invalid(message)))
        }
        None => Ok(()),
    }
}

/// Check one value by its schema, and say what the schema wants when it doesn't fit.
fn check_shape(value: &Value, schema: &Value, root: &Value, field: &str) -> ToolResult<()> {
    if let Some(name) = schema["$ref"].as_str().and_then(|path| path.strip_prefix("#/$defs/")) {
        return check_shape(value, &root["$defs"][name], root, field);
    }
    if let Some(choices) = schema["anyOf"].as_array() {
        if choices.iter().any(|choice| check_shape(value, choice, root, field).is_ok()) {
            return Ok(());
        }
        // An optional field advertises null beside its own shape, and the caller got that one wrong.
        let own = choices.iter().find(|choice| choice["type"] != "null").unwrap_or(&Value::Null);
        return check_shape(value, own, root, field);
    }
    let is_type = |name: &str| match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    };
    if let Some(choices) = schema["enum"].as_array()
        && !choices.contains(value)
    {
        let choices = choices.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
        return Err(wrong(field, culprit_model::t!("mcp.error.argument.choice", choices = choices)));
    }
    let types: Vec<&str> = match &schema["type"] {
        Value::String(name) => vec![name],
        Value::Array(names) => names.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    if !types.is_empty() && !types.iter().any(|name| is_type(name)) {
        let wanted = types.iter().find(|name| **name != "null").copied().unwrap_or_default();
        return Err(wrong(field, culprit_model::t!("mcp.error.argument.kind", kind = wanted)));
    }
    if let Some(number) = value.as_f64() {
        let unsigned = (schema["format"] == "uint32").then_some(f64::from(u32::MAX));
        let most = schema["maximum"].as_f64().or(unsigned);
        if let Some(least) = schema["minimum"].as_f64().filter(|least| number < *least) {
            let least = culprit_model::format::digits(least.to_string());
            return Err(wrong(field, culprit_model::t!("mcp.error.argument.least", least = least)));
        }
        if let Some(most) = most.filter(|most| number > *most) {
            let most = culprit_model::format::digits(most.to_string());
            return Err(wrong(field, culprit_model::t!("mcp.error.argument.most", most = most)));
        }
    }
    if schema.get("items").is_some() {
        return value
            .as_array()
            .into_iter()
            .flatten()
            .try_for_each(|value| check_shape(value, &schema["items"], root, field));
    }
    check_fields(value, schema, root, field)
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
    IndexAdviceArgs,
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
        let decoded: T = decode(&self.value)?;
        let name = if let Some(name) = decoded.connection() {
            validate_argument("connection", culprit_workspace::store::validate_name(name))?;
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
        engine: culprit_model::Engine,
        text: &'a str,
        indexes: &[String],
        classify: impl FnOnce(&str, culprit_model::Engine) -> T,
    ) -> ToolResult<(&'a str, T)> {
        let grammar = engine.grammar();
        let statement = validate_argument("sql", culprit_model::sql::single_statement_for_grammar(text, grammar))?;
        for index in indexes {
            validate_argument("with_indexes", culprit_model::sql::single_statement_for_grammar(index, grammar))?;
            if !culprit_model::sql::creates_index_for_grammar(index, grammar) {
                return Err(wrong("with_indexes", culprit_model::t!("mcp.error.argument.index")));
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
        // The engine's own reason quotes the id.
        profile
            .validate_session_id(session)
            .map_err(|_| wrong("session", culprit_model::t!("mcp.error.argument.session")))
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

impl MarkArgs {
    pub(super) fn validate(&self) -> ToolResult<()> {
        validate_argument("text", culprit_workspace::marks::validate(&self.text, None))?;
        validate_time("at", self.at.as_deref(), is_time)?;
        validate_argument("at", culprit_workspace::marks::validate(&self.text, self.at.as_deref()))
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
        validate_argument("workload_population", request.validate())?;
        validate_time("since", request.since.as_deref(), |text| culprit_model::changes::epoch(text).is_some())?;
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
        validate_time("since", request.start.as_deref(), is_time)?;
        validate_time("until", request.end.as_deref(), is_time)?;
        validate_argument(if request.start.is_some() { "since" } else { "hours" }, request.range())?;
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
        validate_argument("since_hours", culprit_workspace::window::validate_since_hours(hours))?;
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
                validate_argument("seconds", culprit_workspace::window::WaitSampleDuration::agent(seconds))
                    .map(|duration| duration.seconds())
            })
            .transpose()?;
        let now = self.now.unwrap_or(false);
        if now && (window.is_some() || self.report_id.is_some()) {
            return Err(wrong("now", culprit_model::t!("mcp.error.argument.now")));
        }
        if !now && seconds.is_some() {
            return Err(wrong("seconds", culprit_model::t!("mcp.error.argument.seconds")));
        }
        let selection = if now {
            WaitSelection::Live { seconds: seconds.unwrap_or(DEFAULT_SAMPLE_SECONDS) }
        } else {
            WaitSelection::Saved { window, report_id: self.report_id }
        };
        Ok((self.connection, selection))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wrong value names its argument, for every argument of every tool, and stays out of the answer.
    #[test]
    fn every_argument_is_named_when_its_shape_is_wrong() {
        const PRIVATE: &str = "private-argument-value";
        let mut checked = 0;
        for tool in ToolId::ALL {
            let schema = Value::Object(tool.input_schema().as_ref().clone());
            for (name, field) in schema["properties"].as_object().into_iter().flatten() {
                let object = field.to_string().contains("object");
                let value = if object { json!([PRIVATE]) } else { json!({ PRIVATE: PRIVATE }) };
                let refused = check_fields(&json!({ name: value }), &schema, &schema, "").unwrap_err().into_error();
                assert!(refused.message.starts_with(&format!("The argument `{name}` can't be used. ")), "{refused}");
                assert!(!refused.message.contains(PRIVATE) && refused.hint.is_none(), "{}: {refused}", tool.name());
                checked += 1;
            }
        }
        assert!(checked > 80, "{checked}");
    }

    #[test]
    fn a_nested_argument_is_named_with_its_path() {
        let schema = Value::Object(ToolId::Window.input_schema().as_ref().clone());
        let refused =
            |arguments: Value| check_fields(&arguments, &schema, &schema, "").unwrap_err().into_error().message;
        assert_eq!(
            refused(json!({"resource": {"namespace_id": 1}})),
            "The argument `resource.namespace_id` can't be used. It has to be text."
        );
        assert_eq!(refused(json!({"resource": {"database": "a"}})), "The argument `resource.namespace_id` is missing.");
    }
}
