use super::failure::{MAX_STATEMENT_BYTES, qualified_timestamp};
use super::looked_up::{self, LookedUp};
use super::{LogFailure, NativeLogLimits, NativeLogProblem, OwnDeadlock};
use culprit_model::{
    ClientName, GrammarProfile, Result,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::CollectionStop;
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) const CSV_FIELDS: [&str; 26] = [
    "timestamp",
    "user",
    "dbname",
    "pid",
    "connection_from",
    "session_id",
    "line_num",
    "ps",
    "session_start",
    "vxid",
    "txid",
    "error_severity",
    "state_code",
    "message",
    "detail",
    "hint",
    "internal_query",
    "internal_position",
    "context",
    "statement",
    "cursor_position",
    "location",
    "application_name",
    "backend_type",
    "leader_pid",
    "query_id",
];

pub(super) fn known_field(name: &str) -> bool {
    CSV_FIELDS.contains(&name) || matches!(name, "remote_host" | "remote_port")
}

/// Native/private parser output. A message, its detail and its context can hold values and must not be exported
/// unchanged; the ingestion adapter owns privacy policy and uses DefinitionPayload::sql for retained SQL.
#[derive(Clone, Debug, PartialEq)]
pub struct LogRecord {
    pub position: u32,
    pub timestamp: String,
    pub timestamp_utc: Option<String>,
    /// As the log has it, see [`OwnDeadlock::sql_state`].
    pub sql_state: String,
    pub severity: Option<String>,
    pub database: Option<String>,
    pub process_id: Option<String>,
    pub session_id: Option<String>,
    pub session_start: Option<String>,
    pub session_line_number: Option<String>,
    pub virtual_transaction_id: Option<String>,
    pub transaction_id: Option<String>,
    pub query_id: Option<String>,
    pub leader_process_id: Option<String>,
    pub backend_type: Option<String>,
    pub client: ActivityClient,
    pub connection_from: Option<String>,
    pub remote_port: Option<String>,
    pub message: Option<String>,
    pub detail: Option<String>,
    pub context: Option<String>,
    pub statement: Option<String>,
}
impl LogRecord {
    /// Consume private parser output into the safe export contract. Free-form diagnostics are deliberately omitted,
    /// and retained SQL uses the same redaction boundary as ordinary collected definitions.
    pub fn into_failure<Own: OwnDeadlock>(self) -> Result<LogFailure<Own>> {
        let statement = self.statement_payload(Own::grammar());
        let sql_state = Own::sql_state(&self.sql_state).to_owned();
        // Missing or unparsed native DETAIL retains the deadlock condition without inventing graph participants.
        let deadlock = Own::read(&self);
        let mut observation = LogFailure {
            position: self.position,
            timestamp: self.timestamp,
            timestamp_utc: self.timestamp_utc,
            sql_state,
            severity: self.severity,
            database: self.database,
            process_id: self.process_id,
            session_id: self.session_id,
            session_start: self.session_start,
            session_line_number: self.session_line_number,
            virtual_transaction_id: self.virtual_transaction_id,
            transaction_id: self.transaction_id,
            query_id: self.query_id,
            leader_process_id: self.leader_process_id,
            backend_type: self.backend_type,
            client: self.client,
            statement,
            deadlock: None,
        };
        if !observation.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        observation.deadlock = deadlock;
        if !observation.is_valid() {
            // Only a deadlock has a graph. Graph qualification is separate from the positive native SQLSTATE.
            // Unsupported DETAIL must never discard a valid failure condition, its native context or its separately
            // redacted statement.
            observation.deadlock = None;
        }
        Ok(observation)
    }

    fn statement_payload(&self, grammar: &GrammarProfile) -> DefinitionPayload {
        let Some(statement) = &self.statement else {
            return DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        };
        let mut shown = match self.looked_up() {
            LookedUp::Nothing => return DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotUnderstood },
            LookedUp::EveryName => DefinitionPayload::sql_with_grammar(statement, grammar),
            LookedUp::Only { table } => looked_up::with_only(table, statement, grammar),
        };
        shown.cut_to(MAX_STATEMENT_BYTES);
        shown
    }

    /// How much of the statement meant something to the server. Where it didn't look, a value can stand where a name should,
    /// and the masking leaves names readable: half of `'O'Brien'` after a syntax error, or `Mary` in `name = Mary`, which
    /// is a column then. Class 42 has the errors of reading a statement and of looking up its names, so a code of it hides
    /// the statement unless it stands here.
    /// https://www.postgresql.org/docs/current/errcodes-appendix.html
    fn looked_up(&self) -> LookedUp<'_> {
        let message = self.message.as_deref().unwrap_or_default();
        let knew_every_name = match self.sql_state.as_str() {
            // The login lacks a right.
            "42501" => true,
            // Two types don't fit together. But `Smith (2)` without its quotes is a function that doesn't exist, and the
            // server has one code for both.
            "42883" => message.starts_with("operator does not exist"),
            // The server looks for the tables before it looks at any column. It has the same code for
            // `mary.smith@example.com` without its quotes, which is a column of the table `mary`.
            "42P01" => {
                let missing =
                    message.strip_prefix("relation \"").and_then(|rest| rest.strip_suffix("\" does not exist"));
                return missing.map_or(LookedUp::Nothing, |table| LookedUp::Only { table });
            }
            // Somebody changed a table under a prepared statement. A name of four parts, such as `www.shop.example.com`
            // without its quotes, has the same code.
            "0A000" => message.ends_with("cached plan must not change result type"),
            // The transaction had failed before, or there is no such schema. Nobody looked up the other names.
            "25P02" | "3F000" => false,
            code => !code.starts_with("42"),
        };
        if knew_every_name { LookedUp::EveryName } else { LookedUp::Nothing }
    }
}

type Fields = BTreeMap<String, Value>;

/// These can have any length, because they repeat a statement or a value. The server keeps every other field short.
const TEXTS: [&str; 5] = ["message", "detail", "hint", "internal_query", "context"];

/// Leave out the longest texts until the record keeps to the limits. So a long text takes neither its failure nor the
/// records behind it with it.
fn leave_out_long_texts(fields: &mut Fields, limits: NativeLogLimits) -> std::result::Result<(), NativeLogProblem> {
    loop {
        let lengths = fields.iter().map(|(name, value)| (value.as_str().map_or(0, str::len), name));
        let (longest, name) = lengths.clone().max().ok_or(NativeLogProblem::MalformedRecord)?;
        let problem = if longest > limits.field_bytes {
            NativeLogProblem::FieldBytes
        } else if lengths.map(|(length, _)| length).sum::<usize>() > limits.record_bytes {
            NativeLogProblem::RecordBytes
        } else {
            return Ok(());
        };
        let name = name.clone();
        if !TEXTS.contains(&name.as_str()) {
            return Err(problem);
        }
        fields.remove(&name);
    }
}

#[derive(Clone, Copy)]
enum IntegerKind {
    Process,
    Line,
    Transaction,
    Query,
    Port,
}
impl IntegerKind {
    fn accepts(self, value: &str) -> bool {
        match self {
            Self::Process => value.parse::<i32>().is_ok_and(|value| value >= 0),
            Self::Line => value.parse::<i64>().is_ok_and(|value| value > 0),
            Self::Transaction => value.parse::<u32>().is_ok(),
            Self::Query => value.parse::<i64>().is_ok(),
            Self::Port => value.parse::<u16>().is_ok(),
        }
    }
}

fn optional_text(fields: &Fields, key: &'static str) -> std::result::Result<Option<String>, NativeLogProblem> {
    match fields.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.is_empty() => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        _ => Err(NativeLogProblem::InvalidField(key.into())),
    }
}

fn integer(
    fields: &Fields,
    key: &'static str,
    kind: IntegerKind,
) -> std::result::Result<Option<String>, NativeLogProblem> {
    let value = match fields.get(key) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(value)) if value.is_empty() => return Ok(None),
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) if value.is_u64() || value.is_i64() => value.to_string(),
        _ => return Err(NativeLogProblem::InvalidField(key.into())),
    };
    if value.len() <= 20 && kind.accepts(&value) {
        Ok(Some(value))
    } else {
        Err(NativeLogProblem::InvalidField(key.into()))
    }
}

/// The CSV log has the host and the port in one field. A connection over a socket of the server has no port.
fn host_of(connection_from: &str) -> &str {
    match connection_from.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => connection_from,
    }
}

pub(super) fn decode(
    mut fields: Fields,
    limits: NativeLogLimits,
) -> std::result::Result<Option<LogRecord>, NativeLogProblem> {
    // jsonlog omits the zero-valued successful-completion code. csvlog writes it explicitly.
    if !fields.contains_key("state_code")
        && matches!(fields.get("error_severity").and_then(Value::as_str), Some("DEBUG" | "LOG" | "INFO" | "NOTICE"))
    {
        return Ok(None);
    }
    let sql_state =
        optional_text(&fields, "state_code")?.ok_or_else(|| NativeLogProblem::InvalidField("state_code".into()))?;
    if sql_state.len() != 5 || !sql_state.bytes().all(|value| value.is_ascii_digit() || value.is_ascii_uppercase()) {
        return Err(NativeLogProblem::InvalidField("state_code".into()));
    }
    if matches!(&sql_state[..2], "00" | "01" | "02") {
        return Ok(None);
    }
    // Its beginning is kept, however long it is.
    let statement = optional_text(&fields, "statement")?;
    fields.remove("statement");
    leave_out_long_texts(&mut fields, limits)?;
    let timestamp =
        optional_text(&fields, "timestamp")?.ok_or_else(|| NativeLogProblem::InvalidField("timestamp".into()))?;
    let process_id = integer(&fields, "pid", IntegerKind::Process)?;
    let detail = optional_text(&fields, "detail")?;
    let context = optional_text(&fields, "context")?;
    let connection_from = optional_text(&fields, "connection_from")?;
    let host = optional_text(&fields, "remote_host")?.or_else(|| Some(host_of(connection_from.as_deref()?).to_owned()));
    Ok(Some(LogRecord {
        position: 0,
        timestamp_utc: qualified_timestamp(&timestamp),
        timestamp,
        sql_state,
        severity: optional_text(&fields, "error_severity")?,
        database: optional_text(&fields, "dbname")?,
        process_id,
        session_id: optional_text(&fields, "session_id")?,
        session_start: optional_text(&fields, "session_start")?,
        session_line_number: integer(&fields, "line_num", IntegerKind::Line)?,
        virtual_transaction_id: optional_text(&fields, "vxid")?,
        transaction_id: integer(&fields, "txid", IntegerKind::Transaction)?,
        query_id: integer(&fields, "query_id", IntegerKind::Query)?,
        leader_process_id: integer(&fields, "leader_pid", IntegerKind::Process)?,
        backend_type: optional_text(&fields, "backend_type")?,
        client: ActivityClient {
            application: optional_text(&fields, "application_name")?.map(ClientName::from),
            user: optional_text(&fields, "user")?.map(ClientName::from),
            host: host.map(ClientName::from),
        },
        connection_from,
        remote_port: integer(&fields, "remote_port", IntegerKind::Port)?,
        message: optional_text(&fields, "message")?,
        detail,
        context,
        statement,
    }))
}
