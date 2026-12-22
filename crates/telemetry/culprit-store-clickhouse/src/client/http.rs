use super::{ClickHouseConfig, Credentials, MAX_QUERY_ROWS, QueryRequest, transport};
#[cfg(feature = "write")]
use super::{InsertData, Submission};
use crate::response::{self, QueryTable};
#[cfg(feature = "write")]
use crate::schema::quote;
#[cfg(feature = "write")]
use culprit_model::error::{DatabaseCode, DatabaseFailure};
#[cfg(feature = "write")]
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{
    Result,
    error::{FailureClass, HttpFailure},
    locate_error,
};
#[cfg(feature = "write")]
use std::io::Read;
use std::{sync::OnceLock, time::Duration};
const MAX_EXECUTION_SECONDS: u32 = 30;
const MAX_THREADS: u32 = 2;
const MAX_READ_ROWS: u32 = 1_000_000;
const MAX_READ_BYTES: u32 = 256 * 1024 * 1024;
const MAX_MEMORY_BYTES: u32 = 256 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(45);
#[cfg(feature = "write")]
const MAX_ACKNOWLEDGEMENT_BYTES: u64 = 64 * 1024;

fn request(
    origin: &str,
    config: &ClickHouseConfig,
    credentials: &Credentials,
    id: &str,
) -> ureq::RequestBuilder<ureq::typestate::WithBody> {
    agent(origin)
        .post(format!("{origin}/"))
        .header("X-ClickHouse-User", &credentials.username)
        .header("X-ClickHouse-Key", credentials.password.expose_secret())
        .header("Content-Type", "application/octet-stream")
        .header("Accept-Encoding", "identity")
        .query("database", &config.database)
        .query("query_id", id)
        .query("max_execution_time", MAX_EXECUTION_SECONDS.to_string())
        .query("timeout_overflow_mode", "throw")
        .query("max_memory_usage", MAX_MEMORY_BYTES.to_string())
        .query("max_threads", MAX_THREADS.to_string())
        .query("wait_end_of_query", "1")
        .query("send_progress_in_http_headers", "0")
}
pub(super) fn query(
    origin: &str,
    config: &ClickHouseConfig,
    credentials: &Credentials,
    id: &str,
    sequential_reads: bool,
    input: QueryRequest,
) -> Result<QueryTable> {
    let mut request = request(origin, config, credentials, id)
        .query("readonly", "1")
        .query("max_result_rows", MAX_QUERY_ROWS.to_string())
        .query("max_result_bytes", input.byte_limit.to_string())
        .query("result_overflow_mode", "throw")
        .query("read_overflow_mode", "throw")
        .query("max_rows_to_read", MAX_READ_ROWS.to_string())
        .query("max_bytes_to_read", MAX_READ_BYTES.to_string())
        .query("cancel_http_readonly_queries_on_client_close", "1")
        .query("output_format_json_quote_64bit_integers", "0");
    if sequential_reads {
        request = request.query("select_sequential_consistency", "1");
    }
    for (name, value) in &input.parameters {
        request = request.query(format!("param_{name}"), escaped(value));
    }
    let mut response =
        request.send(format!("/* culprit */ {} FORMAT JSONCompact", input.text)).map_err(|_| transport())?;
    if response.status().as_u16() != 200 {
        let received_at = chrono::Utc::now();
        let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
        let failure = HttpFailure::classify(response.status().as_u16(), retry_after, received_at);
        return Err(locate_error!(transport()).with_class(FailureClass::Http(failure)));
    }
    if response.headers().get("Content-Encoding").is_some_and(|v| v != "identity") {
        return Err(locate_error!(transport()));
    }
    let bytes =
        response.body_mut().with_config().limit(input.byte_limit as u64).read_to_vec().map_err(|_| transport())?;
    response::parse(&bytes, &input.columns, input.row_limit, input.byte_limit)
}
#[cfg(feature = "write")]
pub(super) fn insert(
    origin: &str,
    config: &ClickHouseConfig,
    credentials: &Credentials,
    id: &str,
    table: &str,
    data: InsertData,
    policy: crate::ingestion::WritePolicy,
) -> Result<Submission> {
    let bytes = data.bytes();
    let mut request = request(origin, config, credentials, id)
        .header("Content-Length", bytes.to_string())
        .query("query", format!("/* culprit */ INSERT INTO {} FORMAT JSONEachRow", quote(table)))
        .query("async_insert", "0")
        .query("date_time_input_format", "best_effort")
        .query("input_format_skip_unknown_fields", "0")
        .query("input_format_allow_errors_num", "0")
        .query("input_format_allow_errors_ratio", "0")
        .query("input_format_null_as_default", "0");
    if let Some(quorum) = policy.insert_quorum {
        request = request
            .query("insert_quorum", quorum.to_string())
            .query("insert_quorum_timeout", "30000")
            .query("insert_quorum_parallel", "0");
    }
    let result = match &data {
        InsertData::Control(bytes) => request.send(bytes),
        InsertData::Batch(batch) => {
            let file = std::fs::File::open(batch.path()).map_err(|_| transport())?;
            if !file.metadata().map_err(|_| transport())?.is_file()
                || file.metadata().map_err(|_| transport())?.len() != bytes
            {
                return Err(DeliveryProblem::Integrity.error());
            }
            request.send(ureq::SendBody::from_owned_reader(file.take(bytes)))
        }
    };
    let mut response = match result {
        Ok(response) => response,
        Err(_) => return Ok(Submission::Unknown),
    };
    if response.status().as_u16() != 200 {
        return match refused_before_writing(response.headers(), id) {
            Some(reason) => Err(locate_error!(transport()).with_class(reason)),
            None => Ok(Submission::Unknown),
        };
    }
    let reply = match response.body_mut().with_config().limit(MAX_ACKNOWLEDGEMENT_BYTES).read_to_vec() {
        Ok(reply) => reply,
        Err(_) => return Ok(Submission::Unknown),
    };
    // Errors can arrive after HTTP 200. Any nonempty acknowledgement remains ambiguous and requires readback.
    Ok(if reply.iter().all(u8::is_ascii_whitespace) { Submission::Accepted } else { Submission::Unknown })
}
/// Why ClickHouse refused a write that it never began, or `None` when rows may have been stored. The status and the
/// code alone can't tell: a bad row or a failing view gives the same ones after earlier rows went in. ClickHouse counts
/// rows on their way to the table, so its own answer with both counters at zero proves that none did.
/// The body isn't part of the reason, because it can quote the rows and the user's name.
#[cfg(feature = "write")]
fn refused_before_writing(headers: &ureq::http::HeaderMap, id: &str) -> Option<FailureClass> {
    const UNKNOWN_STATUS_OF_INSERT: u32 = 319;
    let header = |name: &str| headers.get(name).map(|value| value.to_str().unwrap_or_default());
    let code = header("X-ClickHouse-Exception-Code")?.parse().ok()?;
    let summary: serde_json::Value = serde_json::from_str(header("X-ClickHouse-Summary")?).ok()?;
    if code == UNKNOWN_STATUS_OF_INSERT
        || summary["read_rows"] != "0"
        || summary["written_rows"] != "0"
        // A failed sign-in is answered before the query gets its id.
        || header("X-ClickHouse-Query-Id").is_some_and(|answered| answered != id)
    {
        return None;
    }
    let kind = match code {
        164 | 192..=194 | 497 | 516 => DatabaseFailure::Permission,
        60 | 81 => DatabaseFailure::MissingObject,
        _ => DatabaseFailure::Other,
    };
    Some(FailureClass::Database { kind, code: Some(DatabaseCode::Number(code)) })
}
fn escaped(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            '\0' => escaped.push_str("\\0"),
            character => escaped.push(character),
        }
    }
    escaped
}
fn agent(origin: &str) -> &'static ureq::Agent {
    static SECURE: OnceLock<ureq::Agent> = OnceLock::new();
    static LOOPBACK: OnceLock<ureq::Agent> = OnceLock::new();
    let secure = origin.starts_with("https://");
    let cell = if secure { &SECURE } else { &LOOPBACK };
    cell.get_or_init(|| culprit_http::direct_agent(secure, TIMEOUT))
}
