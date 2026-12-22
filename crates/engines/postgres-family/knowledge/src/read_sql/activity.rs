//! Current request clocks and waits from the same activity row.

use super::{iso_micros, statements::NativeStatementText};
use culprit_model::{
    Result,
    identity::{ActivityKey, NativeActivityIdentity, NativeIdentity},
    plan::digest,
    time::canonical_time,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeRow};

/// Source-owned token bytes shared by PostgreSQL Activity and selected current-request readers.
/// The caller validates native PID and generation facts; no SQL text or query hash establishes this token.
pub fn statement_identity(pid: &str, backend_start: &str, query_start: &str) -> NativeIdentity {
    NativeIdentity::new(digest(format!("{pid}|{backend_start}|{query_start}").as_bytes()))
        .qualified("source", "pg_stat_activity")
        .qualified("basis", "backend-query-start")
}

/// The native session and request identity observed by either family member.
/// Keep native generation spelling intact: it participates in statement identity.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ActivityRow {
    pub key: ActivityKey,
    pub session_database: bool,
    pub database_oid: Option<String>,
    pub database: Option<String>,
    pub backend_type: Option<String>,
    pub username: Option<String>,
    pub application_name: Option<String>,
    pub host: Option<String>,
    pub state: String,
    pub wait: Option<String>,
    pub waiting_on_lock: Option<bool>,
    pub query_id: Option<String>,
    pub elapsed_ms: Option<String>,
    pub transaction_ms: Option<String>,
    pub open_transaction: bool,
}

impl ActivityRow {
    /// Known hidden or unsupported backends count towards the native population without supplying an actor.
    pub fn decode(row: &impl NativeRow, database_oid: &str) -> Result<Option<Self>> {
        let pid = required(row, "pid")?;
        pid.parse::<u32>().map_err(|_| invalid())?;
        let state = required(row, "state")?;
        let active = matches!(state, "active" | "fastpath function call");
        if !active && !matches!(state, "idle" | "idle in transaction" | "idle in transaction (aborted)") {
            return Ok(None);
        }
        let raw = |field| row.value(field).flatten();
        let Some(backend_start) = raw("backend_start") else { return Ok(None) };
        let request = if active {
            let Some(query_start) = raw("query_start") else { return Ok(None) };
            Some(NativeActivityIdentity { id: "statement".into(), generation: query_start.into() })
        } else {
            None
        };
        let transaction = raw("transaction_start");
        let oid = row.value("database_oid").ok_or_else(invalid)?;
        if oid.is_some_and(|id| !id.parse::<u32>().is_ok_and(|value| value.to_string() == id)) {
            return Err(invalid());
        }
        Ok(Some(Self {
            key: ActivityKey {
                session: NativeActivityIdentity { id: pid.into(), generation: backend_start.into() },
                request,
                transaction: if active { None } else { transaction.map(str::to_owned) },
            },
            session_database: oid == Some(database_oid),
            database_oid: oid.map(str::to_owned),
            database: row.value("database").ok_or_else(invalid)?.map(str::to_owned),
            backend_type: row.value("backend_type").ok_or_else(invalid)?.map(str::to_owned),
            username: raw("username").map(str::to_owned),
            application_name: raw("application_name").map(str::to_owned),
            host: raw("host").map(str::to_owned),
            state: state.into(),
            wait: native_wait(row),
            waiting_on_lock: waiting_on_lock(row),
            query_id: raw("query_id").map(str::to_owned),
            elapsed_ms: optional_counter(row, "elapsed_ms")?,
            transaction_ms: optional_counter(row, "transaction_ms")?,
            open_transaction: transaction.is_some(),
        }))
    }

    pub fn statement_identity(&self) -> Option<NativeIdentity> {
        let request = self.key.request.as_ref()?;
        Some(statement_identity(&self.key.session.id, &self.key.session.generation, &request.generation))
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

fn required<'a>(row: &'a impl NativeRow, field: &str) -> Result<&'a str> {
    row.value(field).flatten().filter(|value| !value.is_empty()).ok_or_else(invalid)
}

pub fn optional_counter(row: &impl NativeRow, name: &str) -> Result<Option<String>> {
    row.value(name)
        .flatten()
        .map(|raw| raw.parse::<u64>().map(|value| value.to_string()).map_err(|_| invalid()))
        .transpose()
}

pub fn waiting_on_lock(row: &impl NativeRow) -> Option<bool> {
    (row.value("wait_event_type").flatten() == Some("Lock")).then_some(true)
}

pub fn native_wait(row: &impl NativeRow) -> Option<String> {
    let kind = row.value("wait_event_type").flatten()?;
    Some(match row.value("wait_event").flatten() {
        Some(event) => format!("{kind}: {event}"),
        None => kind.to_owned(),
    })
}

pub fn generation_timestamp(value: &str) -> Result<String> {
    let canonical = canonical_time(value)?;
    let microseconds = canonical.strip_suffix("000Z").ok_or_else(invalid)?;
    let formatted = format!("{microseconds}Z");
    culprit_model::time::is_canonical_utc_instant(&formatted).then_some(formatted).ok_or_else(invalid)
}

pub struct ActivityBatch<R> {
    pub observed_at: String,
    pub rows: Vec<(R, Option<ActivityRow>)>,
    pub native_rows: u32,
    pub limited: bool,
}

/// The native clock is present even for a legitimately empty activity population.
/// The extra row is a completeness witness and its actor is never decoded.
pub async fn acquire<R, F>(database_oid: &str, limit: usize, query: impl FnOnce(usize) -> F) -> Result<ActivityBatch<R>>
where
    R: NativeRow,
    F: std::future::Future<Output = Result<Vec<R>>>,
{
    let lookahead = limit.checked_add(1).ok_or_else(invalid)?;
    let rows = query(lookahead).await?;
    if rows.len() > lookahead {
        return Err(invalid());
    }
    let observed_at = canonical_time(required(rows.first().ok_or_else(invalid)?, "observed_at")?)?;
    let mut native_rows = 0;
    let mut decoded = Vec::new();
    for row in rows {
        if canonical_time(required(&row, "observed_at")?)? != observed_at {
            return Err(invalid());
        }
        if row.value("pid").flatten().is_some() {
            native_rows += 1;
            if decoded.len() < limit {
                let actor = ActivityRow::decode(&row, database_oid)?;
                decoded.push((row, actor));
            }
        }
    }
    let maximum = CollectionBudget::upper_limits().max_snapshot_rows as usize;
    let limited = native_rows > limit || (limit >= maximum && native_rows >= maximum);
    Ok(ActivityBatch {
        observed_at,
        rows: decoded,
        native_rows: native_rows.try_into().map_err(|_| invalid())?,
        limited,
    })
}

pub const BOUND_TARGETS_CTE: &str = "targets(pid,backend_start,query_start) AS (SELECT (($1::text[])[i])::int4,(($1::text[])[i+1])::timestamptz,NULLIF(($1::text[])[i+2],'')::timestamptz FROM pg_catalog.generate_series(1,COALESCE(pg_catalog.array_length($1::text[],1),0),3) AS i)";

pub struct DetailTarget {
    pid: u32,
    started: String,
    query_start: Option<String>,
}

impl DetailTarget {
    pub fn push_params(&self, params: &mut Vec<String>) {
        params.push(self.pid.to_string());
        params.push(self.started.clone());
        params.push(self.query_start.clone().unwrap_or_default());
    }
}

pub fn target_params(targets: &[DetailTarget]) -> Vec<String> {
    let mut params = Vec::with_capacity(targets.len() * 3);
    for target in targets {
        target.push_params(&mut params);
    }
    params
}

pub fn detail_target(key: &ActivityKey, query_start: Option<&str>) -> Result<DetailTarget> {
    let pid = key.session.id.parse::<u32>().map_err(|_| invalid())?;
    let started = canonical_time(&key.session.generation)?;
    let query_start = query_start.map(canonical_time).transpose()?;
    Ok(DetailTarget { pid, started, query_start })
}

pub fn detail_query(max_sql_bytes: usize) -> String {
    format!(
        "WITH {BOUND_TARGETS_CTE} SELECT a.pid::text AS pid,CASE WHEN pg_catalog.octet_length(a.query)<={max_sql_bytes} THEN a.query ELSE NULL END AS query,pg_catalog.octet_length(a.query)::text AS query_bytes FROM targets t JOIN pg_catalog.pg_stat_activity a ON a.pid=t.pid AND a.backend_start=t.backend_start AND a.query_start IS NOT DISTINCT FROM t.query_start",
    )
}

pub async fn acquire_details<R, F>(
    targets: &[DetailTarget],
    max_sql_bytes: usize,
    query: impl FnOnce(String, Vec<String>, usize) -> F,
) -> Result<std::collections::BTreeMap<u64, NativeStatementText>>
where
    R: NativeRow,
    F: std::future::Future<Output = Result<Vec<R>>>,
{
    let rows = query(detail_query(max_sql_bytes), target_params(targets), targets.len()).await?;
    rows.iter()
        .map(|row| {
            let pid = required(row, "pid")?.parse().map_err(|_| invalid())?;
            let text = row.value("query").flatten().map(str::to_owned);
            let bytes = row
                .value("query_bytes")
                .flatten()
                .and_then(|bytes| bytes.parse::<u64>().ok())
                .map(culprit_model::Counter::new);
            Ok((pid, NativeStatementText::bounded(text, bytes, max_sql_bytes)?))
        })
        .collect()
}

/// The class of a wait written `type: event`. An event with no class of its own stays unclassified.
pub fn wait_class(native_type: &str) -> Option<culprit_model::waits::WaitClass> {
    use culprit_model::waits::WaitClass;
    let upper = native_type.to_ascii_uppercase();
    if upper.starts_with("LOCK:") {
        Some(WaitClass::Lock)
    } else if upper.starts_with("IO:") {
        if upper.contains("WAL") { Some(WaitClass::Log) } else { Some(WaitClass::Io) }
    } else if upper.starts_with("LWLOCK:") {
        if upper.contains("WAL") { Some(WaitClass::Log) } else { Some(WaitClass::Latch) }
    } else if upper.starts_with("BUFFERPIN:") {
        Some(WaitClass::Latch)
    } else if upper.starts_with("CLIENT:") {
        Some(WaitClass::Network)
    } else if let Some(event) = upper.strip_prefix("IPC: ") {
        // Other processes a backend waits for, such as a synchronous standby, aren't its parallel workers.
        ["BGWORKER", "EXECUTEGATHER", "PARALLEL", "HASH", "MESSAGEQUEUE"]
            .iter()
            .any(|work| event.starts_with(work))
            .then_some(WaitClass::Parallelism)
    } else {
        None
    }
}

fn age(start: &str) -> String {
    format!(
        "CASE WHEN {start} IS NOT NULL AND stamp.at>={start} THEN floor(extract(epoch FROM stamp.at-{start})*1000)::text END"
    )
}

pub fn query_for_version(version: u32, limit: usize) -> String {
    query_layout(version >= 140_000, "'client backend'", "", limit)
}

pub fn query_layout(query_id: bool, backend_types: &str, extra_columns: &str, limit: usize) -> String {
    metadata_query(
        query_id,
        extra_columns,
        &format!(
            "SELECT * FROM pg_catalog.pg_stat_activity WHERE pid<>pg_catalog.pg_backend_pid()
             AND datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
             AND backend_type IN ({backend_types})"
        ),
        limit,
        "",
    )
}

pub fn target_query(query_id: bool, pid: u32, backend_types: &str, extra_columns: &str) -> String {
    metadata_query(
        query_id,
        extra_columns,
        &format!(
            "SELECT * FROM pg_catalog.pg_stat_activity WHERE pid={pid} AND pid<>pg_catalog.pg_backend_pid()
             AND datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
             AND backend_type IN ({backend_types})"
        ),
        1,
        "",
    )
}

pub fn metadata_query(query_id: bool, extra_columns: &str, selection: &str, limit: usize, ctes: &str) -> String {
    let limit = super::bounded_rows(u32::try_from(limit).unwrap_or(u32::MAX));
    let query_id = if query_id { "a.query_id::text" } else { "NULL::text" };
    format!(
        "WITH {ctes}stamp AS (SELECT pg_catalog.clock_timestamp() AS at)
        SELECT {} AS observed_at,a.pid::text AS pid,{} AS backend_start,{} AS query_start,{} AS transaction_start,
        a.datid::text AS database_oid,a.datname AS database,a.backend_type,a.usename AS username,a.application_name,
        coalesce(a.client_hostname,pg_catalog.host(a.client_addr)) AS host,coalesce(a.state,a.backend_type) AS state,
        a.wait_event_type,a.wait_event,{} AS elapsed_ms,{} AS transaction_ms,{} AS idle_ms,
        {query_id} AS query_id{extra_columns}
        FROM stamp LEFT JOIN LATERAL ({selection} LIMIT {limit}) a ON true",
        iso_micros("stamp.at"),
        iso_micros("a.backend_start"),
        iso_micros("a.query_start"),
        iso_micros("a.xact_start"),
        age("a.query_start"),
        age("a.xact_start"),
        age("a.state_change")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    const NOW: &str = "2026-01-17T10:12:07.000003Z";
    const START: &str = "2026-01-17T10:00:00.000005Z";

    struct Row<const N: usize>([(&'static str, Option<&'static str>); N]);

    impl<const N: usize> NativeRow for Row<N> {
        fn value(&self, alias: &str) -> Option<Option<&str>> {
            self.0.iter().find(|(name, _)| *name == alias).map(|(_, value)| *value)
        }
    }

    fn ready<T>(result: impl Future<Output = T>) -> T {
        match pin!(result).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("the scripted query completes immediately"),
        }
    }

    fn actor(at: &'static str, pid: Option<&'static str>, state: &'static str) -> Row<8> {
        Row([
            ("observed_at", Some(at)),
            ("pid", pid),
            ("state", Some(state)),
            ("backend_start", Some(START)),
            ("query_start", Some(NOW)),
            ("database_oid", Some("42")),
            ("database", Some("fixture")),
            ("backend_type", Some("client backend")),
        ])
    }

    #[test]
    fn activity_batch_preserves_native_time_coverage_and_actor_identity() {
        let visible = actor(NOW, Some("7"), "active");
        let first = acquire("42", 1, |limit| {
            assert_eq!(limit, 2);
            let lookahead = actor(NOW, Some("bad"), "active");
            std::future::ready(Ok(vec![visible, lookahead]))
        });
        let result = ready(first).unwrap();
        assert_eq!(result.observed_at, canonical_time(NOW).unwrap());
        assert_eq!(result.native_rows, 2);
        assert!(result.limited);
        let acquired = result.rows[0].1.as_ref().unwrap();
        assert!(acquired.session_database);
        assert_eq!(acquired.key.session.generation, START);
        assert_eq!(acquired.statement_identity(), Some(statement_identity("7", START, NOW)));

        let no_rows = ready(acquire("42", 1, |_| std::future::ready(Ok(vec![actor(NOW, None, "disabled")])))).unwrap();
        assert_eq!(no_rows.native_rows, 0);
        assert!(no_rows.rows.is_empty());
        assert!(!no_rows.limited);

        let hidden =
            ready(acquire("42", 1, |_| std::future::ready(Ok(vec![actor(NOW, Some("7"), "disabled")])))).unwrap();
        assert_eq!(hidden.native_rows, 1);
        assert!(hidden.rows[0].1.is_none());

        let inconsistent = ready(acquire("42", 1, |_| {
            std::future::ready(Ok(vec![actor(NOW, None, "disabled"), actor(START, None, "disabled")]))
        }));
        assert_eq!(CollectionStop::from_error(&inconsistent.err().unwrap()), CollectionStop::InvalidPage);
        for reason in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
            let failure = ready(acquire::<Row<0>, _>("42", 1, |_| std::future::ready(Err(reason.error()))));
            assert_eq!(CollectionStop::from_error(&failure.err().unwrap()), reason);
        }
    }

    #[test]
    fn generation_timestamp_emits_fixed_six_digit_utc_and_refuses_leap_seconds() {
        assert_eq!(generation_timestamp("2020-01-01T11:50:00Z").unwrap(), "2020-01-01T11:50:00.000000Z");
        assert_eq!(generation_timestamp("2020-01-01T11:50:00.000001+00:00").unwrap(), "2020-01-01T11:50:00.000001Z");
        assert!(generation_timestamp("2020-01-01T11:50:60.000000Z").is_err());
        assert!(generation_timestamp("2020-01-01T11:50:60Z").is_err());
    }
}
