//! Instrumented session allocations, independently of any statement that happens to be current.
use super::{instance, invalid, one};
use crate::read::QueryRead;
use crate::rows::Value;
use culprit_model::Result;
pub(crate) use culprit_mysql_knowledge::session_memory::{
    Availability, CONSUMERS_SQL, Consumers, CurrentEvent, EVENT_QUERY, MAX_ROWS, SERVER_UUID_SQL, Session,
    availability, decode_consumers, decode_current_events, decode_sessions, thread_query, unavailable,
};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Context {
    pub instance: instance::Identity,
    pub consumers: Consumers,
}

pub(crate) async fn context<R: QueryRead>(reader: &mut R) -> Result<(Context, String)> {
    let platform = instance::platform(reader).await?;
    let support = availability(platform.flavor, &platform.version, platform.performance_schema);
    if support != Availability::Available {
        return Err(unavailable(support));
    }
    let configuration = one(reader, SERVER_UUID_SQL, vec![]).await?;
    let instance = platform.identify(reader, &configuration).await?;
    let rows = reader.read(CONSUMERS_SQL, vec![], 4).await?;
    let consumers = decode_consumers(&rows)?;
    Ok((Context { instance, consumers }, platform.observed_at))
}

pub(crate) struct Observations {
    pub sessions: Vec<Session>,
    pub current: BTreeMap<String, CurrentEvent>,
    pub truncated: bool,
    pub contexts_available: bool,
    pub context_failure: Option<culprit_model::Error>,
}

#[cfg(test)]
pub(crate) fn event_query() -> &'static str {
    EVENT_QUERY
}

pub(crate) async fn read<R: QueryRead>(reader: &mut R, context: &Context, limit: usize) -> Result<Observations> {
    if limit == 0 || limit > MAX_ROWS {
        return Err(invalid());
    }
    let mut rows = reader.read(&thread_query(), vec![Value::UInt((limit + 1) as u64)], limit + 1).await?;
    let mut truncated = rows.len() > limit;
    rows.truncate(limit);
    let sessions = decode_sessions(&rows, context.instance.connection_id, context.consumers.memory_enabled())?;
    let mut contexts_available = context.consumers.memory_enabled() && context.consumers.statements;
    let mut context_failure = None;
    let current = if contexts_available && sessions.iter().any(|row| row.instrumented) {
        let events = reader.read(EVENT_QUERY, vec![Value::UInt((limit + 1) as u64)], limit + 1).await;
        let mut events = match events {
            Ok(events) => events,
            Err(error) if error.code == culprit_model::ErrorCode::PermissionDenied && error.detail.is_none() => {
                contexts_available = false;
                context_failure = Some(error);
                Vec::new()
            }
            Err(error) => return Err(error),
        };
        truncated |= events.len() > limit;
        events.truncate(limit);
        decode_current_events(&events, &sessions)?
    } else {
        BTreeMap::new()
    };
    Ok(Observations { sessions, current, truncated, contexts_available, context_failure })
}

#[cfg(test)]
pub(crate) mod tests;
