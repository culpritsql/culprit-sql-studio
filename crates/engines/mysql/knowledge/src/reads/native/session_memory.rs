//! Instrumented session allocations, independently of any statement that happens to be current.
use super::{instance, invalid, one};
use crate::reads::{
    Approval, DatasetRead, DeclaredRecipe, Flavor, Found, OnStandby, PointRead, Proof, ReadId, Recipe, Repeats, Saved,
    at_most,
    capture::recipes::{NOT_MEASURED, Server, rights::INSTRUMENTS},
    session::{QueryRead, Value},
    sources,
};
pub use crate::session_memory::{
    Availability, CONSUMERS_SQL, Consumers, CurrentEvent, EVENT_QUERY, MAX_ROWS, SERVER_UUID_SQL, Session,
    availability, decode_consumers, decode_current_events, decode_sessions, thread_query, unavailable,
};
use crate::session_memory::{SessionMemoryContext, SessionMemoryObservation, valid_instance};
use culprit_model::{
    Error, ErrorCode, NativeIdentity, ObservationBounds, Result, SharedResourceIdentity,
    coverage::{SourcePart, WhyPartial},
    derived_diagnosis::EvidenceUse,
};
use culprit_protocol::{RecipePurpose, saved_scan::ScanUse};
use instance::Platform;
use std::collections::BTreeMap;

pub struct SessionMemory;

impl DeclaredRecipe for SessionMemory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.session-memory"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: at_most::<{ MAX_ROWS as u32 }>,
        statements: |_| Ok(vec![thread_query(), EVENT_QUERY.into()]),
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        use tests::{event_row, thread_row};
        let sessions = [(120, 75), (121, 76)]
            .map(|(thread, session)| thread_row(thread, Value::UInt(session), true, Value::UInt(64 * 1024 * 1024)));
        let running = event_row(120, 7, Value::Null, Value::UInt(9_000), false);
        vec![crate::reads::Recording::on("8.4.6").gives(" AS high_water_bytes", sessions).gives(EVENT_QUERY, [running])]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "session": { "id": "75", "generation": "120" }, "current_bytes": "67108864" })
    }
}

impl DatasetRead for SessionMemory {
    type Row = SessionMemoryObservation;
    const SAVED: Saved = Saved { source: sources::SESSION_MEMORY.name, capture: "mysql-session-memory" };
    const READ_BY: ScanUse<crate::own_scans::ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

impl PointRead for SessionMemory {
    type Proof = Context;
    const PRODUCTS: &'static [Flavor] = &[Flavor::Mysql];

    fn require(platform: &Platform) -> Result<()> {
        require(platform)
    }

    async fn rows(
        reader: &mut impl QueryRead,
        context: &Context,
        limit: usize,
    ) -> Result<Found<SessionMemoryObservation>> {
        let observed = read(reader, context, limit).await.map_err(with_hint)?;
        let Observations { sessions, mut current, truncated, contexts_available, context_failure } = observed;
        let rows: Vec<_> = sessions.into_iter().map(|session| observation(context, session, &mut current)).collect();
        let has_all = contexts_available && !context.leaves_out_memory_of(&rows);
        let part = if truncated {
            Some(SourcePart::FirstRows { of: None })
        } else {
            (!has_all).then_some(SourcePart::Because(WhyPartial::FilteredLog))
        };
        Ok(Found { rows, part, gap: context_failure })
    }

    fn belongs(row: &SessionMemoryObservation, server: &SharedResourceIdentity, during: &ObservationBounds) -> bool {
        row.source == Self::SAVED.source && valid_instance(server) && row.belongs_to(server, during)
    }
}

/// The server, and what it measures. Its rows mean something else once somebody switches an instrument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub instance: instance::Identity,
    pub consumers: Consumers,
}

impl Context {
    /// Whether the server didn't measure the memory of each of these sessions.
    pub(crate) fn leaves_out_memory_of(&self, rows: &[SessionMemoryObservation]) -> bool {
        !self.consumers.memory_enabled() || rows.iter().any(|row| !row.tracking_enabled)
    }
}

fn require(platform: &Platform) -> Result<()> {
    match availability(platform.flavor, &platform.version, platform.performance_schema) {
        Availability::Available => Ok(()),
        support => Err(unavailable(support)),
    }
}

impl Proof for Context {
    fn statements(_: Server<'_>) -> Vec<String> {
        let started = crate::instance::process_started_sql(Flavor::Mysql);
        vec![crate::instance::PLATFORM_SQL.into(), SERVER_UUID_SQL.into(), started, CONSUMERS_SQL.into()]
    }

    async fn read(reader: &mut impl QueryRead, require: fn(&Platform) -> Result<()>) -> Result<(Self, String)> {
        let platform = instance::platform(reader).await?;
        require(&platform)?;
        let configuration = one(reader, SERVER_UUID_SQL, vec![]).await?;
        let instance = platform.identify(reader, &configuration).await?;
        let consumers = decode_consumers(&reader.read(CONSUMERS_SQL, vec![], 4).await?)?;
        Ok((Self { instance, consumers }, platform.observed_at))
    }

    fn server(&self) -> &instance::Identity {
        &self.instance
    }
}

#[cfg(test)]
async fn context(reader: &mut impl QueryRead) -> Result<(Context, String)> {
    Context::read(reader, require).await
}

fn with_hint(error: Error) -> Error {
    if error.code == ErrorCode::PermissionDenied && error.detail.is_none() {
        error.with_hint(culprit_model::message!("provider.mysql.session_memory.permissions"))
    } else {
        error
    }
}

fn observation(
    context: &Context,
    session: Session,
    current: &mut BTreeMap<String, CurrentEvent>,
) -> SessionMemoryObservation {
    let identity = NativeIdentity::new(&session.session.generation)
        .qualified("server_uuid", &context.instance.resource.native.id)
        .qualified("server_started_second", context.instance.started_second.to_string());
    let current_context = current.remove(&session.session.generation).map(|event| SessionMemoryContext {
        request: event.request,
        observed_at: event.observed_at,
        database: event.database,
        query_hash: event.query_hash,
    });
    let yes_no = |value: bool| if value { "YES" } else { "NO" };
    SessionMemoryObservation {
        source: sources::SESSION_MEMORY.name.into(),
        identity,
        observed_at: session.observed_at,
        session: session.session,
        tracking_enabled: session.instrumented && context.consumers.memory_enabled(),
        current_bytes: session.current_bytes,
        controlled_current_bytes: session.controlled_current_bytes,
        high_water_bytes: session.high_water_bytes,
        controlled_high_water_bytes: session.controlled_high_water_bytes,
        current_context,
        native_properties: [
            ("global_instrumentation".into(), yes_no(context.consumers.global).into()),
            ("thread_instrumentation".into(), yes_no(context.consumers.thread).into()),
            ("INSTRUMENTED".into(), yes_no(session.instrumented).into()),
        ]
        .into(),
    }
}

pub struct Observations {
    pub sessions: Vec<Session>,
    pub current: BTreeMap<String, CurrentEvent>,
    pub truncated: bool,
    pub contexts_available: bool,
    pub context_failure: Option<Error>,
}

#[cfg(test)]
pub fn event_query() -> &'static str {
    EVENT_QUERY
}

pub async fn read<R: QueryRead>(reader: &mut R, context: &Context, limit: usize) -> Result<Observations> {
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
            Err(error) if error.code == ErrorCode::PermissionDenied && error.detail.is_none() => {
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

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
