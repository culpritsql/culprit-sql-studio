//! One bounded owner brackets actor, native progress and metadata. Missing rows never prove completion.
use super::{copy, maintenance};
use crate::reads::{
    declaration::check_release,
    native::{
        self,
        local_context::{self, Context},
        metadata,
    },
};
use crate::{
    family::activity_point::{self, BackendPoint},
    request_work::acquisition::{PostgresProgressFrame, ProgressRead},
};
use culprit_model::{
    Error, ErrorCode, Result, StateSourceCoverage,
    coverage::{SourcePart, WhyPartial},
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    releases::Releases,
};
use culprit_protocol::text_query::QueryRead;
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, SourcePartition,
    request_work::{FocusedRequestOutcome, FocusedRequestRead, RequestOrigin},
};

#[derive(Clone, Copy)]
pub enum Mode {
    Retained,
    CurrentWork,
    Live,
}

enum NativeProgress {
    Maintenance(maintenance::Read),
    CurrentWork(copy::Read),
}
impl NativeProgress {
    fn empty(mode: Mode) -> Self {
        match mode {
            Mode::CurrentWork => Self::CurrentWork(copy::Read { observation: None, unavailable: None }),
            _ => Self::Maintenance(maintenance::Read {
                source: maintenance::SOURCE,
                observation: None,
                unavailable: None,
            }),
        }
    }
    fn finish(self, context: NativeReadContext, binding: FocusedRequestBinding) -> PostgresProgressFrame {
        let (source, unavailable, records) = match &self {
            Self::Maintenance(read) => (read.source, read.unavailable.clone(), u32::from(read.observation.is_some())),
            Self::CurrentWork(read) => {
                (copy::COPY_SOURCE, read.unavailable.clone(), u32::from(read.observation.is_some()))
            }
        };
        let membership = if records != 0 {
            FocusedRequestMembership::Observed
        } else if unavailable.is_some() {
            FocusedRequestMembership::Unavailable
        } else {
            FocusedRequestMembership::NotObserved
        };
        let coverage = match unavailable {
            Some(failure) => StateSourceCoverage::unavailable(source.into(), failure, None),
            None => {
                let has_all = matches!(&self, Self::CurrentWork(_)) && records != 0;
                let why = match binding {
                    _ if has_all && context.has_qualified_local_owner() => None,
                    _ if has_all => Some(WhyPartial::UnknownServer),
                    FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged => {
                        Some(WhyPartial::RequestsGone)
                    }
                    _ => Some(WhyPartial::OnlyAsked),
                };
                StateSourceCoverage::collected(source.into(), records).with_part(why.map(SourcePart::Because))
            }
        };
        let outcome = FocusedRequestOutcome { binding, membership };
        match self {
            Self::Maintenance(read) => PostgresProgressFrame::Maintenance(FocusedRequestRead {
                context,
                coverage,
                outcome,
                observations: read.observation.into_iter().collect(),
            }),
            Self::CurrentWork(read) => PostgresProgressFrame::CurrentWork(FocusedRequestRead {
                context,
                coverage,
                outcome,
                observations: read.observation.into_iter().collect(),
            }),
        }
    }
}

/// The server to ask. An approval covers only these releases of it.
#[derive(Clone, Copy)]
pub struct Endpoint<'a> {
    pub host: &'a str,
    pub port: u16,
    pub approved: Option<Releases>,
}
impl<'a> From<(&'a str, u16)> for Endpoint<'a> {
    fn from((host, port): (&'a str, u16)) -> Self {
        Self { host, port, approved: None }
    }
}

struct Actor {
    facts: BackendPoint,
    sql: Option<String>,
}

pub async fn capture<R: QueryRead>(
    reader: &mut R,
    endpoint: impl Into<Endpoint<'_>>,
    pid: u32,
    original: Option<RequestOrigin<'_>>,
    budget: &CollectionBudget,
    mode: Mode,
    grammar: &culprit_model::GrammarProfile,
) -> Result<ProgressRead> {
    let Endpoint { host, port, approved } = endpoint.into();
    if original.is_some_and(|focus| {
        focus.target.engine() != culprit_postgres_portable::ID || focus.actor.session.id != pid.to_string()
    }) {
        return Err(native::invalid());
    }
    let before = metadata::activity(reader, host, port).await?;
    check_release(approved, before.version)?;
    // backend_type is the native evidence separating this manual/client profile from autovacuum workers.
    if before.version < 100_000 {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let owner = Context::observe(reader, &before).await?;
    let initial = match &owner {
        Some(owner) => owner.read_context()?,
        None => local_context::unknown(&before, &before.at)?,
    };
    validate_original_source(original, &initial)?;
    let first = actor(reader, &before, pid, budget, mode).await?;
    let binding = binding(original, &initial, first.as_ref());
    let may_read = first.as_ref().is_some_and(|actor| actor.facts.key.request.is_some())
        && original.is_none_or(|expected| actor_matches(first.as_ref(), expected));
    let progress = match first.as_ref().filter(|_| may_read) {
        Some(current) => read_progress(reader, &before, current, mode, grammar).await?,
        None => NativeProgress::empty(mode),
    };
    let last = actor(reader, &before, pid, budget, mode).await?;
    if !same_actor(first.as_ref(), last.as_ref()) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let context = local_context::complete(reader, host, port, &before, owner.as_ref()).await?.context;
    Ok(ProgressRead {
        progress: progress.finish(context, binding),
        sql: first.as_ref().and_then(|actor| actor.sql.clone()),
        actor: first.map(|actor| actor.facts),
    })
}

async fn read_progress<R: QueryRead>(
    reader: &mut R,
    before: &metadata::Metadata,
    current: &Actor,
    mode: Mode,
    grammar: &culprit_model::GrammarProfile,
) -> Result<NativeProgress> {
    let database_oid = before.database_oid_string();
    if matches!(mode, Mode::CurrentWork) {
        return Ok(NativeProgress::CurrentWork(
            copy::read(
                reader,
                &database_oid,
                &before.database.database,
                &current.facts,
                before.version,
                current.sql.as_deref(),
                grammar,
            )
            .await?,
        ));
    }
    let read = maintenance::read(reader, &database_oid, &current.facts.key, before.version).await?;
    if matches!(mode, Mode::Live) && read.observation.is_none() && before.version >= copy::COPY_MINIMUM_VERSION {
        let copy = copy::read(
            reader,
            &database_oid,
            &before.database.database,
            &current.facts,
            before.version,
            current.sql.as_deref(),
            grammar,
        )
        .await?;
        if copy.observation.is_some() || copy.unavailable.is_some() {
            return Ok(NativeProgress::CurrentWork(copy));
        }
    }
    Ok(NativeProgress::Maintenance(read))
}

fn validate_original_source(original: Option<RequestOrigin<'_>>, current: &NativeReadContext) -> Result<()> {
    if let Some(focus) = original {
        if focus.target.telemetry_id()? != current.target.telemetry_id()?
            || matches!((focus.database_writable, current.database_writable), (Some(before), Some(after)) if before != after)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let qualified = matches!(focus.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) });
        if qualified && !current.has_qualified_local_owner() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if qualified && !focus.matches_scope(current) {
            return Err(CollectionStop::SourceChanged.error());
        }
    }
    Ok(())
}

async fn actor<R: QueryRead>(
    reader: &mut R,
    metadata: &metadata::Metadata,
    pid: u32,
    budget: &CollectionBudget,
    mode: Mode,
) -> Result<Option<Actor>> {
    let extra = match mode {
        Mode::Retained | Mode::CurrentWork => String::new(),
        Mode::Live => crate::maintenance_progress::live_current_sql_projection(budget.max_sql_bytes),
    };
    let query = crate::reads::native::activity::actor_query(metadata.version, pid, &extra);
    let database_oid = metadata.database_oid_string();
    let frame = activity_point::acquire(
        &database_oid,
        culprit_postgres_portable::PROFILE.grammar(),
        budget.max_snapshot_rows as usize,
        |cap| async move { reader.query(&query, cap).await },
    )
    .await?;
    if frame.limited {
        return Err(CollectionStop::RowLimit.error());
    }
    // If the answer says two things about this session, nobody knows which one it is.
    if !frame.unfit.is_empty() {
        return Err(native::invalid());
    }
    let Some((row, facts)) = frame.records.into_iter().next() else { return Ok(None) };
    let facts =
        facts.ok_or_else(|| Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")))?;
    let sql = matches!(mode, Mode::Live)
        .then(|| row.text("current_sql"))
        .flatten()
        .filter(|sql| !sql.is_empty() && sql != "<insufficient privilege>");
    Ok(Some(Actor { facts, sql }))
}

fn actor_matches(actor: Option<&Actor>, focus: RequestOrigin<'_>) -> bool {
    actor.is_some_and(|actor| {
        &actor.facts.key == focus.actor && actor.facts.statement_identity.as_ref() == focus.statement_identity
    })
}

fn same_actor(before: Option<&Actor>, after: Option<&Actor>) -> bool {
    match (before, after) {
        (None, None) => true,
        (Some(before), Some(after)) => {
            before.facts.key == after.facts.key && before.facts.statement_identity == after.facts.statement_identity
        }
        _ => false,
    }
}

fn binding(
    original: Option<RequestOrigin<'_>>,
    context: &NativeReadContext,
    actor: Option<&Actor>,
) -> FocusedRequestBinding {
    let Some(focus) = original else { return FocusedRequestBinding::Independent };
    if !focus.matches_scope(context) {
        return FocusedRequestBinding::UnverifiedOriginalScope;
    }
    match actor {
        None => FocusedRequestBinding::ParticipantMissing,
        Some(_) if actor_matches(actor, focus) => FocusedRequestBinding::Matched,
        Some(_) => FocusedRequestBinding::ParticipantChanged,
    }
}

pub(super) fn optional(error: &Error) -> bool {
    error.detail.is_none() && matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::Unsupported)
}

#[cfg(test)]
mod tests;
