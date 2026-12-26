//! Validate the additional copies of connection evidence carried by a blocking reply.
use culprit_core::{
    LockWait,
    blocking::{BlockNode, Blocking, NativeLockEvidence},
};
use culprit_model::{
    OwnerVisitor,
    engine_access::EngineAccess,
    error::{Error, Result},
    error_detail::CollectionStop,
    i18n::ReportText,
    identity::DatabaseIdentity,
    message, t,
};
use culprit_protocol::{
    Session,
    activity::{AnswerPart, MissingPart, MissingReason},
};

/// The question about the locks comes last, so a late answer costs only them. One sentence says so for every engine.
pub(super) fn without_lock_details(mut notes: Vec<ReportText>, error: &Error) -> Vec<ReportText> {
    if CollectionStop::from_error(error) == CollectionStop::TimedOut {
        let late = MissingPart { part: AnswerPart::Locks, reason: MissingReason::NotInTime };
        return culprit_checks::blocking::with_missing_parts(notes, &[late]);
    }
    notes.push(message!("engine.execution.no_lock_details", why = error.summary_message()).into());
    notes
}

pub(super) fn require_session_owner(session: &Session, owner: EngineAccess) -> Result<()> {
    if let Some(target) = &session.action_target {
        owner.require_owner(target.context.target.engine())?;
    }
    Ok(())
}

pub(super) fn require_blocking_owner(blocking: &Blocking, owner: EngineAccess) -> Result<()> {
    let mut pending = Vec::new();
    for chain in &blocking.chains {
        if let Some(lock) = &chain.lock {
            require_lock_owner(lock, owner)?;
        }
        pending.push(&chain.tree);
    }
    while let Some(node) = pending.pop() {
        if let Some(context) = &node.context {
            require_session_owner(context, owner)?;
        }
        if let Some(lock) = &node.lock {
            require_lock_owner(lock, owner)?;
        }
        pending.extend(&node.children);
    }
    Ok(())
}

pub(super) fn require_lock_owner(lock: &LockWait, owner: EngineAccess) -> Result<()> {
    let Some(native) = lock.native.as_deref() else { return Ok(()) };
    OwnerVisitor::walk(native, &mut |id| *id == owner.id())
        .map_err(|_| Error::invalid(t!("collection.invalid_source")))?;
    let waiter = match native {
        NativeLockEvidence::Postgres(point) => &point.waiter,
        NativeLockEvidence::MssqlBlockingSession(point) => &point.waiter,
        NativeLockEvidence::MssqlObject(point) => &point.waiter,
        NativeLockEvidence::MysqlMetadata(point) => &point.subject,
    };
    if lock.session != waiter.session.id || !native.is_valid_for_lock(waiter, lock) {
        return Err(Error::invalid(t!("collection.invalid_source")));
    }
    Ok(())
}

pub(super) fn clear_blocking_targets(blocking: &mut Blocking) {
    let mut pending: Vec<&mut BlockNode> = blocking.chains.iter_mut().map(|chain| &mut chain.tree).collect();
    while let Some(node) = pending.pop() {
        if let Some(context) = &mut node.context {
            context.action_target = None;
        }
        pending.extend(&mut node.children);
    }
}

/// Match the acquired database target to this saved endpoint before the frame can qualify sessions.
/// The route has no native incarnation of its own.
pub(super) fn require_census_route(
    read: &culprit_core::telemetry::ActivityCensusRead,
    database: Option<&DatabaseIdentity>,
    route: &super::SavedRoute,
    engine: culprit_model::Engine,
) -> culprit_model::error::Result<()> {
    let invalid = || culprit_model::error::Error::from(culprit_model::EngineRefusal::InvalidSource);
    let census = read.source.target.database().ok_or_else(invalid)?;
    if let Some(database) = database
        && !census.comparison(database).allows_comparison()
    {
        return Err(invalid());
    }
    let mut acquired = database.unwrap_or(census).clone();
    acquired.incarnation = None;
    let profile = engine.spec();
    let port = route.stored.port.or_else(|| profile.default_port()).ok_or_else(invalid)?;
    // The native session can establish the database's spelling. The saved row still supplies the endpoint.
    let name = match database {
        Some(database) => database.database.as_str(),
        None => route.stored.database.as_deref().filter(|name| !name.is_empty()).unwrap_or(&acquired.database),
    };
    let saved = DatabaseIdentity::server(engine.id(), name, &route.stored.host, port, None);
    if acquired.comparison(&saved).allows_comparison() { Ok(()) } else { Err(invalid()) }
}
