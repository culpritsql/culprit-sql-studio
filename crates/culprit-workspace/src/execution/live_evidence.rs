//! Validate the additional copies of connection evidence carried by a blocking reply.
use culprit_core::{
    EngineAccess, Error, LockWait, OwnerVisitor, Result, Session,
    blocking::{BlockNode, Blocking, NativeLockEvidence},
    t,
};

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
