//! The scripted native owner for a reader whose execution the installed host has already approved.
use crate::activity::ActivityApproval;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
use culprit_read::{NativeProfileApproval, NativeProfileGuard};
use std::sync::Arc;

struct ScriptedOwner<F> {
    target: CollectionTarget,
    partition: SourcePartition,
    database_writable: Option<bool>,
    active: F,
}

impl<F: Fn() -> bool + Send + Sync> NativeProfileApproval for ScriptedOwner<F> {
    fn approval_is_active(&self) -> bool {
        (self.active)()
    }
    fn matches_native_context(&self, context: &NativeReadContext) -> bool {
        context.is_valid()
            && context.target == self.target
            && context.partition == self.partition
            && context.database_writable == self.database_writable
    }
}

pub(super) fn builtin(
    target: CollectionTarget,
    partition: SourcePartition,
    database_writable: Option<bool>,
    active: impl Fn() -> bool + Send + Sync + 'static,
) -> ActivityApproval {
    ActivityApproval::Builtin(NativeProfileGuard::new(Arc::new(ScriptedOwner {
        target,
        partition,
        database_writable,
        active,
    })))
}
