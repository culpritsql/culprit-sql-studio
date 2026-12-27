use std::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use tokio::sync::{Mutex, OwnedMutexGuard};

/// Several queued observations may stage at once. Serialize only the read, pack and directory update
/// for one scope, keeping other scopes independent. The remote ETag still protects against another owner.
#[derive(Default)]
pub(in crate::object_store) struct ScopeWriters {
    active: Mutex<BTreeMap<String, Weak<Mutex<()>>>>,
}

impl ScopeWriters {
    pub(super) async fn acquire(&self, scope: &str) -> OwnedMutexGuard<()> {
        let writer = {
            let mut active = self.active.lock().await;
            active.retain(|_, slot| slot.strong_count() > 0);
            let slot = active.entry(scope.to_owned()).or_default();
            slot.upgrade().unwrap_or_else(|| {
                let writer = Arc::new(Mutex::new(()));
                *slot = Arc::downgrade(&writer);
                writer
            })
        };
        writer.lock_owned().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancelling_a_waiter_and_its_owner_leaves_no_lock_or_permanent_entry() {
        let writers = ScopeWriters::default();
        let owner = writers.acquire("first").await;
        {
            let waiting = writers.acquire("first");
            tokio::pin!(waiting);
            assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        }
        let other = writers.acquire("second").await;
        drop(owner);
        let again = writers.acquire("first").await;
        assert_eq!(writers.active.lock().await.len(), 2);
        drop((again, other));
        let _new_writer = writers.acquire("third").await;
        assert_eq!(writers.active.lock().await.len(), 1);
    }
}
