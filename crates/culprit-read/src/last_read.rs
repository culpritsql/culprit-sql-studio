//! What the last complete read of a source leaves for the next one.
use std::sync::{Arc, Mutex, PoisonError};

/// All reads of one provider share it. A new provider starts without one.
pub struct LastRead<T: ?Sized>(Arc<Mutex<Option<Arc<T>>>>);

impl<T: ?Sized> LastRead<T> {
    pub fn get(&self) -> Option<Arc<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn set(&self, read: Arc<T>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(read);
    }
}

impl<T: ?Sized> Default for LastRead<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<T: ?Sized> Clone for LastRead<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reads_of_one_provider_see_the_last_one_of_each_other() {
        let provider = LastRead::default();
        let (one, other) = (provider.clone(), provider.clone());
        assert_eq!(other.get(), None);
        one.set(Arc::new(7));
        other.set(Arc::new(8));
        assert_eq!(one.get().as_deref(), Some(&8));
        assert_eq!(LastRead::<i32>::default().get(), None, "another provider");
    }
}
