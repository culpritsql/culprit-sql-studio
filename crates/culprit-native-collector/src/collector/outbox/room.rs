//! A full queue refuses a write only for now. Whoever was refused resumes when delivery or analysis frees room.

use culprit_model::{Error, error_detail::OutboxProblem};
use tokio::sync::watch;

/// Shared by every handle of one outbox, because the archive that frees room runs beside the writer.
#[derive(Clone)]
pub(super) struct Room {
    freed: watch::Sender<()>,
    refusal: watch::Sender<Option<Error>>,
}

impl Default for Room {
    fn default() -> Self {
        Self { freed: watch::Sender::new(()), refusal: watch::Sender::new(None) }
    }
}

impl Room {
    pub fn free(&self) {
        self.refusal.send_replace(None);
        self.freed.send_replace(());
    }
    /// Subscribe before trying, so that room freed during the attempt is not missed.
    pub fn freed(&self) -> watch::Receiver<()> {
        self.freed.subscribe()
    }
    /// Whether to try again later. The refusal is kept so that the operator learns which limit was reached.
    pub fn refused(&self, error: &Error) -> bool {
        let full = OutboxProblem::refused_for_room(error);
        if full {
            self.refusal.send_replace(Some(error.clone()));
        }
        full
    }
    #[cfg(any(test, feature = "analytical-delivery"))]
    pub fn refusal(&self) -> Option<Error> {
        self.refusal.borrow().clone()
    }
}
