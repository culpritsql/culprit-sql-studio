//! A failed recovery never admits source work. An opened epoch is retained while recovering.
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RevisionAuthority {
    Local,
    Recovery { store_id: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EpochPhase {
    /// No revision epoch opened yet.
    Unopened,
    /// Revision epoch open for local outputs only (remote diagnostic epoch, or local before any native capture).
    LocalOutputsOnly { epoch: i64 },
    /// Remote epoch enabled for native captures, before any native reservation has started.
    RemoteNativeEnabled { epoch: i64 },
    /// At least one native reservation has started in this epoch; synthesis policy registration is closed.
    NativeReserved { epoch: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreLifecycle {
    recovered: bool,
    /// The archive still has something for this queue.
    restoring: bool,
    phase: EpochPhase,
}

impl StoreLifecycle {
    pub const fn initial() -> Self {
        Self { recovered: false, restoring: false, phase: EpochPhase::Unopened }
    }

    pub const fn is_recovered(self) -> bool {
        self.recovered
    }

    pub const fn epoch(self) -> Option<i64> {
        match self.phase {
            EpochPhase::Unopened => None,
            EpochPhase::LocalOutputsOnly { epoch }
            | EpochPhase::RemoteNativeEnabled { epoch }
            | EpochPhase::NativeReserved { epoch } => Some(epoch),
        }
    }

    /// Until the first read, nothing here can be newer than what the archive still gives back. The same holds later for
    /// each database whose new samples wait for that.
    pub const fn allows_restoration(self) -> bool {
        self.restoring || !self.native_reservation_started()
    }

    pub fn restores(&mut self, restoring: bool) {
        self.restoring = restoring;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub const fn native_epoch_enabled(self) -> bool {
        matches!(self.phase, EpochPhase::RemoteNativeEnabled { .. } | EpochPhase::NativeReserved { .. })
    }

    pub const fn native_reservation_started(self) -> bool {
        matches!(self.phase, EpochPhase::NativeReserved { .. })
    }

    pub fn allows_reservation(self, authority: &RevisionAuthority, is_local_output: bool) -> bool {
        match authority {
            RevisionAuthority::Local => true,
            RevisionAuthority::Recovery { .. } => match self.phase {
                EpochPhase::Unopened => false,
                EpochPhase::LocalOutputsOnly { .. } => is_local_output,
                EpochPhase::RemoteNativeEnabled { .. } | EpochPhase::NativeReserved { .. } => true,
            },
        }
    }

    pub fn begin_recovery(&mut self) {
        self.recovered = false;
    }

    pub fn finish_recovery(&mut self) {
        self.recovered = true;
    }

    pub fn record_reservation(&mut self, epoch: i64, is_local_output: bool) {
        let next = if !is_local_output {
            EpochPhase::NativeReserved { epoch }
        } else {
            match self.phase {
                EpochPhase::Unopened | EpochPhase::LocalOutputsOnly { .. } => EpochPhase::LocalOutputsOnly { epoch },
                EpochPhase::RemoteNativeEnabled { .. } => EpochPhase::RemoteNativeEnabled { epoch },
                EpochPhase::NativeReserved { .. } => EpochPhase::NativeReserved { epoch },
            }
        };
        self.phase = next;
    }

    pub fn plan_remote_epoch(self, epoch: i64) -> Result<bool> {
        match self.phase {
            EpochPhase::Unopened => Ok(true),
            EpochPhase::LocalOutputsOnly { epoch: current } if current == epoch => Ok(false),
            EpochPhase::LocalOutputsOnly { .. }
            | EpochPhase::RemoteNativeEnabled { .. }
            | EpochPhase::NativeReserved { .. } => Err(locate_error!(DeliveryProblem::Fenced.error())),
        }
    }

    pub fn enter_remote_epoch(&mut self, epoch: i64) {
        self.phase = EpochPhase::RemoteNativeEnabled { epoch };
    }

    pub fn plan_diagnostic_epoch(self, epoch: i64) -> Result<bool> {
        match self.phase {
            EpochPhase::Unopened => Ok(true),
            EpochPhase::LocalOutputsOnly { epoch: current }
            | EpochPhase::RemoteNativeEnabled { epoch: current }
            | EpochPhase::NativeReserved { epoch: current }
                if current == epoch =>
            {
                Ok(false)
            }
            EpochPhase::LocalOutputsOnly { .. }
            | EpochPhase::RemoteNativeEnabled { .. }
            | EpochPhase::NativeReserved { .. } => Err(locate_error!(DeliveryProblem::Fenced.error())),
        }
    }

    pub fn enter_diagnostic_epoch(&mut self, epoch: i64) {
        if matches!(self.phase, EpochPhase::Unopened) {
            self.phase = EpochPhase::LocalOutputsOnly { epoch };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_read_ends_restoration_and_nothing_before_it_does() {
        let mut state = StoreLifecycle::initial();
        assert!(state.allows_restoration());
        state.enter_diagnostic_epoch(7);
        assert!(state.allows_restoration(), "delivery has to run before a full queue can take everything back");
        state.enter_remote_epoch(7);
        state.record_reservation(7, true);
        assert!(state.allows_restoration());
        state.record_reservation(7, false);
        assert!(!state.allows_restoration(), "a new sample may already have its diagnosis");
        state.restores(true);
        assert!(state.allows_restoration(), "the new samples of these databases wait");
        state.restores(false);
        assert!(!state.allows_restoration());
    }
}
