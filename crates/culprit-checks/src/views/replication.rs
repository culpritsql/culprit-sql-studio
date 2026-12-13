//! Coverage, presentation limits, and labels for original replication evidence.
use culprit_model::{replication::ReplicationCondition, t};

pub fn condition_label(condition: ReplicationCondition) -> String {
    match condition {
        ReplicationCondition::MovementSuspended => t!("view.replication.condition.movement_suspended"),
        ReplicationCondition::NotSynchronizing => t!("view.replication.condition.not_synchronizing"),
        ReplicationCondition::Disconnected => t!("view.replication.condition.disconnected"),
        ReplicationCondition::ReceiverStopped => t!("view.replication.condition.receiver_stopped"),
        ReplicationCondition::ApplyingStopped => t!("view.replication.condition.applying_stopped"),
        ReplicationCondition::ThreadsStopped => t!("view.replication.condition.threads_stopped"),
        ReplicationCondition::Connecting => t!("view.replication.condition.connecting"),
        ReplicationCondition::SlotInvalid => t!("view.replication.condition.slot_invalid"),
        ReplicationCondition::WalUnreserved => t!("view.replication.condition.wal_unreserved"),
        ReplicationCondition::ReplayPaused => t!("view.replication.condition.replay_paused"),
    }
}
