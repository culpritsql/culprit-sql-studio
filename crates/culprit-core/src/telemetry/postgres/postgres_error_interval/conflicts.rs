//! PostgreSQL records conflict reasons separately from apply failures. Some conflicts allow apply to continue.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum PostgresSubscriptionConflict {
    InsertExists,
    UpdateOriginDiffers,
    UpdateExists,
    UpdateMissing,
    DeleteOriginDiffers,
    DeleteMissing,
    MultipleUnique,
}

impl PostgresSubscriptionConflict {
    pub const ALL: &'static [Self] = &[
        Self::InsertExists,
        Self::UpdateOriginDiffers,
        Self::UpdateExists,
        Self::UpdateMissing,
        Self::DeleteOriginDiffers,
        Self::DeleteMissing,
        Self::MultipleUnique,
    ];
    pub fn native_name(self) -> &'static str {
        match self {
            Self::InsertExists => "confl_insert_exists",
            Self::UpdateOriginDiffers => "confl_update_origin_differs",
            Self::UpdateExists => "confl_update_exists",
            Self::UpdateMissing => "confl_update_missing",
            Self::DeleteOriginDiffers => "confl_delete_origin_differs",
            Self::DeleteMissing => "confl_delete_missing",
            Self::MultipleUnique => "confl_multiple_unique_conflicts",
        }
    }
    pub fn from_native(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.native_name() == name)
    }
    fn description(self) -> String {
        match self {
            Self::InsertExists => crate::t!("incident.pg_subscription.conflict.insert_exists"),
            Self::UpdateOriginDiffers => crate::t!("incident.pg_subscription.conflict.update_origin_differs"),
            Self::UpdateExists => crate::t!("incident.pg_subscription.conflict.update_exists"),
            Self::UpdateMissing => crate::t!("incident.pg_subscription.conflict.update_missing"),
            Self::DeleteOriginDiffers => crate::t!("incident.pg_subscription.conflict.delete_origin_differs"),
            Self::DeleteMissing => crate::t!("incident.pg_subscription.conflict.delete_missing"),
            Self::MultipleUnique => crate::t!("incident.pg_subscription.conflict.multiple_unique_conflicts"),
        }
    }
}

impl PostgresRecoveryConflictKind {
    pub(super) fn description(self) -> String {
        match self {
            Self::Tablespace => crate::t!("incident.pg_recovery.reason.tablespace"),
            Self::Lock => crate::t!("incident.pg_recovery.reason.lock"),
            Self::Snapshot => crate::t!("incident.pg_recovery.reason.snapshot"),
            Self::BufferPin => crate::t!("incident.pg_recovery.reason.bufferpin"),
            Self::Deadlock => crate::t!("incident.pg_recovery.reason.deadlock"),
            Self::LogicalSlot => crate::t!("incident.pg_recovery.reason.logicalslot"),
        }
    }
}
impl PostgresErrorInterval {
    pub fn subscription_conflict_changes(&self) -> impl Iterator<Item = (PostgresSubscriptionConflict, u64)> + '_ {
        self.after.subscription_conflicts.iter().filter_map(|(&kind, after)| {
            let before = self.before.subscription_conflicts.get(&kind)?.parse::<u64>().ok()?;
            let change = after.parse::<u64>().ok()?.checked_sub(before)?;
            (change > 0).then_some((kind, change))
        })
    }
    pub fn conflict_details(&self) -> Vec<String> {
        self.subscription_conflict_changes()
            .map(|(kind, delta)| {
                crate::t!(
                    "incident.pg_subscription.concurrent_conflicts",
                    count = crate::format::digits(delta.to_string()),
                    n = delta,
                    detail = kind.description()
                )
            })
            .collect()
    }
}
