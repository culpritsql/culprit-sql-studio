use super::{PostgresErrorInterval, PostgresSubscriptionConflict};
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
