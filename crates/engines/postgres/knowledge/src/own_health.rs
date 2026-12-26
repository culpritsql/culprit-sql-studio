//! PostgreSQL's part of the server's health: how far the MultiXact IDs are from their limit.

use crate::facts::PostgresFact;
use culprit_check_kit::own_health::OwnHealth;
use culprit_model::{format, t};

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnHealth
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    fn health_text(&self) -> Option<String> {
        let Self::MultixactFreezeAge(oldest) = self else { return None };
        let age = t!("view.health.multixact", age = format::count(oldest.age));
        Some(format!("{}: {age}", oldest.subject))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintenance::FreezeAge;

    type Fact = PostgresFact<(), (), (), (), (), ()>;

    #[test]
    fn only_the_age_of_the_multixacts_is_about_health() {
        let oldest = FreezeAge { subject: "app".into(), age: 1000.0, freeze_max_age: None };
        let said = Fact::MultixactFreezeAge(oldest).health_text().unwrap();
        assert_eq!(said, "app: 1,000 MultiXact IDs old when scanned (independent of ordinary XID age).");
        assert!(Fact::ReadableSecondaryRecoveryScope.health_text().is_none());
    }
}
