//! MySQL's part of the server's health: how a Galera node stands in its cluster.

use crate::{checks::node_state, facts::MysqlFact};
use culprit_check_kit::own_health::OwnHealth;

impl<Row, Read, Focus> OwnHealth for MysqlFact<Row, Read, Focus> {
    fn health_text(&self) -> Option<String> {
        let Self::ClusterHealth(node) = self else { return None };
        Some(node_state(node))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::galera::ClusterHealth;
    use culprit_protocol::capture_history::RecordedRead;

    type Fact = MysqlFact<(), (), ()>;

    #[test]
    fn a_node_says_its_state_in_the_words_of_the_finding() {
        let node = ClusterHealth {
            ready: Some(false),
            connected: Some(true),
            local_state: Some("Joined".into()),
            ..ClusterHealth::default()
        };
        assert_eq!(
            Fact::ClusterHealth(node).health_text().unwrap(),
            "Measured node status: ready no, connected yes, primary component unknown. Local state: Joined."
        );
        assert!(Fact::Galera(RecordedRead::Captured { read: Box::new(()) }).health_text().is_none(), "a whole read");
    }
}
