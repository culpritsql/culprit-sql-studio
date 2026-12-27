//! What sessions showed of the statements that a server counts by an ID. A host keeps it from one read to the next.
use crate::CollectionTarget;
use async_trait::async_trait;
use culprit_model::{Result, UtcInstant, plan::DefinitionPayload, valid_digest, workload::StatementOrigin};
use serde::{Deserialize, Serialize};

/// The answer for one statement of a database: its SQL without any value, or why nobody can use what a session showed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SeenStatement {
    /// The name that the counters of the same database have for it.
    pub query_id: String,
    /// The number of the user whose session it was.
    pub user_id: String,
    pub seen_at: UtcInstant,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub source_text_bytes: Option<String>,
    pub sql: DefinitionPayload,
}

impl SeenStatement {
    pub fn is_valid(&self) -> bool {
        let is_name = |text: &str| !text.is_empty() && text.len() <= 128;
        is_name(&self.query_id)
            && is_name(&self.user_id)
            && self.monitoring_template_id.as_deref().is_none_or(valid_digest)
            && self.sql.is_valid()
    }
}

/// Keeps the statements of each database apart, and forgets those that nobody asked for longest.
#[async_trait]
pub trait SeenStatements: Send + Sync {
    /// One place for each ID. None if nobody knows the statement.
    async fn known(&self, database: &CollectionTarget, query_ids: &[String]) -> Result<Vec<Option<SeenStatement>>>;
    /// A later answer for an ID replaces an earlier one.
    async fn keep(&self, database: &CollectionTarget, statements: Vec<SeenStatement>) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_statement_that_a_session_showed_has_its_id_its_user_and_a_text_without_values() {
        let seen = SeenStatement {
            query_id: "5".into(),
            user_id: "10".into(),
            seen_at: UtcInstant::parse("2026-12-26T07:00:00Z").unwrap(),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            sql: DefinitionPayload::from_redacted_text("SELECT total FROM orders".into()),
        };
        let with = |change: fn(&mut SeenStatement)| {
            let mut seen = seen.clone();
            change(&mut seen);
            seen.is_valid()
        };
        assert!(seen.is_valid());
        assert!(with(|seen| seen.query_id = "5".repeat(128)) && !with(|seen| seen.query_id = "5".repeat(129)));
        assert!(!with(|seen| seen.query_id.clear()) && !with(|seen| seen.user_id.clear()));
        assert!(with(|seen| seen.monitoring_template_id = Some("a".repeat(64))));
        assert!(!with(|seen| seen.monitoring_template_id = Some("heartbeat".into())));
        let other_text = |seen: &mut SeenStatement| {
            let DefinitionPayload::Available { text, .. } = &mut seen.sql else { panic!("it has one") };
            text.push('s');
        };
        assert!(!with(other_text), "its digest is of another text");
    }
}
