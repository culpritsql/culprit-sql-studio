//! Bind SQL publication to the grant checked for the operation's saved connection.

use culprit_core::{Finding, ResolvedReport};
use culprit_model::disclosure::{QueryAccess, SqlDisclosure};
use culprit_model::reports::drift::Drift;
use culprit_model::{EngineId, ResolvedEngine, Roster, error::Result};
use culprit_workspace::{AgentAccess, agent::AgentConnectionMetadata, presentation::mask::IdentityMasker};

struct CurrentGrant<'a>(&'a AgentConnectionMetadata);

impl QueryAccess for CurrentGrant<'_> {
    fn allows_original_sql(&self, owner: &EngineId) -> bool {
        &self.0.engine == owner && self.0.agent_access == AgentAccess::Query
    }
}

pub(super) fn for_current_grant(engine: ResolvedEngine, current: &AgentConnectionMetadata) -> SqlDisclosure {
    SqlDisclosure::at_publication(engine, &CurrentGrant(current))
}

/// Withhold fixes that carry no evidence of the SQL grammar that produced them.
pub(super) fn unproven_fix_sql(
    sql: Option<&culprit_model::SuggestedSql>,
    policy: SqlDisclosure,
) -> Result<Option<String>> {
    sql.filter(|_| policy.allows_original()).map(|value| policy.present_suggested(value)).transpose()
}

pub(super) fn drift(
    drift: &mut Drift,
    a: SqlDisclosure,
    b: SqlDisclosure,
    masker_a: &IdentityMasker<'_>,
    masker_b: &IdentityMasker<'_>,
    roster: &Roster,
) -> Result<()> {
    culprit_workspace::presentation::disclosure::drift(drift, a, b, masker_a, masker_b, roster)
}

/// Render the selected finding and its original query links. A redacted export
/// never goes through the workspace's shared-report reanalysis.
pub(super) fn finding_markdown(
    report: &ResolvedReport<'_>,
    original: &Finding,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Result<String> {
    culprit_workspace::export::finding_markdown_at_publication(report, original, policy, masker)
}
