//! Which cases a window has, the worst first. The answer views and the product's own read of a window choose with this one
//! text, so both name the same analysis for the same case.
use super::string;
use culprit_evidence::analytical::{
    query_helpers::{ended_lifecycles, render_friendly_query},
    ranked_answers::{NEWEST_FIRST, SHOWN_FIRST, WORST_FIRST},
};
use culprit_model::Result;

/// Each one as KQL.
pub(crate) struct RankedCases<'a> {
    pub contract: &'a str,
    /// Of a row of an incident: whether its rules are the ones that count first.
    pub is_configured: &'a str,
    /// Of a row of a finding: whether it counts at all.
    pub counts_finding: &'a str,
}

impl RankedCases<'_> {
    /// Defines `Ranked`. Around it, the query says what `Reads`, `window_from`, `window_until` and `asof` are.
    pub(crate) fn text(&self) -> Result<String> {
        let text = render_friendly_query(
            include_str!("../kql/ranked_cases.kql"),
            &[
                ("$CONTRACT", self.contract.into()),
                ("$IS_CONFIGURED", self.is_configured.into()),
                ("$COUNTS_FINDING", self.counts_finding.into()),
                ("$ENDED", ended_lifecycles(string)?),
                ("$WORST_FIRST", WORST_FIRST.into()),
                ("$NEWEST_FIRST", NEWEST_FIRST.into()),
                ("$SHOWN_FIRST", SHOWN_FIRST.into()),
            ],
        )?;
        Ok(text.trim_end().into())
    }
}
