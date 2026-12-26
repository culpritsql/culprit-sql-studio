//! Which cases a window has, the worst first. The answer views and the product's own read of a window choose with this one
//! text, so both name the same analysis for the same case.
use super::literal;
use culprit_evidence::analytical::{
    query_helpers::{ended_lifecycles, render_friendly_query},
    ranked_answers::{NEWEST_FIRST, SHOWN_FIRST, WORST_FIRST},
};
use culprit_model::Result;

/// Each one as SQL.
pub(crate) struct RankedCases<'a> {
    pub contract: &'a str,
    pub window_from: &'a str,
    pub window_until: &'a str,
    pub as_of: &'a str,
    /// Selects the `RangeId` of every analysis that may have a case of the window.
    pub reads: &'a str,
    /// Of a row of an incident: whether its rules are the ones that count first.
    pub is_configured: &'a str,
    /// Of a row of a finding: whether it counts at all.
    pub counts_finding: &'a str,
}

impl RankedCases<'_> {
    /// Opens a `WITH` and defines `Ranked` in it.
    pub(crate) fn text(&self) -> Result<String> {
        let text = render_friendly_query(
            include_str!("../sql/ranked_cases.sql"),
            &[
                ("$CONTRACT", self.contract.into()),
                ("$WINDOW_FROM", self.window_from.into()),
                ("$WINDOW_UNTIL", self.window_until.into()),
                ("$ASOF", self.as_of.into()),
                ("$READS", self.reads.into()),
                ("$IS_CONFIGURED", self.is_configured.into()),
                ("$COUNTS_FINDING", self.counts_finding.into()),
                ("$ENDED", ended_lifecycles(|name| Ok(literal(name)))?),
                ("$WORST_FIRST", WORST_FIRST.into()),
                ("$NEWEST_FIRST", NEWEST_FIRST.into()),
                ("$SHOWN_FIRST", SHOWN_FIRST.into()),
            ],
        )?;
        Ok(text.trim_end().into())
    }
}
