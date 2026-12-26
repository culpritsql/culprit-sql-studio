//! Which cases a window has, the worst first, and which findings count at all. The answer views, the alerts and the product's
//! own read choose with these texts, so all name the same analysis for the same case.
use super::string;
use culprit_evidence::analytical::{
    query_helpers::{ended_lifecycles, render_friendly_query},
    ranked_answers::{AnalysisRules, JUDGED_READ, NEWEST_FIRST, SHOWN_FIRST, WORST_FIRST},
};
use culprit_model::{ComponentVersion, Result};

/// Published analyses and the reader who chooses among them, each as KQL.
pub(crate) struct Analyses<'a> {
    /// The publications to read from.
    pub published: &'a str,
    /// Of a publication: whether the reader's own rules made it.
    pub is_configured: &'a str,
    /// Which rows of the incidents and of the findings may belong to them.
    pub stored: &'a str,
}

impl Analyses<'_> {
    /// Defines `JudgedReads`: the analyses, each with its read.
    pub(crate) fn text(&self) -> Result<String> {
        let values = [
            ("$PUBLISHED", self.published.into()),
            ("$IS_CONFIGURED", self.is_configured.into()),
            ("$JUDGED_READ", JUDGED_READ.into()),
        ];
        Ok(render_friendly_query(include_str!("../kql/analyses.kql"), &values)?.trim_end().into())
    }

    /// Defines `OverruledFindings` from `JudgedReads`: the `RangeId` and the `CaseId` of each finding that doesn't count,
    /// because an analysis of the same read that comes first judged its check or found the same.
    pub(crate) fn overruled_findings(&self) -> Result<String> {
        let values = [("$STORED", self.stored.into()), ("$SHOWN_FIRST", SHOWN_FIRST.into())];
        Ok(render_friendly_query(include_str!("../kql/overruled_findings.kql"), &values)?.trim_end().into())
    }

    /// Defines `Ranked`. Around it, the query says what `window_from` and `window_until` are.
    pub(crate) fn ranked_cases(&self) -> Result<String> {
        let values = [
            ("$JUDGED_READS", self.text()?),
            ("$OVERRULED_FINDINGS", self.overruled_findings()?),
            ("$STORED", self.stored.into()),
            ("$ENDED", ended_lifecycles(string)?),
            ("$WORST_FIRST", WORST_FIRST.into()),
            ("$NEWEST_FIRST", NEWEST_FIRST.into()),
            ("$SHOWN_FIRST", SHOWN_FIRST.into()),
        ];
        Ok(render_friendly_query(include_str!("../kql/ranked_cases.kql"), &values)?.trim_end().into())
    }
}

/// Whether `analyzer`, a dynamic value, names this one.
pub(crate) fn is_analyzer(analyzer: &str, expected: &ComponentVersion) -> Result<String> {
    let revision = match &expected.revision {
        Some(value) => format!("tostring({analyzer}.revision) == {}", string(value)?),
        None => format!("isnull({analyzer}.revision)"),
    };
    Ok(format!(
        "tostring({analyzer}.component) == {} and tostring({analyzer}.version) == {} and {revision}",
        string(&expected.component)?,
        string(expected.version.as_deref().unwrap_or_default())?
    ))
}

/// Whether `rules` made an analysis. For any table that has the columns `Analyzer` and `RulesVersion`.
pub(crate) fn is_made_by(rules: &AnalysisRules) -> Result<String> {
    let analyzer = is_analyzer("todynamic(Analyzer)", &rules.analyzer)?;
    Ok(format!("coalesce({analyzer} and RulesVersion == {},false)", string(&rules.version)?))
}
