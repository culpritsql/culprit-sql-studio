//! Which cases a window has, the worst first, and which findings count at all. The answer views, the alerts and the product's
//! own read choose with these texts, so all name the same analysis for the same case.
use super::literal;
use culprit_evidence::analytical::{
    query_helpers::{ended_lifecycles, render_friendly_query},
    ranked_answers::{AnalysisRules, JUDGED_READ, NEWEST_FIRST, SHOWN_FIRST, WORST_FIRST},
};
use culprit_model::{ComponentVersion, Result};

/// Published analyses and the reader who chooses among them, each as SQL.
pub(crate) struct Analyses<'a> {
    /// The publications to read from.
    pub published: &'a str,
    /// Of a publication: whether the reader's own rules made it.
    pub is_configured: &'a str,
    /// Which rows of the incidents and of the findings may belong to them.
    pub stored: &'a str,
}

impl Analyses<'_> {
    fn text(&self) -> Result<String> {
        let values = [
            ("$PUBLISHED", self.published.into()),
            ("$IS_CONFIGURED", self.is_configured.into()),
            ("$JUDGED_READ", JUDGED_READ.into()),
        ];
        Ok(render_friendly_query(include_str!("../sql/analyses.sql"), &values)?.trim_end().into())
    }

    /// Selects the `RangeId` and the `CaseId` of each finding that doesn't count, because an analysis of the same read that
    /// comes first judged its check or found the same.
    pub(crate) fn overruled_findings(&self) -> Result<String> {
        let values =
            [("$ANALYSES", self.text()?), ("$STORED", self.stored.into()), ("$SHOWN_FIRST", SHOWN_FIRST.into())];
        Ok(render_friendly_query(include_str!("../sql/overruled_findings.sql"), &values)?.trim_end().into())
    }
}

pub(crate) struct RankedCases<'a> {
    pub analyses: Analyses<'a>,
    pub window_from: &'a str,
    pub window_until: &'a str,
}

impl RankedCases<'_> {
    /// Opens a `WITH` and defines `Ranked` in it.
    pub(crate) fn text(&self) -> Result<String> {
        let values = [
            ("$ANALYSES", self.analyses.text()?),
            ("$OVERRULED_FINDINGS", self.analyses.overruled_findings()?),
            ("$STORED", self.analyses.stored.into()),
            ("$WINDOW_FROM", self.window_from.into()),
            ("$WINDOW_UNTIL", self.window_until.into()),
            ("$ENDED", ended_lifecycles(|name| Ok(literal(name)))?),
            ("$WORST_FIRST", WORST_FIRST.into()),
            ("$NEWEST_FIRST", NEWEST_FIRST.into()),
            ("$SHOWN_FIRST", SHOWN_FIRST.into()),
        ];
        Ok(render_friendly_query(include_str!("../sql/ranked_cases.sql"), &values)?.trim_end().into())
    }
}

/// Whether `analyzer`, a column with JSON, names this one.
pub(crate) fn is_analyzer(analyzer: &str, expected: &ComponentVersion) -> String {
    let parts = [
        ("component", Some(expected.component.as_str())),
        ("version", expected.version.as_deref()),
        ("revision", expected.revision.as_deref()),
    ];
    let is = |(part, value): (&str, Option<&str>)| {
        format!("JSONExtractString({analyzer},'{part}')={}", literal(value.unwrap_or_default()))
    };
    parts.map(is).join(" AND ")
}

/// Whether `rules` made an analysis. For any table that has the columns `Analyzer` and `RulesVersion`.
pub(crate) fn is_made_by(rules: &AnalysisRules) -> String {
    let analyzer = is_analyzer("Analyzer", &rules.analyzer);
    format!("toBool(ifNull({analyzer} AND RulesVersion={},0))", literal(&rules.version))
}
