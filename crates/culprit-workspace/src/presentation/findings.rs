//! Keep the admitted finding order and mask fields before a client formats them.

use culprit_core::{Category, Finding, Report, Severity};
use culprit_model::disclosure::SqlDisclosure;

pub fn select(report: &Report, category: Option<Category>, min: Severity) -> impl Iterator<Item = &Finding> {
    report
        .findings
        .iter()
        .filter(move |finding| finding.severity >= min && category.is_none_or(|category| finding.category == category))
}

/// The caller identifies whether the SQL can be projected using the report grammar.
#[derive(Clone, Copy)]
pub enum FixSql {
    ReportGrammar,
    Unproven,
}

pub fn project(finding: &mut Finding, policy: SqlDisclosure, fix_sql: FixSql) {
    finding.title = policy.opaque(&finding.title).into();
    finding.summary = policy.opaque(&finding.summary).into();
    finding.impact.label = policy.opaque(&finding.impact.label).into();
    finding.facts.statement = None;
    finding.facts.statement_grant = None;
    for metric in &mut finding.metrics {
        metric.label = policy.opaque(&metric.label).into();
        metric.text = metric.text.as_deref().map(|text| policy.opaque(text).into());
    }
    for query in &mut finding.queries {
        query.note = query.note.as_deref().map(|text| policy.opaque(text).into());
    }
    if let Some(fix) = &mut finding.fix {
        fix.summary = policy.opaque(&fix.summary).into();
        fix.sql = match fix_sql {
            FixSql::ReportGrammar => fix.sql.as_deref().map(|sql| policy.sql(sql).into_owned()),
            FixSql::Unproven => fix.sql.take().filter(|_| policy.allows_original()),
        };
        fix.cost = fix.cost.as_deref().map(|text| policy.opaque(text).into());
    }
    for text in finding.base.verify.iter_mut().chain(&mut finding.base.caveats) {
        *text = policy.opaque(text).into();
    }
}
