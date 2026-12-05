//! Project an admitted scan for publication without rerunning its checks.

use culprit_core::{Finding, Report, ResolvedReport, Result};
use culprit_model::disclosure::SqlDisclosure;

pub(super) fn report(source: &ResolvedReport<'_>) -> Result<Report> {
    let policy = SqlDisclosure::redacted(source.snapshot().engine().grammar());
    let mut report = source.wire().clone();
    report.snapshot = culprit_core::redact::redact_snapshot_in(source.snapshot())?;
    if let Some(workload) = &mut report.snapshot.workload {
        for query in &mut workload.queries {
            query.text = policy.sql(&query.text).into_owned();
            query.parameters = query.parameters.as_ref().map(|_| "?".into());
            for plan in &mut query.plans {
                plan.compiled = None;
            }
        }
    }
    for column in &mut report.snapshot.columns {
        column.default = column.default.as_deref().map(|sql| policy.sql(sql).into_owned());
    }
    for index in &mut report.snapshot.indexes {
        index.filter = index.filter.as_deref().map(|sql| policy.sql(sql).into_owned());
    }
    for finding in &mut report.findings {
        project_finding(finding, policy);
    }
    for section in report.sections.iter_mut().flatten() {
        section.header.withhold_database_identity();
    }
    if let Some(section) = &mut report.job_section {
        section.header.withhold_database_identity();
    }
    // The owner-qualified Jobs section already carries the public rows.
    report.jobs = None;
    report.summary.headline = policy.opaque(&report.summary.headline).into();
    report.summary.headline_message = None;
    report.summary.takeaway = report.summary.takeaway.as_deref().map(|text| policy.opaque(text).into());
    report.summary.takeaway_message = None;
    for ddl in &mut report.summary.table_ddls {
        ddl.text = policy.sql(&ddl.text).into_owned();
        for item in &mut ddl.items {
            item.sql = item.sql.as_deref().map(|sql| policy.sql(sql).into_owned());
            item.note = None;
        }
    }
    Ok(report)
}

pub(super) fn finding(source: &Finding, policy: SqlDisclosure) -> Finding {
    let mut projected = source.clone();
    project_finding(&mut projected, policy);
    projected
}

fn project_finding(finding: &mut Finding, policy: SqlDisclosure) {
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
        fix.sql = fix.sql.as_deref().map(|sql| policy.sql(sql).into_owned());
        fix.cost = fix.cost.as_deref().map(|text| policy.opaque(text).into());
    }
    for text in finding.base.verify.iter_mut().chain(&mut finding.base.caveats) {
        *text = policy.opaque(text).into();
    }
}

pub(super) fn drift(source: &culprit_core::Drift) -> Result<culprit_core::Drift> {
    use culprit_core::DriftKind::{Column, Index, Setting, Table, Version};
    use culprit_model::disclosure::SqlFragment;

    let roster = culprit_portable_roster::builtin_roster();
    let policy_a = SqlDisclosure::redacted(roster.require(&source.a.engine)?.grammar());
    let policy_b = SqlDisclosure::redacted(roster.require(&source.b.engine)?.grammar());
    let mut drift = source.clone();
    for item in &mut drift.items {
        let value = |text: &str, policy: SqlDisclosure| match item.kind {
            Index | Table => policy.sql(text).into_owned(),
            Setting | Column => policy.project(SqlFragment::Literal(text)).into_owned(),
            Version => text.into(),
        };
        item.a = item.a.as_deref().map(|text| value(text, policy_a));
        item.b = item.b.as_deref().map(|text| value(text, policy_b));
        item.title.clone_from(&item.subject);
        // Suggested DDL may contain a definition supplied by either side.
        item.sql = None;
        item.sql_for = None;
    }
    Ok(drift)
}
