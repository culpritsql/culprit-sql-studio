//! Project an admitted scan for publication without rerunning its checks.

use culprit_core::{Report, ResolvedReport, Result};
use culprit_model::disclosure::SqlDisclosure;

pub(super) fn report(source: &ResolvedReport<'_>) -> Result<Report> {
    culprit_workspace::presentation::disclosure::report(source)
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
