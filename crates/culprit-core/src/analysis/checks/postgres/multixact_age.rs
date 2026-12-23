//! Attach the captured native MultiXact readings to the registered diagnosis.

use crate::analysis::checks::context::CheckContext;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::Contributed;

use culprit_postgres_knowledge::multixact::{AgeReading, MultixactAgeDiagnosis};

/// An age below the default limit may still be past the server's own, so an unread limit proves nothing.
fn has_multixacts(s: &Snapshot) -> bool {
    let mut ages = crate::facts::postgres::multixacts(s).peekable();
    ages.peek().is_some() && ages.all(|age| age.freeze_max_age.is_some())
}

check!(MultixactAgeCheck: culprit_postgres_knowledge::multixact::DECLARATION, kit = run, observes = has_multixacts);

pub(crate) fn bind<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &culprit_model::SnapshotBase,
) -> MultixactAgeDiagnosis<'a> {
    let ages = crate::facts::postgres::multixacts(source.wire())
        .map(|age| AgeReading { subject: &age.subject, age: age.age, freeze_max_age: age.freeze_max_age })
        .collect();
    MultixactAgeDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), ages))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
