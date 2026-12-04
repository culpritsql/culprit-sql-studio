use super::*;
pub(super) fn explain(
    snapshot: &mut Snapshot,
    access: culprit_core::EngineAccess,
) -> Option<Box<culprit_core::JobsReport>> {
    let fact = snapshot.jobs_fact()?;
    let source = crate::views::jobs::primary_source(fact)?.to_string();
    let result = crate::jobs::explain_snapshot(snapshot, access)
        .and_then(|report| report.map(Box::new).ok_or_else(|| culprit_core::Error::invalid(t!("view.jobs.invalid"))));
    admit_explanation(snapshot, source, culprit_core::message!("view.jobs.invalid"), result)
}
