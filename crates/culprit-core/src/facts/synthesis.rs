//! Dispatch retained reads through the concrete variant authenticated in the original.
use super::EngineFact;
use culprit_checks::views::retained_failures::FailurePoint;

impl EngineFact {
    pub(crate) fn retained_failure_point(&self) -> Option<FailurePoint<'_>> {
        if let Some(event) = self.mssql_failure_point() {
            return Some(FailurePoint::observed(event.position, &event.statement, event.client.as_ref()));
        }
        if let Some(event) = self.postgres_failure_point() {
            let point = FailurePoint::observed(event.position, &event.statement, None);
            return Some(point.in_deadlock(event.deadlock_graph()));
        }
        self.mysql_failure_point().map(|event| FailurePoint::without_context(event.position))
    }
}
