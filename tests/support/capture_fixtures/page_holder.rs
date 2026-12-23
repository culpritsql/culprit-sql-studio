//! Native compatibility requires actual task evidence; only a separately validated positive qualifies a holder.

use culprit_mssql::request_work::page_waits::holders::PageTaskIdentity;

use culprit_mssql::request_work::page_waits::{capture::ActivityRequestSelector, holders::PageTaskHolderRelation};

use culprit_core::telemetry::*;
use culprit_model::{
    error::{Error, Result},
    wait_resources::WaitResourceKind,
};
use culprit_protocol::NativeReadContext;

#[derive(Default)]
pub struct NativeHolderEvidence {
    native_task_waits: usize,
    qualified_points: usize,
}

impl NativeHolderEvidence {
    pub fn observe_page(
        &mut self,
        page: &PageWaitObservation,
        original_requests: &[ActivityRequestSelector],
    ) -> Result<()> {
        if !original_requests.iter().any(|original| {
            original.key == page.request.key
                && page.request.statement_identity.as_ref() == Some(&original.statement_identity)
        }) {
            return Err(invalid("native page row did not retain a request from the exact original roster"));
        }
        if page.task_wait.as_ref().is_some_and(|task| task.resource.kind == WaitResourceKind::MemoryPage) {
            self.native_task_waits += 1;
        }
        Ok(())
    }

    pub fn observe_qualified_points(&mut self, points: usize) {
        self.qualified_points += points;
    }

    pub fn native_task_waits(&self) -> usize {
        self.native_task_waits
    }

    pub fn has_qualified_holder(&self) -> bool {
        self.qualified_points > 0
    }

    pub fn require_compatibility(&self) -> Result<()> {
        if self.native_task_waits == 0 {
            return Err(invalid(
                "finite owned native page workload exposed no original native page-latch task evidence",
            ));
        }
        Ok(())
    }

    pub fn require_qualified_holder(&self) -> Result<()> {
        self.require_compatibility()?;
        if !self.has_qualified_holder() {
            return Err(invalid(
                "finite owned native page workload did not expose a qualified blocking-task/request relationship; no positive proof",
            ));
        }
        Ok(())
    }
}

pub mod identity_receipt;

fn invalid(reason: &str) -> Error {
    Error::invalid(reason)
}

pub fn validate_actual_points(row: &PageTaskHolderObservation, context: &NativeReadContext) -> Result<usize> {
    let points = [
        (row.page.as_ref().and_then(|page| page.task_wait.as_ref()), &row.before),
        (row.after_task.as_ref(), &row.after),
    ];
    let mut qualified = 0;
    for (task, point) in points {
        if point.holder.relation != PageTaskHolderRelation::QualifiedRequest {
            continue;
        }
        let task = task.ok_or_else(|| invalid("native holder positive omitted original waiting-task row"))?;
        let owner = point.holder.task.as_ref().ok_or_else(|| invalid("native holder task absent"))?;
        let request = point.holder.request.as_ref().ok_or_else(|| invalid("native holder request absent"))?;
        if !owner.matches_reported_holder(task)
            || !owner.matches_activity_key(&request.key)
            || request.key.request.is_none()
            || request.statement_identity.is_none()
            || owner.task_address == task.task_address
            || point.database_writable != context.database_writable
        {
            return Err(invalid("native holder proof did not bind the actual reported task and request generations"));
        }
        qualified += 1;
    }
    Ok(qualified)
}
