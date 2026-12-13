use crate::activity::ActivityApproval;
use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_model::{Error, ErrorCode};
use culprit_mssql_knowledge::resources::{
    counter_capture::{CounterFrame, CounterRead, wait_budget},
    reads::counters::Capture,
};
use culprit_protocol::CollectionBudget;
use culprit_protocol::CollectionSubject;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub type CounterCapture = Box<dyn NativeFrozenCapture<Frame = CounterFrame, Work = SourceReadMetrics>>;

pub fn memory_failure_budget(caller: &CollectionBudget) -> CollectionBudget {
    const OBSERVATION_CLOCKS: u32 = 2;
    ReadSession::budget_including_setup(
        caller,
        culprit_mssql_knowledge::scan::areas::memory_failures::bounded_budget(caller, OBSERVATION_CLOCKS),
    )
}
pub(super) fn budget(point: CounterRead, caller: &CollectionBudget) -> CollectionBudget {
    match point {
        CounterRead::Waits => wait_budget(caller),
        CounterRead::MemoryFailures => memory_failure_budget(caller),
    }
}
pub(crate) fn open(
    pool: Arc<Pool>,
    point: CounterRead,
    subject: &CollectionSubject,
    caller: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<CounterCapture> {
    let budget = budget(point, caller);
    if profile.is_some() && budget != *caller {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(profile) = &profile {
        io = io.with_profile(profile.guard().clone());
    }
    from_reader(io, point, subject, budget.max_snapshot_rows, host, port, profile)
}
pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    point: CounterRead,
    subject: &CollectionSubject,
    max_rows: u32,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<CounterCapture> {
    let declaration =
        Capture::new(point, subject, max_rows, host, port, profile.as_ref().map(ActivityApproval::binding))?;
    Ok(Box::new(FrozenReader::bind(io, declaration)))
}
#[cfg(test)]
pub(super) mod fixtures {
    use super::*;
    use crate::resources::test_support::{FakeRead, traced::ReadTrace};
    use std::ops::{Deref, DerefMut};

    pub(in crate::telemetry) struct NativeCounter {
        capture: CounterCapture,
        pub(in crate::telemetry) trace: Arc<ReadTrace>,
    }
    impl Deref for NativeCounter {
        type Target = dyn NativeFrozenCapture<Frame = CounterFrame, Work = SourceReadMetrics>;
        fn deref(&self) -> &Self::Target {
            &*self.capture
        }
    }
    impl DerefMut for NativeCounter {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut *self.capture
        }
    }
    pub(in crate::telemetry) fn capture(
        io: FakeRead,
        point: CounterRead,
        subject: &CollectionSubject,
        caller: &CollectionBudget,
        profile: Option<ActivityApproval>,
    ) -> Result<NativeCounter> {
        let budget = budget(point, caller);
        let limit = ReadSession::budget_after_setup(budget.clone())?.max_queries;
        let (io, trace) = io.with_query_limit(limit).traced();
        let capture =
            from_reader(io, point, subject, budget.max_snapshot_rows, "fixture.invalid".into(), 1433, profile)?;
        Ok(NativeCounter { capture, trace })
    }
}
