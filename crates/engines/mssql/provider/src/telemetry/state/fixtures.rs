use super::*;
use crate::resources::test_support::{FakeRead, traced::ReadTrace};
use std::ops::{Deref, DerefMut};

pub(super) fn native_budget(subject: &CollectionSubject, caller: &CollectionBudget) -> CollectionBudget {
    if pool_operational::is_pool(subject) { pool_operational_budget(caller) } else { caller.clone() }
}
pub(super) fn open_reader(
    reader: impl NativeRead + 'static,
    subject: &CollectionSubject,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<OperationalCapture> {
    subject::is_shared(subject)?;
    Ok(Box::new(FrozenReader::bind(reader, Capture::new(subject.clone(), budget.clone(), host, port, None))))
}

pub(super) struct NativeOperational {
    pub(super) capture: OperationalCapture,
    pub(super) trace: Arc<ReadTrace>,
    pub(super) budget: CollectionBudget,
}
impl NativeOperational {
    pub(super) fn with_io(
        io: FakeRead,
        subject: &CollectionSubject,
        caller: &CollectionBudget,
        host: String,
        port: u16,
    ) -> Result<Self> {
        caller.validate()?;
        let budget = native_budget(subject, caller);
        let (reader, trace) = io.traced();
        Ok(Self { capture: open_reader(reader, subject, &budget, host, port)?, trace, budget })
    }
}
impl Deref for NativeOperational {
    type Target = dyn NativeFrozenCapture<Frame = OperationalFrame, Work = SourceReadMetrics>;
    fn deref(&self) -> &Self::Target {
        &*self.capture
    }
}
impl DerefMut for NativeOperational {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.capture
    }
}
