use super::*;
use crate::resources::test_support::{FakeRead, traced::ReadTrace};
use culprit_core::{
    facts::mssql::{bind_operational_capture, bind_reader_work},
    read_adapter::{BoundFrozenReader, FrozenSource},
};
use std::ops::{Deref, DerefMut};

type Source = FrozenSource<BoundFrozenReader<OperationalFrame, SourceReadMetrics>>;
pub(super) fn native_budget(request: &CollectionRequest) -> CollectionBudget {
    if pool_operational::is_pool(&request.subject) {
        pool_operational_budget(&request.budget)
    } else {
        request.budget.clone()
    }
}
pub(super) fn bind(
    reader: impl NativeRead + 'static,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<Source> {
    subject::is_shared(&request.subject)?;
    let native = OperationalReader::new(reader, request.subject.clone(), request.budget.clone(), host, port, None);
    bind_operational_capture(Box::new(native), request, bind_reader_work)
}

pub(super) struct BoundOperational {
    pub(super) source: Source,
    pub(super) trace: Arc<ReadTrace>,
    pub(super) request: CollectionRequest,
}
impl BoundOperational {
    pub(super) fn with_io(io: FakeRead, request: &CollectionRequest, host: String, port: u16) -> Result<Self> {
        request.validate()?;
        let request = CollectionRequest { budget: native_budget(request), ..request.clone() };
        let (reader, trace) = io.traced();
        Ok(Self { source: bind(reader, &request, host, port)?, trace, request })
    }
}
impl Deref for BoundOperational {
    type Target = Source;
    fn deref(&self) -> &Source {
        &self.source
    }
}
impl DerefMut for BoundOperational {
    fn deref_mut(&mut self) -> &mut Source {
        &mut self.source
    }
}
