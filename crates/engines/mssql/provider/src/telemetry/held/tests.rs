//! Bind the reads of a held session to scripted servers.
use super::*;
use crate::capture_budgets::bounded;
use crate::local_source;
use crate::resources::test_support::FakeRead;
use crate::telemetry::streamed::tests::declared as streamed;
use culprit_model::SharedResourceIdentity;
use culprit_mssql_knowledge::{
    activity::reads::held::telemetry::{
        pages::{HolderRequest, WriterRequest},
        resources::{GrantRequest, TaskSpaceRequest},
    },
    capture_recipes::{self, DECLARED},
    request_work::compiler::CompilerLookup,
};
use culprit_protocol::{SourcePartition, request_work::RequestOrigin};
use futures_util::FutureExt;
use server::{Answer, HOST, PORT, ScriptedSession, Server};

mod blocking;
mod census;
mod compiler_admission;
mod current_execution_profile;
mod current_request_work;
mod full_log;
mod page_waits;
mod readable_secondary_recovery;
mod request_memory;
pub(in crate::telemetry) mod server;
mod task_space;
mod worker_starvation;

pub(in crate::telemetry) fn budget(read: &CaptureRead) -> CollectionBudget {
    crate::capture_budgets::bind(read.limit, &CollectionBudget::default())
}

pub(in crate::telemetry) fn row(id: &str) -> &'static CaptureRead {
    DECLARED.iter().find(|read| read.id == id).unwrap()
}

/// Open a recipe as the installed provider does, on a pool that has no server.
fn opened<D: HeldRequest + 'static>(id: &str, request: D, requested: &CollectionBudget) -> Result<DeclaredCapture<D>> {
    let pool = Arc::new(Pool::new(tiberius::Config::new(), None));
    open_declared(pool, row(id), request, requested, HOST.into(), PORT, None)
}

pub(in crate::telemetry) async fn owner(server: Server) -> local_source::Context {
    local_source::Context::read(&mut server.answering(Vec::new()), HOST, PORT).await.unwrap()
}

async fn instance(server: Server) -> (SharedResourceIdentity, SourcePartition) {
    let instance = owner(server).await.instance.unwrap();
    let epoch = Some(instance.capture_epoch().unwrap());
    (instance.identity.clone(), SourcePartition::InstanceLocal { member: Some(instance.identity), epoch })
}
