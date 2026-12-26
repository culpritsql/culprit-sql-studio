use crate::request_work::page_waits::capture::PageWaitLookup;
use crate::row::NativeRow;
use culprit_model::NativeIdentity;
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{CollectionTarget, SourcePartition};

pub fn lookup(row: &NativeRow) -> PageWaitLookup {
    let original = crate::activity::reads::held::rows::record(row).unwrap().unwrap().facts;
    let authority = crate::activity::reads::held::database_context::fixture::test_azure_authority(row).unwrap();
    let context = authority.capture_context().unwrap();
    let target: CollectionTarget = context.database.into();
    let partition = authority.source_partition().unwrap();
    let wait = original.wait.as_ref().unwrap();
    let resource = wait.identified_resources[0].clone();
    PageWaitLookup {
        origin: RequestOrigin {
            target: &target,
            partition: &partition,
            database_writable: context.writable,
            observed_at: &context.at,
            actor: &original.key,
            statement_identity: original.statement_identity.as_ref(),
            code: original.code.as_ref().map(|code| &code.identity),
        }
        .into_owned(),
        epoch: context.epoch.unwrap(),
        query_hash: original.query_hash.clone(),
        wait_type: wait.native_type.clone().unwrap(),
        resource,
        ran: None,
    }
}

pub fn lookup_with(
    base: &PageWaitLookup,
    target: Option<CollectionTarget>,
    partition: Option<SourcePartition>,
    database_writable: Option<Option<bool>>,
    statement_identity: Option<NativeIdentity>,
    epoch: Option<String>,
) -> PageWaitLookup {
    let origin = base.origin.as_origin();
    let target = target.unwrap_or_else(|| origin.target.clone());
    let partition = partition.unwrap_or_else(|| origin.partition.clone());
    let statement_identity = statement_identity.as_ref().or(origin.statement_identity);
    PageWaitLookup {
        origin: RequestOrigin {
            target: &target,
            partition: &partition,
            database_writable: database_writable.unwrap_or(origin.database_writable),
            observed_at: origin.observed_at,
            actor: origin.actor,
            statement_identity,
            code: None,
        }
        .into_owned(),
        epoch: epoch.unwrap_or_else(|| base.epoch.clone()),
        query_hash: base.query_hash.clone(),
        wait_type: base.wait_type.clone(),
        resource: base.resource.clone(),
        ran: base.ran.clone(),
    }
}
