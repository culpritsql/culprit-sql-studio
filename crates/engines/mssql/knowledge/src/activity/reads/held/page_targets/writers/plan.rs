//! Bind a selected original native plan to the checked catalog object/index before XML privacy removes its
//! database namespace. This proves planned write access, never a physical page/partition contribution or owner. A plan has
//! names and a page has numbers, so without the names of the catalog a plan that writes stays unresolved.
use crate::request_work::page_waits::writers::{MAX_PAGE_WAIT_WRITE_ACCESSES, MssqlPageWriteAccess};
use crate::request_work::page_waits::{MappedPageIdentity, MappedPageTarget};
use culprit_model::Result;
use culprit_mssql_portable::plan::{PlannedWrites, WriteTarget, WrittenObject, planned_writes};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::{CollectionStop, NativeReadContext};

pub struct Access {
    pub relation: PageWriterRelation,
    pub writes: Vec<MssqlPageWriteAccess>,
}

pub fn classify(xml: &str, statement: &str, target: &MappedPageTarget, context: &NativeReadContext) -> Result<Access> {
    if !context.has_qualified_local_owner() || !target.is_identified() {
        return Err(CollectionStop::InvalidPage.error());
    }
    let database = context.target.database().ok_or_else(|| CollectionStop::InvalidPage.error())?;
    let object = target.object.as_ref().map(|object| WrittenObject {
        schema: &object.schema,
        table: &object.name,
        index: object.index_name.as_deref(),
    });
    let target = WriteTarget { database: &database.database, object };
    let (relation, writes) = match planned_writes(xml, statement, target, MAX_PAGE_WAIT_WRITE_ACCESSES) {
        Some(PlannedWrites::Target(writes)) => (PageWriterRelation::TargetObjectWrite, writes),
        Some(PlannedWrites::OtherTarget) => (PageWriterRelation::OtherTarget, vec![]),
        Some(PlannedWrites::Unnamed) => (PageWriterRelation::UnnamedTarget, vec![]),
        Some(PlannedWrites::ReadOnly) => (PageWriterRelation::ReadOnlyPlan, vec![]),
        None => (PageWriterRelation::Unsupported, vec![]),
    };
    Ok(Access { relation, writes })
}
