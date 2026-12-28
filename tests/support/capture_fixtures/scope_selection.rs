//! Reproduce the target of an archived fixture when the test replays it through a real collector.
//! A production request already knows its selection and never reconstructs it from the answer.
use crate::{
    facts::EngineFact,
    telemetry::{CollectionDescription, CollectionSelection},
};
use culprit_knowledge_roster::mssql::{facts::MssqlFact, resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE};

pub fn snapshot(source: &CollectionDescription) -> Option<CollectionSelection> {
    let dataset = source.observation.snapshot()?.dataset;
    let EngineFact::Mssql(scope) = source.recorded_scope()? else { return None };
    let target = match scope {
        MssqlFact::MssqlPoolSettingsScope { .. } => {
            return Some(CollectionSelection::source_snapshot(dataset, MSSQL_POOL_SETTINGS_SOURCE));
        }
        MssqlFact::FocusedRequestMemoryScope { result } => {
            return Some(CollectionSelection::focused_request_snapshot(dataset, result.focus.clone()));
        }
        MssqlFact::TableMemoryScope { target, .. } => MssqlFact::TableMemorySelection(target.clone()),
        MssqlFact::FullTextPopulationsScope { target, .. } => MssqlFact::FullTextPopulationsSelection(target.clone()),
        MssqlFact::ColumnstoreRowgroupsScope { target, .. } => MssqlFact::ColumnstoreRowgroupsSelection(target.clone()),
        MssqlFact::CacheEntryMemoryScope { focus } => MssqlFact::CacheEntryMemorySelection(focus.clone()),
        MssqlFact::PageWaitWritersScope { focus, .. } => MssqlFact::PageWaitWritersSelection(focus.clone()),
        MssqlFact::PageTaskHoldersScope { focus, .. } => MssqlFact::PageTaskHoldersSelection(focus.clone()),
        _ => return None,
    };
    Some(CollectionSelection::target_snapshot(dataset, EngineFact::Mssql(target)))
}
