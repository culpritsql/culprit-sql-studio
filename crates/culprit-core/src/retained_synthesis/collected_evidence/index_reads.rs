//! For how long nobody read the indexes of a saved capture. The rule adds it up from what the captures before it knew, also
//! those of the other members of a cluster.
use super::own::{captures_of, read_of};
use super::{Result, RetainedCoverage};
use crate::{
    Observation, ObservationBody, SnapshotDraft as Snapshot,
    evidence::NativeProjection,
    telemetry::{CollectionDescription, TelemetryRecord},
};
use culprit_checks::ledger::{self, SavedIndex};
use culprit_evidence::original_projection::catalog::provenance::CatalogProvenance;
use culprit_model::{
    Capability, MissingCapability, SourceId, SourceOutcome, SourceState, StateSourceCoverage,
    coverage::{OtherMember, OtherMembers},
    finding::CatalogObjectRef,
    i18n::{Message, MessageValue},
    ledger::{EarlierPages, HourPage},
    message,
};
use culprit_protocol::saved_scan::SavedIndexReads;

/// The capture itself is the first input of its analysis. The catalogs beside it follow.
const PRIMARY: u16 = 0;

/// The members of the cluster that keep counts of their own for the rows of this capture. `None` if one server counts all.
pub fn other_members(source: &CollectionDescription) -> Option<&OtherMembers> {
    source.observation.snapshot()?.sources.iter().find_map(|read| read.other_members.as_ref())
}

/// Why the server showed the indexes without how often they were used.
fn unread_use(source: &CollectionDescription) -> Option<Message> {
    source.observation.snapshot()?.sources.iter().find_map(StateSourceCoverage::unread_use_message)
}

/// `rows` says from which row of the capture each index came. Returns the page for the next capture.
pub(super) fn count_unread(
    original: &NativeProjection<'_>,
    rows: &CatalogProvenance,
    earlier: Option<&EarlierPages>,
    snapshot: &mut Snapshot,
) -> Result<Option<HourPage>> {
    if let Some(reason) = unread_use(original.source()) {
        snapshot.server.lose(MissingCapability::new(Capability::IndexUsage, reason));
        return Ok(None);
    }
    // A login without the right to see the counters gets the indexes without them.
    let has_reads = snapshot.indexes.is_empty() || snapshot.indexes.iter().any(|index| index.reads.is_some());
    let Some(reads) = captures_of(&snapshot.server.engine).index_reads().filter(|_| has_reads) else {
        return Ok(None);
    };
    let records = original.records();
    let ids = snapshot.indexes.iter().map(|index| {
        let row = rows.rows_of(PRIMARY, &CatalogObjectRef::from(&index.base)).next();
        match row.and_then(|row| records.get(row)).map(|record| &record.row().record) {
            Some(TelemetryRecord::Operational(row)) => id_of(row, reads).map(Some),
            _ => Ok(None),
        }
    });
    let ids = ids.collect::<Result<Vec<_>>>()?;
    let indexes = snapshot.indexes.iter_mut().zip(&ids);
    let indexes = indexes.filter_map(|(index, id)| Some(SavedIndex { index: &mut index.base, id: id.as_deref()? }));
    let others = other_members(original.source());
    let listed = others.map(|others| pages_of(others, original.source())).transpose()?;
    let counted = ledger::count_unread(read_of(original)?, reads, indexes.collect(), listed.as_deref(), earlier)?;
    let all_listed = others.is_none_or(|others| others.all_listed);
    if counted.unknown.is_empty() && all_listed {
        snapshot.set_index_usage_scope(Some(reads.scope));
        snapshot.server.deliver(Capability::IndexUsage);
        // A scan asks all members in one read. Here, their captures say the same together.
        let of_all = crate::own_policies(&snapshot.server.engine).evidence.per_node_index_usage_source;
        if let Some(source) = of_all.filter(|_| others.is_some()) {
            let source = SourceId::parse(source)?;
            let outcome = SourceOutcome { source, state: SourceState::Collected, reason: None };
            RetainedCoverage::record(&mut snapshot.sources, outcome);
        }
    } else {
        snapshot.server.lose(missing_members(&counted.unknown, all_listed));
    }
    Ok(counted.page)
}

/// The members with the names that their pages in the ledger have.
fn pages_of(others: &OtherMembers, source: &CollectionDescription) -> Result<Vec<OtherMember>> {
    let page_of = |member: &OtherMember| {
        let source = source.partition.logical_source_id(&source.target, &member.source)?;
        Ok(OtherMember { source, ..member.clone() })
    };
    others.listed.iter().map(page_of).collect()
}

/// The ID that every member of a cluster lists the index with.
fn id_of(row: &Observation, reads: SavedIndexReads) -> Result<String> {
    match (reads.id_names_member, &row.body) {
        (Some(member), ObservationBody::CatalogCounters(point)) => {
            let mut identity = point.catalog.identity.clone();
            identity.qualifiers.remove(member);
            identity.key()
        }
        _ => Ok(row.key.clone()),
    }
}

/// Why nobody knows which indexes the cluster needs.
fn missing_members(unknown: &[&OtherMember], all_listed: bool) -> MissingCapability {
    let names = unknown.iter().map(|member| &member.name).collect::<Vec<_>>();
    let reason = if all_listed {
        message!("collection.index_reads.unknown_members", members = MessageValue::names(&names))
    } else {
        message!("collection.index_reads.unlisted_members")
    };
    MissingCapability::new(Capability::IndexUsage, reason)
        .with_fix(message!("collection.index_reads.unknown_members.fix"))
}
