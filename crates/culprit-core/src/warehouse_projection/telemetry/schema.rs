//! One complete catalog capture per dataset. Partial reads cannot replace a known table list.
use super::{
    EvidenceCapture, SnapshotDataset, WarehouseWindowGap, WindowNativeClock, captures_of, clock_sort_key,
    name_unexplained,
};
use crate::{WindowSchemaCatalog, retained_synthesis::collected_evidence::catalogs::ShownCatalog};
use culprit_evidence::original_projection::catalog::rows::CatalogRows;
use culprit_model::{Result, UtcInstant};

struct Head<'a> {
    dataset: SnapshotDataset,
    bounds: Option<(UtcInstant, UtcInstant)>,
    capture: &'a EvidenceCapture,
}

#[derive(Default)]
pub(super) struct SchemaHeads<'a>(Vec<Head<'a>>);

impl<'a> SchemaHeads<'a> {
    pub(super) fn consider(&mut self, capture: &'a EvidenceCapture, clock: &WindowNativeClock) {
        if !capture.is_read_complete() {
            return;
        }
        let Some(snapshot) = capture.source().observation.snapshot() else { return };
        let dataset = snapshot.dataset;
        if !matches!(
            dataset,
            SnapshotDataset::Tables
                | SnapshotDataset::Indexes
                | SnapshotDataset::Columns
                | SnapshotDataset::ForeignKeys
        ) {
            return;
        }
        let bounds = clock_sort_key(clock).map(|(from, until)| (from.clone(), until.clone()));
        let candidate = Head { dataset, bounds, capture };
        match self.0.iter_mut().find(|head| head.dataset == dataset) {
            Some(head) if head.bounds <= candidate.bounds => *head = candidate,
            Some(_) => (),
            None => self.0.push(candidate),
        }
    }

    /// `None` if the window has no catalog, or an empty one. The window names a capture that the engine can't read.
    pub(super) fn catalog(mut self, gaps: &mut Vec<WarehouseWindowGap>) -> Result<Option<WindowSchemaCatalog>> {
        let Some(engine) = self.0.first().map(|head| head.capture.source().target.engine()) else { return Ok(None) };
        self.0.sort_by_key(|head| head.dataset == SnapshotDataset::Indexes);
        let captures = self.0.iter().map(|head| head.capture).collect::<Vec<_>>();
        let ShownCatalog { rows, unread, indexes_without_names } = captures_of(&engine).shown_catalog(&captures);
        for at in unread {
            name_unexplained(captures[at], gaps)?;
        }
        if indexes_without_names > 0 {
            let indexes = u32::try_from(indexes_without_names).unwrap_or(u32::MAX);
            gaps.push(WarehouseWindowGap::IndexColumnsNotRead { indexes });
        }
        let observed_at = self.0.into_iter().filter_map(|head| head.bounds).map(|(_, until)| until).max();
        let CatalogRows { tables, indexes, columns, foreign_keys, .. } = rows;
        let mut catalog = WindowSchemaCatalog {
            engine,
            observed_at,
            tables,
            indexes,
            columns,
            foreign_keys,
            missing_indexes: Vec::new(),
        };
        catalog.tables.sort_by(|a, b| (&a.schema, &a.name).cmp(&(&b.schema, &b.name)));
        catalog.indexes.sort_by(|a, b| (&a.schema, &a.table, &a.name).cmp(&(&b.schema, &b.table, &b.name)));
        catalog.columns.sort_by(|a, b| (&a.schema, &a.table, a.ordinal).cmp(&(&b.schema, &b.table, b.ordinal)));
        catalog.foreign_keys.sort_by(|a, b| (&a.schema, &a.table, &a.name).cmp(&(&b.schema, &b.table, &b.name)));
        Ok((!catalog.is_empty()).then_some(catalog))
    }
}

#[cfg(test)]
mod tests;
