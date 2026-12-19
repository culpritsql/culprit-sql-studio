//! One complete catalog capture per dataset. Partial reads cannot replace a known table list.
use super::{BuiltinWarehouseProjection, EvidenceCapture, SnapshotDataset, WindowNativeClock, clock_sort_key};
use crate::WindowSchemaCatalog;
use culprit_protocol::WarehouseProjection;

struct Head<'a> {
    dataset: SnapshotDataset,
    bounds: (String, String),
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
        let (from, until) = clock_sort_key(clock);
        let candidate = Head { dataset, bounds: (from.to_owned(), until.to_owned()), capture };
        match self.0.iter_mut().find(|head| head.dataset == dataset) {
            Some(head) if head.bounds <= candidate.bounds => *head = candidate,
            Some(_) => (),
            None => self.0.push(candidate),
        }
    }

    pub(super) fn catalog(self, projection: &BuiltinWarehouseProjection) -> Option<WindowSchemaCatalog> {
        let mut catalog = WindowSchemaCatalog::default();
        for Head { dataset, bounds: (_, until), capture } in self.0 {
            if !until.is_empty() && catalog.observed_at.as_deref().is_none_or(|prev| until.as_str() > prev) {
                catalog.observed_at = Some(until);
            }
            for record in capture.records() {
                projection.append_schema(&mut catalog, dataset, &record.row().record);
            }
        }
        catalog.tables.sort_by(|a, b| (&a.schema, &a.name).cmp(&(&b.schema, &b.name)));
        catalog.indexes.sort_by(|a, b| (&a.schema, &a.table, &a.name).cmp(&(&b.schema, &b.table, &b.name)));
        catalog.columns.sort_by(|a, b| (&a.schema, &a.table, a.ordinal).cmp(&(&b.schema, &b.table, b.ordinal)));
        catalog.foreign_keys.sort_by(|a, b| (&a.schema, &a.table, &a.name).cmp(&(&b.schema, &b.table, &b.name)));
        (!catalog.is_empty()).then_some(catalog)
    }
}
