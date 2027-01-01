//! Match logical positions, independent of fetch order, parent modification
//! clocks and the physical IDs that a rebuild can replace.
use super::{MssqlColumnstoreConfiguration, MssqlIndexConfiguration, MssqlIndexSnapshot, MssqlStoredIndexOptions};
use crate::catalog::{MssqlCatalogAvailability, expression};
use std::collections::BTreeMap;

fn measured_change<T: PartialEq>(before: Option<T>, after: Option<T>) -> bool {
    before.zip(after).is_some_and(|(previous, current)| previous != current)
}

// The index validators guarantee a unique key within each of these collections.
fn by_position<T>(rows: &[T], position: impl Fn(&T) -> u32) -> BTreeMap<u32, &T> {
    rows.iter().map(|row| (position(row), row)).collect()
}

impl MssqlIndexSnapshot {
    pub(crate) fn definition_changed(&self, next: &Self) -> bool {
        self.parent_kind != next.parent_kind
            || self.index_id != next.index_id
            || self.type_code != next.type_code
            || self.unique != next.unique
            || self.primary_key != next.primary_key
            || self.disabled != next.disabled
            || self.indexed_columns_changed(next)
            || self.columnstore.as_ref().zip(next.columnstore.as_ref()).is_some_and(|(a, b)| a.definition_changed(b))
            || self
                .configuration
                .as_ref()
                .zip(next.configuration.as_ref())
                .is_some_and(|(a, b)| a.definition_changed(b))
            || expression::changed(&self.filter, &next.filter)
    }

    fn indexed_columns_changed(&self, next: &Self) -> bool {
        by_position(&self.columns, |c| c.index_column_id) != by_position(&next.columns, |c| c.index_column_id)
    }
}

impl MssqlIndexConfiguration {
    pub(crate) fn definition_changed(&self, next: &Self) -> bool {
        if self.options.as_ref().zip(next.options.as_ref()).is_some_and(|(a, b)| a.changed(b)) {
            return true;
        }
        if !self.partitions_complete || !next.partitions_complete {
            return false;
        }
        // Every index has a partition. Without one, it appeared after the read had listed them.
        if self.partitions.is_empty() || next.partitions.is_empty() {
            return false;
        }
        let before = by_position(&self.partitions, |p| p.partition_number);
        let after = by_position(&next.partitions, |p| p.partition_number);
        if before.keys().ne(after.keys()) {
            return true;
        }
        before.values().zip(after.values()).any(|(a, b)| {
            measured_change(a.data_compression, b.data_compression)
                || measured_change(a.xml_compression, b.xml_compression)
        })
    }
}

impl MssqlStoredIndexOptions {
    fn changed(&self, next: &Self) -> bool {
        measured_change(self.fill_factor, next.fill_factor)
            || measured_change(self.padded, next.padded)
            || measured_change(self.ignore_duplicate_key, next.ignore_duplicate_key)
            || measured_change(self.allow_row_locks, next.allow_row_locks)
            || measured_change(self.allow_page_locks, next.allow_page_locks)
    }
}

impl MssqlColumnstoreConfiguration {
    pub(crate) fn definition_changed(&self, next: &Self) -> bool {
        // A measured NULL delay means automatic management. An unread delay
        // does not establish a transition to or from the automatic mode.
        let delay = |config: &Self| {
            (config.compression_delay_availability == MssqlCatalogAvailability::Available)
                .then_some(config.compression_delay_minutes)
        };
        if measured_change(delay(self), delay(next)) {
            return true;
        }
        let previous = by_position(&self.columns, |column| column.index_column_id);
        next.columns.iter().any(|b| {
            previous.get(&b.index_column_id).is_some_and(|a| {
                measured_change(a.column_store_order_ordinal, b.column_store_order_ordinal)
                    || measured_change(a.data_clustering_ordinal, b.data_clustering_ordinal)
            })
        })
    }
}
