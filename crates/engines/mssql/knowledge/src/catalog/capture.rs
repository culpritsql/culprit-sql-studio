//! What a list of the catalog knows about its owner before its first row.
pub const INDEX_OPERATIONS_SOURCE: &str = "index operations";
use crate::reads::PageOpening;
use culprit_protocol::{CollectionTarget, SourcePartition};
pub struct CatalogHeader {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub observed_from: String,
}
impl PageOpening for CatalogHeader {
    fn owner(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }

    fn observed_from(&self) -> &str {
        &self.observed_from
    }
}
