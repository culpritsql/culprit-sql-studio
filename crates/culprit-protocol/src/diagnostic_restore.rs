//! Recovery enumerates authenticated inputs. The host qualifies and installs their diagnostic meaning.
use async_trait::async_trait;
use culprit_model::Result;

use crate::{CaptureFileDomain, ReferenceCoverage};

pub trait DiagnosticCapturePolicy: CaptureFileDomain {
    type Focus;

    fn eligible_manifest(
        source: &Self::Description,
        lineage: Option<&Self::Investigation>,
        coverage: &ReferenceCoverage,
    ) -> Result<bool>;

    fn cacheable(source: &Self::Description, lineage: Option<&Self::Investigation>) -> Result<bool>;

    fn result_focus<'a>(
        source: &Self::Description,
        lineage: Option<&'a Self::Investigation>,
    ) -> Result<Option<&'a Self::Focus>>;

    fn retains_record(focus: &Self::Focus, row: &Self::Row) -> bool;
}

#[async_trait]
pub trait DiagnosticRestore<Store: ?Sized + Sync, Head: Sync, Range: Sync>: Send {
    fn recovery_store_id(&self) -> Option<&str>;

    async fn restore_head(&mut self, store: &Store, head: &Head) -> Result<()>;
    async fn restore_original(&mut self, store: &Store, range: &Range) -> Result<()>;
}
