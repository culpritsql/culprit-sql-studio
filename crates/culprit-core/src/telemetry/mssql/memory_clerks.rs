//! Bind the memory-clerk source to the authenticated instance or original pool authority.
use super::mssql_pool_current_authority;
use crate::telemetry::CapturedOperationalRead;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, identity::SharedResourceKind};
use culprit_protocol::CollectionTarget;

impl CapturedOperationalRead {
    /// The original shared instance owns this family. A selected database or current member never replaces it.
    pub fn memory_clerk_source(&self) -> culprit_model::error::Result<&StateSourceCoverage> {
        let pool = mssql_pool_current_authority(&self.description)?.is_some_and(|authority| authority.native.is_some());
        if !self.is_valid()
            || !pool
                && !matches!(&self.description.target, CollectionTarget::Shared(resource)
                if resource.kind == SharedResourceKind::Instance)
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.source_coverage(crate::source_id::MEMORY_CLERKS)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}
