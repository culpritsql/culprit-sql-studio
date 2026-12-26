//! An engine may sanitize its native fields. Core owns the snapshot traversal and coverage.

use crate::telemetry::StatementGrantSnapshot;
use culprit_model::{GrammarProfile, i18n::Message, native_counters::NativeCounterSet};
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;

pub struct SharingGap {
    pub source: &'static str,
    pub reason: Message,
}

impl NativeSnapshotRedaction for super::Portable {}

pub trait NativeSnapshotRedaction: Send + Sync {
    /// An unsupported or invalid summary must be withdrawn, even if another plan was valid.
    fn page_server_reads(&self, _summary: &mut PageServerReadSummary) -> culprit_model::Result<()> {
        Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
    }

    /// Counters that aren't valid are missing from every source that contributes to them. A property whose name the
    /// engine doesn't know is hidden.
    fn resource_counters(
        &self,
        counters: Vec<NativeCounterSet>,
        known: Option<fn(&str) -> bool>,
    ) -> Result<Vec<NativeCounterSet>, Vec<SharingGap>> {
        let known = |name: &str| known.is_some_and(|known| known(name));
        culprit_model::redact::redact_resource_counters(counters, known).map_err(|_| {
            vec![SharingGap {
                source: crate::source_id::RESOURCES,
                reason: culprit_model::message!("collection.invalid_source"),
            }]
        })
    }

    fn statement_grants(&self, grants: &mut Vec<StatementGrantSnapshot>, _grammar: &GrammarProfile) {
        grants.clear();
    }
}
