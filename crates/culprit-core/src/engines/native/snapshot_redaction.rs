//! An engine may sanitize its native fields. Core owns the snapshot traversal and coverage.

use crate::{NativeSnapshotFacts, telemetry::StatementGrantSnapshot};
use culprit_model::{GrammarProfile, StampLookup, i18n::Message, native_counters::NativeCounterSet};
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

    /// Whether this engine's readers write a property with this name beside a counter. A shared copy hides others.
    fn known_counter_property(&self, _name: &str) -> bool {
        false
    }

    /// Counters that aren't valid are missing from every source that contributes to them.
    fn resource_counters(
        &self,
        counters: Vec<NativeCounterSet>,
        lookup: &StampLookup<'_>,
    ) -> Result<Vec<NativeCounterSet>, Vec<SharingGap>> {
        let known = |name: &str| self.known_counter_property(name);
        culprit_model::redact::redact_resource_counters(counters, known, lookup).map_err(|_| {
            vec![SharingGap {
                source: crate::source_id::RESOURCES,
                reason: culprit_model::message!("collection.invalid_source"),
            }]
        })
    }

    /// An engine that keeps facts of its own must say how to mask them. Until then none are shared.
    fn snapshot_facts(
        &self,
        facts: &mut Option<NativeSnapshotFacts>,
        _grammar: &GrammarProfile,
        _lookup: &StampLookup<'_>,
    ) {
        *facts = None;
    }

    fn statement_grants(
        &self,
        grants: &mut Vec<StatementGrantSnapshot>,
        _grammar: &GrammarProfile,
        _lookup: &StampLookup<'_>,
    ) {
        grants.clear();
    }
}
