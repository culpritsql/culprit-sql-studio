//! An engine may sanitize its native fields. Core owns the snapshot traversal and coverage.

use crate::{NativeSnapshotFacts, telemetry::StatementGrantSnapshot};
use culprit_model::{GrammarProfile, Profile, StampLookup, i18n::Message, native_counters::NativeCounterSet};
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;

pub struct SharingGap {
    pub source: &'static str,
    pub reason: Message,
}

/// Withholding one family and failing to validate the remaining counters are independent outcomes.
pub struct SharedResourceCounters {
    pub withheld: Option<SharingGap>,
    pub counters: Result<Vec<NativeCounterSet>, SharingGap>,
}

impl NativeSnapshotRedaction for super::Portable {}

pub trait NativeSnapshotRedaction: Send + Sync {
    /// An unsupported or invalid summary must be withdrawn, even if another plan was valid.
    fn page_server_reads(&self, _summary: &mut PageServerReadSummary) -> culprit_model::Result<()> {
        Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
    }

    fn resource_counters(
        &self,
        counters: Vec<NativeCounterSet>,
        _profile: &Profile,
        lookup: &StampLookup<'_>,
    ) -> SharedResourceCounters {
        let counters =
            culprit_model::redact::redact_resource_counters(counters, "", |_| Ok(false), lookup).map_err(|_| {
                SharingGap {
                    source: crate::source_id::RESOURCES,
                    reason: culprit_model::message!("collection.invalid_source"),
                }
            });
        SharedResourceCounters { withheld: None, counters }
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
