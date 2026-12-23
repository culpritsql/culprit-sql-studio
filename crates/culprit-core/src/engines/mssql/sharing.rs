//! SQL Server's sharing rules for native evidence embedded in a snapshot.

use super::Mssql;
use crate::engines::{NativeSnapshotRedaction, SharedResourceCounters, SharingGap};
use crate::{NativeSnapshotFacts, telemetry::StatementGrantSnapshot};
use culprit_model::{GrammarProfile, Profile, StampLookup, native_counters::NativeCounterSet};
use culprit_mssql::redact;
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;

impl NativeSnapshotRedaction for Mssql {
    fn page_server_reads(&self, summary: &mut PageServerReadSummary) -> culprit_model::Result<()> {
        redact::redact_page_server_read_summary(summary)
    }

    fn resource_counters(
        &self,
        counters: Vec<NativeCounterSet>,
        profile: &Profile,
        lookup: &StampLookup<'_>,
    ) -> SharedResourceCounters {
        let (withheld_clerks, remaining) = redact::redact_mssql_resource_counters(counters, profile, lookup);
        SharedResourceCounters {
            withheld: withheld_clerks.then(|| SharingGap {
                source: crate::source_id::MEMORY_CLERKS,
                reason: culprit_model::message!("collected.memory_clerks.sharing_withheld"),
            }),
            counters: remaining.map_err(|_| SharingGap {
                source: crate::source_id::PERFORMANCE_COUNTERS,
                reason: culprit_model::message!("view.counter_ratios.invalid"),
            }),
        }
    }

    fn snapshot_facts(
        &self,
        facts: &mut Option<NativeSnapshotFacts>,
        grammar: &GrammarProfile,
        lookup: &StampLookup<'_>,
    ) {
        match facts {
            None => {}
            Some(NativeSnapshotFacts::Mssql(facts)) => redact::redact_snapshot_facts(
                facts,
                grammar,
                lookup,
                || culprit_model::t!("core.redact.failure_omitted"),
                || culprit_model::t!("core.redact.recommendation_reason_omitted"),
            ),
        }
    }

    fn statement_grants(
        &self,
        grants: &mut Vec<StatementGrantSnapshot>,
        grammar: &GrammarProfile,
        lookup: &StampLookup<'_>,
    ) {
        for read in grants {
            redact::snapshot::redact_statement_grant_fields(
                &mut read.description.target,
                &mut read.description.partition,
                &mut read.capture,
                &mut read.observations,
                grammar,
                lookup,
            );
        }
    }
}

impl crate::engines::NativeSourceVocabulary for Mssql {
    fn recognizes_word(&self, word: &str) -> bool {
        culprit_mssql::pressure_checks::log_reuse::is_reuse_reason(word)
    }

    fn declares_native_source(&self, source: &str) -> bool {
        source == culprit_mssql::replication::MSSQL_REPLICATION_STATE_SOURCE
            || culprit_mssql::replication::samples::is_topology_source(source)
    }

    fn public_evidence_issues(&self, source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        culprit_mssql::redact::public_evidence_issues(source)
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_mssql::catalog::settings::recognizes_public_setting(scope, name)
    }

    fn replica_statuses(&self, role: culprit_model::resources::ReplicaRole) -> culprit_model::redact::ReplicaStatuses {
        culprit_mssql::redact::replica_statuses(role)
    }

    fn withholds_replication_topology_source(&self, source: &str) -> bool {
        culprit_mssql::replication::samples::is_topology_source(source)
    }
}
