//! The index advisor's consolidated recommendations for one database.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::disclosure::SqlDisclosure;
use crate::{EngineId, i18n::ReportText};

/// The index advisor's plan for a database, built from one report: indexes to add, indexes to clean up, and tables
/// whose shape costs reads or writes. Every item points at the finding that explains it, when there is one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct IndexAdvice {
    pub connection: String,
    pub engine: Option<EngineId>,
    pub taken_at: String,
    /// "in the 6 days since the server last restarted": what the usage counters cover. Empty where unavailable.
    pub counters: ReportText,
    pub candidates: Vec<IndexCandidate>,
    pub cleanups: Vec<IndexCleanup>,
    pub tables: Vec<TableAdvice>,
    /// What the lists above add up to, from [`IndexAdvice::totals`].
    #[serde(default)]
    pub totals: AdviceTotals,
    /// Statements to try rewriting before indexing for them: their plans filter an OR across tables after a scan.
    /// Structural observations, not indexes to create.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<AdviceQuery>>", optional)]
    pub rewrites: Vec<AdviceQuery>,
    /// What this engine or login can't tell the advisor, in plain language.
    pub notes: Vec<ReportText>,
    /// The lists that this scan had too little to judge. Such a list doesn't mean that all is well when it is empty.
    #[serde(default)]
    pub unjudged: Vec<UnjudgedAdvice>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct UnjudgedAdvice {
    pub list: AdviceList,
    pub gap: AdviceGap,
    /// What is missing, as a sentence.
    pub why: ReportText,
}

/// The three lists of an [`IndexAdvice`].
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum AdviceList {
    Candidates,
    Cleanups,
    Tables,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum AdviceGap {
    /// The index and schema definitions weren't read in full, so nothing can be chosen.
    Definitions,
    NoQueryHistory,
    NoPlans,
    NoUsageCounters,
    /// The counters don't show a full week, so an index they never saw used may still be needed.
    YoungUsageCounters,
    /// The counters may miss what other servers read, so an index they never saw used may still be needed.
    OtherServers,
}

impl IndexAdvice {
    /// Why this scan couldn't judge `list`.
    pub fn unjudged(&self, list: AdviceList) -> Option<&UnjudgedAdvice> {
        self.unjudged.iter().find(|unjudged| unjudged.list == list)
    }

    /// Nothing could be chosen: the scan didn't read the definitions.
    pub fn definitions_unread(&self) -> bool {
        self.unjudged.iter().any(|unjudged| unjudged.gap == AdviceGap::Definitions)
    }

    /// Build the advice twice, the second time to learn the recipe of each sentence, so that a shared copy can write it
    /// again.
    pub fn worded(build: impl Fn() -> Self) -> Self {
        let mut advice = build();
        let (mut recorded, recording) = crate::i18n::record(build);
        for (text, recorded) in advice.sentences().into_iter().zip(recorded.sentences()) {
            text.keep(recorded, &recording);
        }
        advice
    }

    /// Write each sentence as a shared copy shows it.
    pub fn share_sentences(&mut self, policy: SqlDisclosure) {
        for text in self.sentences() {
            *text = policy.report_text(text);
        }
    }

    fn sentences(&mut self) -> Vec<&mut ReportText> {
        let Self { counters, candidates, cleanups, tables, notes, unjudged, .. } = self;
        let mut all = vec![counters];
        all.extend(notes);
        all.extend(unjudged.iter_mut().map(|unjudged| &mut unjudged.why));
        for IndexCandidate { reason, write_cost, verify, .. } in candidates {
            all.extend([reason].into_iter().chain(write_cost).chain(verify));
        }
        for IndexCleanup { reason, caveats, .. } in cleanups {
            all.extend([reason].into_iter().chain(caveats));
        }
        all.extend(tables.iter_mut().map(|table| &mut table.reason));
        all
    }
}

/// What a list of advice adds up to. Two suggestions can be for the same query, so a reader takes these totals and
/// doesn't add the rows up again.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct AdviceTotals {
    /// Share of database time of the queries that need the indexes to add, each query counted once. None when no share
    /// was measured.
    pub needed_share: Option<f64>,
    /// The size of the indexes to clean up, as far as it is known. None when no size is.
    pub freed_bytes: Option<f64>,
    /// An index to clean up has no known size, so `freed_bytes` is a minimum.
    pub freed_at_least: bool,
}

impl IndexAdvice {
    /// The queries that should get faster with the indexes to add, each once. A foreign key's index is for deletes on
    /// the parent: the queries that merely name the key wouldn't necessarily get faster.
    pub fn queries_that_need_indexes(&self) -> impl Iterator<Item = &AdviceQuery> {
        let mut seen = std::collections::HashSet::new();
        let needed = self.candidates.iter().filter(|c| c.source != CandidateSource::ForeignKey);
        needed.flat_map(|c| &c.queries).filter(move |q| seen.insert(q.id.as_str()))
    }

    pub fn totals(&self) -> AdviceTotals {
        let shares = self.queries_that_need_indexes().filter_map(|q| q.share);
        let needed_share = shares.reduce(|sum, share| sum + share).map(|share| share.min(1.0));
        let known = self.cleanups.iter().filter_map(|c| c.size_bytes);
        AdviceTotals {
            needed_share,
            freed_bytes: known.reduce(|sum, size| sum + size),
            freed_at_least: self.cleanups.iter().any(|c| c.size_bytes.is_none()),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CandidateSource {
    /// SQL Server's optimizer recorded a missing-index request.
    Optimizer,
    /// A captured plan reads the table in full and filters on columns no index leads with.
    PlanScan,
    /// A foreign key whose child columns no index leads with.
    ForeignKey,
    /// The engine builds this index for itself on every run of a statement because none fits, and drops it after
    /// (SQLite's automatic index): its own verdict on what's missing.
    EngineBuilt,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct IndexCandidate {
    pub schema: String,
    pub table: String,
    pub keys: Vec<String>,
    pub include: Vec<String>,
    pub source: CandidateSource,
    /// One plain sentence: why this index.
    pub reason: ReportText,
    /// Copy-only DDL; Culprit never runs it.
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::SuggestedSql>,
    /// Filter predicate when this candidate creates or widens a filtered/partial index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub filter: Option<String>,
    /// An existing index that already leads with these keys and should be widened instead.
    pub widens: Option<String>,
    pub queries: Vec<AdviceQuery>,
    /// The optimizer requests merged into this candidate (SQL Server).
    pub requests: Vec<MergedRequest>,
    /// Share of database time of the queries that asked for it.
    pub db_time_share: Option<f64>,
    pub lookups: Option<f64>,
    pub estimated_improvement: Option<f64>,
    pub table_rows: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<ReportText>,
    pub verify: Vec<ReportText>,
    pub finding_id: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct AdviceQuery {
    pub id: String,
    pub text: String,
    pub share: Option<f64>,
    pub runs_per_day: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MergedRequest {
    pub equality: Vec<String>,
    pub inequality: Vec<String>,
    pub include: Vec<String>,
    pub lookups: f64,
    pub improvement: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CleanupKind {
    /// Same keys as another index.
    Duplicate,
    /// Its keys are the leading part of a wider index.
    Prefix,
    /// Shares its leading key with another index; one wider index could serve both.
    Overlap,
    /// Maintained on every write, never read.
    Unused,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct IndexCleanup {
    pub kind: CleanupKind,
    pub schema: String,
    pub table: String,
    pub index: String,
    pub keys: Vec<String>,
    /// The index that makes this one unnecessary (duplicate, prefix, overlap).
    pub other: Option<String>,
    pub other_keys: Vec<String>,
    pub size_bytes: Option<f64>,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub reason: ReportText,
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::SuggestedSql>,
    pub caveats: Vec<ReportText>,
    pub finding_id: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum TableAdviceKind {
    /// Read in full over and over, with no index on what the queries filter by.
    ScanHeavy,
    /// A heap whose reads follow forwarding pointers.
    ForwardedFetches,
    /// Many indexes on a table that is written a lot.
    OverIndexed,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct TableAdvice {
    pub kind: TableAdviceKind,
    pub schema: String,
    pub table: String,
    pub reason: ReportText,
    pub rows: Option<f64>,
    pub indexes: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub full_scans_per_day: Option<f64>,
    pub rows_scanned_per_day: Option<f64>,
    pub forwarded_per_day: Option<f64>,
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::SuggestedSql>,
    pub queries: Vec<AdviceQuery>,
    pub finding_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(source: CandidateSource, queries: &[(&str, Option<f64>)]) -> IndexCandidate {
        let queries = queries.iter().map(
            |&(id, share)| serde_json::json!({"id": id, "text": "SELECT 1", "share": share, "runs_per_day": null}),
        );
        serde_json::from_value(serde_json::json!({
            "schema": "app", "table": "orders", "keys": ["id"], "include": [], "source": source, "reason": "why",
            "queries": queries.collect::<Vec<_>>(), "requests": [], "verify": [],
        }))
        .unwrap()
    }

    fn cleanup(size_bytes: Option<f64>) -> IndexCleanup {
        serde_json::from_value(serde_json::json!({
            "kind": "unused", "schema": "app", "table": "orders", "index": "ix", "keys": [], "other_keys": [],
            "size_bytes": size_bytes, "reason": "why", "caveats": [],
        }))
        .unwrap()
    }

    /// A query is counted once, and a foreign key's index is no promise to the queries that name the key.
    #[test]
    fn totals_count_each_query_that_needs_an_index_once() {
        let advice = |candidates| IndexAdvice { candidates, ..Default::default() };
        let needed = advice(vec![
            candidate(CandidateSource::PlanScan, &[("a", Some(0.25)), ("b", None)]),
            candidate(CandidateSource::Optimizer, &[("a", Some(0.25)), ("c", Some(0.5))]),
            candidate(CandidateSource::ForeignKey, &[("d", Some(0.125))]),
        ]);
        let ids: Vec<_> = needed.queries_that_need_indexes().map(|query| query.id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
        assert_eq!(needed.totals().needed_share, Some(0.75));
        assert_eq!(advice(vec![candidate(CandidateSource::PlanScan, &[("b", None)])]).totals().needed_share, None);
    }

    #[test]
    fn a_list_is_unjudged_only_for_its_own_gap() {
        let gap = |list, gap| UnjudgedAdvice { list, gap, why: "why".to_owned().into() };
        let advice = |unjudged| IndexAdvice { unjudged, ..Default::default() };
        let young = advice(vec![gap(AdviceList::Cleanups, AdviceGap::YoungUsageCounters)]);
        assert_eq!(young.unjudged(AdviceList::Cleanups).unwrap().gap, AdviceGap::YoungUsageCounters);
        assert_eq!(young.unjudged(AdviceList::Candidates), None);
        assert!(!young.definitions_unread());
        assert!(advice(vec![gap(AdviceList::Cleanups, AdviceGap::Definitions)]).definitions_unread());
        assert!(!advice(Vec::new()).definitions_unread());
    }

    #[test]
    fn a_cleanup_without_a_size_makes_the_freed_space_a_minimum() {
        let freed = |sizes: &[Option<f64>]| {
            let cleanups = sizes.iter().map(|&size| cleanup(size)).collect();
            let totals = IndexAdvice { cleanups, ..Default::default() }.totals();
            (totals.freed_bytes, totals.freed_at_least)
        };
        assert_eq!(freed(&[]), (None, false));
        assert_eq!(freed(&[Some(1.0), Some(2.0)]), (Some(3.0), false));
        assert_eq!(freed(&[Some(1.0), None]), (Some(1.0), true));
        assert_eq!(freed(&[None]), (None, true));
    }
}
