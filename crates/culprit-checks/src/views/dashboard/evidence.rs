//! Look up dashboard evidence by its recorded roles and exact references. Iteration over
//! a slot keeps report order so a tied headline and the first linked finding remain stable.

use std::collections::HashMap;

use crate::refine::PortableFacts;
use culprit_check_kit::{evidence::query_is_history, statement_handle::app_queries_with_profile};
use culprit_model::{
    GrammarProfile, Severity, SuggestedSql,
    finding::{DashboardSignalSlot, Finding, FindingCause, RecordedFindingMessages},
    i18n::LocalizedText,
    resources::FileReference,
    workload::{QueryStat, Workload},
};

/// The portable measurements of one admitted scan. Engine readers supply native tiles separately.
pub struct DashboardReadings<'a> {
    pub access: culprit_model::EngineAccess,
    pub wait_policy: culprit_check_kit::wait_policy::DashboardWaitPolicy,
    pub server: &'a culprit_model::ServerInfo,
    /// When the scan ran: dates read relative to it.
    pub taken_at: &'a str,
    pub pressure: Option<&'a culprit_model::resources::Pressure>,
    pub has_operational_health: bool,
    pub settings: &'a [culprit_model::catalog::Setting],
    pub sources: &'a [culprit_model::SourceOutcome],
    pub notes: &'a [culprit_model::CollectorNote],
}

impl DashboardReadings<'_> {
    /// A source refusal is more specific than the collector's general note.
    pub(super) fn collector_note(&self, names: &[&str]) -> Option<String> {
        culprit_model::coverage::source_problem(self.sources, names).or_else(|| {
            self.notes
                .iter()
                .find(|note| names.iter().any(|name| culprit_model::coverage::same_source(name, &note.collector)))
                .map(|note| note.message.to_string())
        })
    }
}

#[derive(Clone)]
pub(super) struct TileFindingRef<'a> {
    pub(super) id: &'a str,
    pub(super) title: LocalizedText,
    pub severity: Severity,
    pub(super) actionable: bool,
    pub(super) fix_sql: Option<&'a SuggestedSql>,
}

impl TileFindingRef<'_> {
    /// The title as a sentence of its own.
    pub(super) fn sentence(&self) -> String {
        format!("{}.", self.title.to_string().trim_end_matches('.'))
    }
}

#[derive(Default)]
pub struct DashboardFindings<'a> {
    slots: HashMap<DashboardSignalSlot, Vec<TileFindingRef<'a>>>,
    files: HashMap<&'a FileReference, Severity>,
    replicas: HashMap<&'a str, Severity>,
    queries: HashMap<&'a str, TileFindingRef<'a>>,
    pub(super) statistics: Vec<TileFindingRef<'a>>,
}

impl<'a> DashboardFindings<'a> {
    pub fn from_findings<F: PortableFacts + RecordedFindingMessages + 'a>(
        findings: impl IntoIterator<Item = &'a Finding<F>>,
    ) -> Self {
        let mut index = Self::default();
        for finding in findings {
            let facts = finding.facts.portable();
            let item = TileFindingRef {
                id: finding.id.as_str(),
                title: finding.recorded_title(),
                severity: finding.severity,
                actionable: finding.is_actionable(),
                fix_sql: finding.fix.as_ref().and_then(|fix| fix.sql.as_ref()),
            };
            if facts.cause == Some(FindingCause::StatisticsCapture) {
                index.statistics.push(item.clone());
            }
            if item.actionable {
                for file in &facts.storage_files {
                    let severity = index.files.entry(file).or_insert(item.severity);
                    *severity = (*severity).max(item.severity);
                }
            }
            let Some(slot) = facts.signal_slot else { continue };
            index.slots.entry(slot).or_default().push(item.clone());
            match slot {
                DashboardSignalSlot::ReplicaLag if item.actionable => {
                    let severity = index.replicas.entry(finding.subject.name.as_str()).or_insert(item.severity);
                    *severity = (*severity).max(item.severity);
                }
                DashboardSignalSlot::FailingQuery => {
                    for query in &finding.queries {
                        index.queries.entry(query.id.as_str()).or_insert_with(|| item.clone());
                    }
                }
                _ => {}
            }
        }
        index
    }

    pub(super) fn slot(&self, slot: DashboardSignalSlot) -> &[TileFindingRef<'a>] {
        self.slots.get(&slot).map_or(&[], Vec::as_slice)
    }

    pub fn headline(&self, slot: DashboardSignalSlot) -> Option<(Severity, LocalizedText)> {
        self.worst(slot).map(|finding| (finding.severity, finding.title))
    }

    pub(super) fn worst(&self, slot: DashboardSignalSlot) -> Option<TileFindingRef<'a>> {
        self.slot(slot).iter().rev().filter(|item| item.actionable).max_by_key(|item| item.severity).cloned()
    }

    pub(super) fn file_severity(&self, file: &FileReference) -> Option<Severity> {
        self.files.get(file).copied()
    }

    pub(super) fn replica_severity(&self, replica: &str) -> Option<Severity> {
        self.replicas.get(replica).copied()
    }

    pub(super) fn failure(&self, query: &str) -> Option<TileFindingRef<'a>> {
        self.queries.get(query).cloned()
    }
}

/// Database time, plans, failures and the busiest statements use one selection of
/// application queries. Preserve workload order for tied shares and plan rules.
pub struct DashboardQueries<'a, P, C, V, W> {
    pub(super) workload: Option<&'a Workload<P, C, V, W>>,
    pub(super) rows: Vec<Statement<'a, P, C, V, W>>,
    pub(super) grammar: &'static GrammarProfile,
}

pub(super) struct Statement<'a, P, C, V, W> {
    pub(super) query: &'a QueryStat<P, C, V, W>,
    pub(super) is_history: bool,
    pub(super) share: f64,
}

impl DashboardReadings<'_> {
    pub fn queries<'a, P, C, V, W>(
        &self,
        workload: Option<&'a Workload<P, C, V, W>>,
        complete: bool,
    ) -> DashboardQueries<'a, P, C, V, W> {
        let grammar = self.access.grammar();
        let Some(w) = workload else { return DashboardQueries { workload, rows: Vec::new(), grammar } };
        let rows = app_queries_with_profile(&w.queries, self.access.profile())
            .map(|query| Statement {
                query,
                is_history: query_is_history(Some(w), query, complete),
                share: w.statement_share(query),
            })
            .collect();
        DashboardQueries { workload, rows, grammar }
    }
}
