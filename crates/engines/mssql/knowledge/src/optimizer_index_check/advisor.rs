//! One optimizer entry in the ranked index advisor. Only the approved native SQL
//! and the matching catalog definition come from the host.
use super::assessment::{Assessment, Omissions};
use super::{FilteredIndex, Remainder, SelectedIndex};
use crate::optimizer_requests::Candidate;
use culprit_check_kit::index_remedy::IndexFix;
use culprit_model::catalog::missing_index_includes;
use culprit_model::reports::advice::{AdviceQuery, CandidateSource, IndexCandidate, MergedRequest};
use culprit_model::{SuggestedSql, format, t};

pub struct Evidence {
    pub queries: Vec<AdviceQuery>,
    pub since: String,
    pub table_rows: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub finding_id: Option<String>,
}

/// The SQL writer can either address a catalog match or supply the remainder
/// after a filtered index starts serving its predicate.
pub enum Remedy<'a> {
    Catalog { fix: IndexFix, rebuilt: Option<SelectedIndex<'a>> },
    Filtered { filter: FilteredIndex<'a>, remainder: Remainder, sql: SuggestedSql },
}

impl Assessment {
    pub fn permits_advice(&self, rows: Option<f64>, filter: Option<&FilteredIndex<'_>>) -> bool {
        filter.is_some() || !self.too_small(rows)
    }

    pub fn advice(
        self,
        candidate: Candidate,
        omissions: Omissions,
        remedy: Remedy<'_>,
        evidence: Evidence,
    ) -> Option<IndexCandidate> {
        let share = self.impact.map(|impact| impact.share);
        let mut words = Explanation::new(&candidate, &evidence, share);
        let index = match remedy {
            Remedy::Catalog { fix, rebuilt } => words.catalog(&candidate, fix, rebuilt),
            Remedy::Filtered { filter, remainder, sql } => words.filtered(filter, remainder, sql)?,
        };
        words.exclusions(&candidate, omissions);
        let lookups = candidate.lookups();
        let improvement = candidate.improvement();
        let requests = candidate
            .requests
            .into_iter()
            .map(|request| MergedRequest {
                equality: request.equality,
                inequality: request.inequality,
                include: request.include,
                lookups: request.seeks + request.scans,
                improvement: request.avg_impact_pct / 100.0,
            })
            .collect();
        Some(IndexCandidate {
            schema: candidate.schema,
            table: candidate.table,
            keys: index.keys,
            include: index.include,
            source: CandidateSource::Optimizer,
            reason: words.reason.join(" "),
            write_cost: index.sql.as_ref().and(evidence.write_cost),
            sql: index.sql,
            filter: index.filter,
            widens: index.widens,
            queries: evidence.queries,
            requests,
            db_time_share: share,
            lookups: Some(lookups),
            estimated_improvement: Some(improvement),
            table_rows: evidence.table_rows,
            writes_per_day: evidence.writes_per_day,
            verify: words.verify,
            finding_id: evidence.finding_id,
        })
    }
}

struct Definition {
    keys: Vec<String>,
    include: Vec<String>,
    sql: Option<SuggestedSql>,
    filter: Option<String>,
    widens: Option<String>,
}

struct Explanation {
    linked: usize,
    reason: Vec<String>,
    verify: Vec<String>,
}

impl Explanation {
    fn new(candidate: &Candidate, evidence: &Evidence, share: Option<f64>) -> Self {
        let linked = evidence.queries.len();
        let mut reason = vec![t!(
            "view.advisor.optimizer.asked",
            lookups = format::count(candidate.lookups()),
            since = &evidence.since,
            improvement = t!("common.percent", n = format!("{:.0}", candidate.impact_pct))
        )];
        if let Some(share) = share {
            reason.push(t!(
                "view.advisor.optimizer.share",
                n = linked,
                count = linked.to_string(),
                share = format::percent(share)
            ));
        }
        Self { linked, reason, verify: Vec::new() }
    }

    fn catalog(&mut self, candidate: &Candidate, fix: IndexFix, rebuilt: Option<SelectedIndex<'_>>) -> Definition {
        self.verify.push(t!("view.advisor.optimizer.verify_plan"));
        if self.linked > 0 {
            self.verify.push(match fix.widens.as_deref() {
                Some(index) => t!("view.advisor.optimizer.verify_uses", index = index),
                None => t!("view.advisor.optimizer.verify_uses_new"),
            });
        }
        let (keys, include, filter) = match rebuilt {
            Some(index) => {
                let mut requested = candidate.keys();
                requested.extend_from_slice(&candidate.include);
                let mut include = index.include.to_vec();
                include.extend(missing_index_includes(&index.keys, index.include, &requested));
                (index.key_names(), include, index.filter.map(str::to_owned))
            }
            None => (candidate.keys(), candidate.include.clone(), None),
        };
        Definition { keys, include, filter, sql: fix.fix.sql, widens: fix.widens }
    }

    fn filtered(&mut self, filter: FilteredIndex<'_>, remainder: Remainder, sql: SuggestedSql) -> Option<Definition> {
        let columns = format::list(&filter.columns());
        let literals = filter.literals();
        let index = &filter.index;
        let (keys, include, widens) = match remainder {
            Remainder::Index { keys, include } => {
                self.reason.push(t!(
                    "view.advisor.optimizer.parameter_finds",
                    n = self.linked,
                    columns = &columns,
                    index = index.name,
                    literals = &literals,
                    keys = format::list(filter.equality()),
                    range = format::list(&filter.missing_range)
                ));
                self.reason.push(t!("view.advisor.optimizer.rest_filtered"));
                (keys, include, None)
            }
            Remainder::Include(missing) => {
                self.reason.push(t!(
                    "view.advisor.optimizer.parameter_serves",
                    n = self.linked,
                    columns = &columns,
                    index = index.name,
                    literals = &literals,
                    missing = format::list(&missing)
                ));
                self.reason.push(t!("view.advisor.optimizer.rest_included", n = missing.len()));
                (index.key_names(), missing, Some(index.name.to_owned()))
            }
            Remainder::Nothing => return None,
        };
        self.verify.push(t!("view.advisor.optimizer.verify_literal", literals = &literals));
        if self.linked > 0 {
            self.verify.push(match widens.as_deref() {
                Some(index) => t!("view.advisor.optimizer.verify_seek", index = index),
                None => t!("view.advisor.optimizer.verify_seek_new"),
            });
        }
        Some(Definition { keys, include, sql: Some(sql), filter: index.filter.map(str::to_owned), widens })
    }

    fn exclusions(&mut self, candidate: &Candidate, omissions: Omissions) {
        if let Some(large) = omissions.large {
            self.verify.push(large.note(&candidate.schema, &candidate.table));
        }
        if let Some(wide) = omissions.wide {
            self.verify.push(t!("view.advisor.optimizer.too_many_includes", count = wide.to_string()));
        }
    }
}
