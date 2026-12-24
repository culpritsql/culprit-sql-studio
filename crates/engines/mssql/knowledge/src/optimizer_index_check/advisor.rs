//! The ranked advisor shares request assessment, predicate proof, payload limits
//! and measured writes with the corresponding optimizer finding.
use super::assessment::{Assessment, Omissions, trim_includes};
use super::{DECLARATION, FilteredIndex, Remainder};
use crate::optimizer_requests::Candidate;
use crate::workload_advice::TuningAdvice;
use culprit_check_kit::{
    counter_period::CounterWindow,
    engine_policy::AnalysisPolicies,
    index_findings::{advice_query, links::CatalogLinks, write_cost::IndexWriteCost},
    index_remedy::{IndexFix, IndexShape},
};
use culprit_model::catalog::{ColumnInfo, IndexStat, TableStat};
use culprit_model::reports::advice::{AdviceQuery, CandidateSource, IndexCandidate, MergedRequest};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{FindingId, ResolvedServer, SuggestedSql, format, t};

pub struct Advisor<'a, P, C, V, W> {
    pub server: ResolvedServer<'a>,
    pub policies: &'a AnalysisPolicies,
    pub workload: Option<&'a Workload<P, C, V, W>>,
    pub uptime_hours: Option<f64>,
    pub tuning: Option<&'a TuningAdvice>,
    pub columns: &'a [ColumnInfo],
    pub reading: CounterWindow,
    pub covers_week: bool,
    pub findings: &'a CatalogLinks<'a>,
}

impl<P, C, V, W> Advisor<'_, P, C, V, W> {
    /// The caller binds the exact table and preserves original catalog positions.
    /// The remedy callback runs only when a filtered definition cannot serve this request.
    pub fn candidate<'s>(
        &self,
        mut candidate: Candidate,
        linked: &[&QueryStat<P, C, V, W>],
        table: &'s TableStat,
        mut indexes: impl Iterator<Item = &'s IndexStat> + Clone,
        catalog_fix: impl FnOnce(IndexShape<'_>, Option<IndexWriteCost>) -> IndexFix,
    ) -> Option<IndexCandidate> {
        if self.server.engine().id() != crate::ID || !candidate.shape().targets(&table.schema, &table.name) {
            return None;
        }
        let assessment = Assessment::measure(&candidate, self.workload, linked, self.uptime_hours, self.tuning);
        let filter = FilteredIndex::for_request(&candidate, indexes.clone(), table.kind.as_deref(), linked);
        if !assessment.permits_advice(table.rows, filter.as_ref()) {
            return None;
        }
        let omissions = trim_includes(&mut candidate, self.columns, table);
        let writes = IndexWriteCost::measure(
            &candidate.schema,
            &candidate.table,
            self.reading,
            self.covers_week,
            Some(table),
            indexes.clone(),
        );
        let (writes_per_day, write_cost) = IndexWriteCost::advice(writes.as_ref());
        let remedy = match filter {
            Some(filter) => {
                let remainder = filter.remainder(&candidate.include);
                let sql = filter.statement(&remainder, self.server, self.policies)?;
                Remedy::Filtered { filter, remainder, sql }
            }
            None => {
                let fix = catalog_fix(candidate.shape(), writes);
                let rebuilt = match fix.rebuilt_row {
                    Some(row) => {
                        let index = indexes.nth(row)?;
                        if !candidate.shape().targets(&index.schema, &index.table) {
                            return None;
                        }
                        Some(index)
                    }
                    None => None,
                };
                Remedy::Catalog { fix, rebuilt }
            }
        };
        let evidence = Evidence {
            queries: linked.iter().map(|q| advice_query(self.workload, q)).collect(),
            since: self.reading.period.say(),
            table_rows: table.rows,
            writes_per_day,
            write_cost,
            finding_id: FindingId::new(&DECLARATION.id, &candidate.subject_key())
                .ok()
                .and_then(|id| self.findings.table_keys(id, table, &candidate.keys())),
        };
        assessment.advice(candidate, omissions, remedy, evidence)
    }
}

struct Evidence {
    queries: Vec<AdviceQuery>,
    since: String,
    table_rows: Option<f64>,
    writes_per_day: Option<f64>,
    write_cost: Option<String>,
    finding_id: Option<String>,
}

enum Remedy<'a> {
    Catalog { fix: IndexFix, rebuilt: Option<&'a IndexStat> },
    Filtered { filter: FilteredIndex<'a>, remainder: Remainder, sql: SuggestedSql },
}

impl Assessment {
    pub(crate) fn permits_advice(&self, rows: Option<f64>, filter: Option<&FilteredIndex<'_>>) -> bool {
        filter.is_some() || !self.too_small(rows)
    }

    fn advice(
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
            reason: words.reason.join(" ").into(),
            write_cost: index.sql.as_ref().and(evidence.write_cost).map(Into::into),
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
            verify: words.verify.into_iter().map(Into::into).collect(),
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
            improvement = t!("common.percent", n = format::digits(format!("{:.0}", candidate.impact_pct)))
        )];
        if let Some(share) = share {
            reason.push(t!(
                "view.advisor.optimizer.share",
                n = linked,
                count = format::digits(linked.to_string()),
                share = format::percent(share)
            ));
        }
        Self { linked, reason, verify: Vec::new() }
    }

    fn catalog(&mut self, candidate: &Candidate, fix: IndexFix, rebuilt: Option<&IndexStat>) -> Definition {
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
                include.extend(index.missing_includes(&requested));
                (index.key_names().into_iter().map(str::to_owned).collect(), include, index.filter.clone())
            }
            None => (candidate.keys(), candidate.include.clone(), None),
        };
        Definition { keys, include, filter, sql: fix.fix.sql, widens: fix.widens }
    }

    fn filtered(&mut self, filter: FilteredIndex<'_>, remainder: Remainder, sql: SuggestedSql) -> Option<Definition> {
        let columns = format::list(&filter.columns());
        let literals = filter.literals();
        let index = filter.index;
        let (keys, include, widens) = match remainder {
            Remainder::Index { keys, include } => {
                self.reason.push(t!(
                    "view.advisor.optimizer.parameter_finds",
                    n = self.linked,
                    columns = &columns,
                    index = &index.name,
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
                    index = &index.name,
                    literals = &literals,
                    missing = format::list(&missing)
                ));
                self.reason.push(t!("view.advisor.optimizer.rest_included", n = missing.len()));
                (index.key_names().into_iter().map(str::to_owned).collect(), missing, Some(index.name.to_owned()))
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
        Some(Definition { keys, include, sql: Some(sql), filter: index.filter.clone(), widens })
    }

    fn exclusions(&mut self, candidate: &Candidate, omissions: Omissions) {
        if let Some(large) = omissions.large {
            self.verify.push(large.note(&candidate.schema, &candidate.table));
        }
        if let Some(wide) = omissions.wide {
            self.verify.push(t!("view.advisor.optimizer.too_many_includes", count = format::digits(wide.to_string())));
        }
    }
}
