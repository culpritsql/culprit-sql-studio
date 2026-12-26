//! Only measured work, admitted native access paths and unserved catalog obligations
//! can contribute a candidate to the consolidated index plan.
use super::{Advisor, EngineBuiltGroup, admission, engine_built_finding_links, same_table};
use crate::indexes::{
    catalog::SearchIndex,
    filter_groups::{ScanCatalog, ScanGroup, selected_queries},
    filtered_scan::{disabled_leading_index, filtered_scan_finding_id, leading_index},
    foreign_keys::{observed_keys, parent_quiet, quiet_parent_sentence, unindexed_fk_finding_id},
};
use crate::refine::{RefinableFinding, RefineTable, without_database};
use crate::workload_evidence::RecordedStatements;
use culprit_check_kit::{
    IndexTarget,
    index_findings::{advice_query, links::CatalogLinks, lower_set, write_cost::IndexWriteCost},
    workload_finding::query_impact,
};
use culprit_model::{
    SuggestedSql,
    catalog::ConstraintIssue,
    finding::FindingRole,
    format,
    i18n::ReportText,
    reports::advice::{AdviceQuery, CandidateSource, IndexCandidate},
    t,
};

impl<F, P, C, V, W, T: RefineTable> ScanCatalog for Advisor<'_, F, P, C, V, W, T> {
    fn database(&self) -> &str {
        &self.server.wire().database
    }

    fn table_rows(&self, schema: &str, table: &str) -> Option<f64> {
        self.tables.unique(schema, table)?.rows
    }

    fn indexes(&self) -> impl Iterator<Item = SearchIndex<'_>> {
        self.catalog.rows.iter().copied()
    }
}

fn add_queries(to: &mut Vec<AdviceQuery>, from: impl IntoIterator<Item = AdviceQuery>) -> usize {
    let count = to.len();
    for query in from {
        if !to.iter().any(|q| q.id == query.id) {
            to.push(query);
        }
    }
    to.len() - count
}

fn covered(candidate: &IndexCandidate, schema: &str, table: &str, keys: &[String]) -> bool {
    same_table(&candidate.schema, &candidate.table, schema, table)
        && candidate.keys.len() >= keys.len()
        && lower_set(&candidate.keys[..keys.len()]) == lower_set(keys)
}

impl<'a, F: RefinableFinding, P, C, V, W, T: RefineTable> Advisor<'a, F, P, C, V, W, T> {
    fn create_index(&self, schema: &str, table: &str, keys: &[String]) -> Option<SuggestedSql> {
        let tables = self.tables.rows().iter().map(RefineTable::table_stat);
        let target = IndexTarget::new(schema, table, self.tables.unique(schema, table), tables);
        target.create(self.server, keys, &[], None).map(Into::into)
    }

    fn writes(&self, schema: &str, table: &str) -> (Option<f64>, Option<ReportText>) {
        let cost = IndexWriteCost::measure(
            schema,
            table,
            self.reading,
            self.catalog.usage.covers_week(),
            self.tables.unique(schema, table),
            self.catalog.rows.iter().map(|row| row.index),
            self.catalog.taken_at,
        );
        let (per_day, cost) = IndexWriteCost::advice(cost.as_ref());
        (per_day, cost.map(Into::into))
    }

    /// The condition as the advice quotes it. All of it is about the scanned database, so its name only makes it longer.
    fn condition(&self, predicate: &str) -> String {
        let (profile, predicate) = (self.catalog.profile, predicate.trim().replace("  ", " "));
        match profile.advisor_strips_database_prefix() {
            true => without_database(&predicate, self.database(), profile.grammar()),
            false => predicate,
        }
    }

    fn absorbed_by(&self, group: &ScanGroup<'_>) -> Option<&str> {
        self.findings
            .iter()
            .find(|f| {
                f.facts().refine_role == Some(FindingRole::MissingIndex)
                    && group.queries.iter().all(|scan| {
                        f.finding().queries.iter().any(|r| r.id == scan.query_id && r.plan_node == Some(scan.node.id))
                    })
            })
            .map(|f| f.finding().id.as_str())
    }

    /// A scan folded into an optimizer finding contributes its measured statements to that candidate.
    pub(super) fn merge_plan_scans(
        &self,
        candidates: &mut Vec<IndexCandidate>,
        groups: Vec<ScanGroup<'a>>,
        links: &CatalogLinks<'_>,
    ) {
        let Some(workload) = self.workload else { return };
        for g in groups {
            let Some(selected) = selected_queries(&workload.queries, g.positions()) else { continue };
            if selected.iter().zip(&g.queries).any(|(query, matched)| query.id != matched.query_id) {
                continue;
            }
            let queries = selected.iter().map(|query| advice_query(self.workload, query));
            let linked = self
                .tables
                .unique(&g.schema, &g.table)
                .and_then(|table| links.table_keys(filtered_scan_finding_id(&g)?, table, &g.keys));
            let Some(finding_id) = linked else {
                if let Some(absorbed_id) = self.absorbed_by(&g)
                    && let Some(existing) = candidates.iter_mut().find(|c| c.finding_id.as_deref() == Some(absorbed_id))
                {
                    add_queries(&mut existing.queries, queries);
                }
                continue;
            };
            let queries = queries.collect();
            let disabled = disabled_leading_index(self, &g).map(|position| self.catalog.rows[position].index);
            let sql = match disabled {
                Some(index) => {
                    self.policies
                        .modify_existing_index(self.server.wire(), self.server.engine(), index, &[])
                        .into_fix()
                        .sql
                }
                None => self.create_index(&g.schema, &g.table, &g.keys),
            };
            let db_time_share = query_impact(workload, &selected).map(|impact| impact.share);
            let table_rows = self.table_rows(&g.schema, &g.table);
            let (writes_per_day, write_cost) = self.writes(&g.schema, &g.table);
            let table_name = format!("{}.{}", g.schema, g.table);
            let query_count = g.queries.len();
            candidates.push(IndexCandidate {
                reason: t!(
                    "view.advisor.plan_scan.reason",
                    n = query_count,
                    count = format::digits(query_count.to_string()),
                    table = &table_name,
                    predicate = self.condition(&g.predicate),
                    keys = format::list(&g.keys),
                    rows = g.row_basis(table_rows)
                )
                .into(),
                verify: vec![
                    t!("view.advisor.plan_scan.verify_plan", table = &g.table).into(),
                    t!("view.advisor.plan_scan.verify_compare").into(),
                ],
                schema: g.schema,
                table: g.table,
                keys: g.keys,
                include: Vec::new(),
                source: CandidateSource::PlanScan,
                sql,
                filter: disabled.and_then(|index| index.filter.clone()),
                widens: disabled.map(|index| index.name.clone()),
                queries,
                requests: Vec::new(),
                db_time_share,
                lookups: None,
                estimated_improvement: None,
                table_rows,
                writes_per_day,
                write_cost,
                finding_id: Some(finding_id),
            });
        }
    }

    pub(super) fn merge_engine_built(
        &self,
        candidates: &mut Vec<IndexCandidate>,
        groups: Vec<EngineBuiltGroup<'a, P, C, V, W>>,
    ) {
        let finding_link = engine_built_finding_links(self.findings);
        for g in groups {
            if g.keys.is_empty() || leading_index(self, &g.schema, &g.table, &g.keys, &g.keys).is_some() {
                continue;
            }
            let queries = g.queries.iter().map(|query| advice_query(self.workload, query));
            if let Some(existing) = candidates.iter_mut().find(|c| covered(c, &g.schema, &g.table, &g.keys)) {
                add_queries(&mut existing.queries, queries);
                continue;
            }
            let queries = queries.collect();
            let finding_id = finding_link(&g.schema, &g.table);
            let db_time_share = self.workload.and_then(|w| query_impact(w, &g.queries)).map(|impact| impact.share);
            let table_rows = self.table_rows(&g.schema, &g.table);
            let (writes_per_day, write_cost) = self.writes(&g.schema, &g.table);
            let sql = self.create_index(&g.schema, &g.table, &g.keys);
            let table_name = format!("{}.{}", g.schema, g.table);
            let query_count = g.queries.len();
            let mut reason = vec![t!(
                "view.advisor.engine_built.reason",
                n = query_count,
                count = format::digits(query_count.to_string()),
                engine = self.catalog.profile.label(),
                keys = format::list(&g.keys),
                table = &table_name
            )];
            if let Some(share) = db_time_share {
                reason.push(t!("view.advisor.engine_built.share", n = query_count, share = format::percent(share)));
            }
            candidates.push(IndexCandidate {
                verify: vec![
                    t!("view.advisor.engine_built.verify_explain", table = &g.table).into(),
                    t!("view.advisor.engine_built.verify_rescan").into(),
                ],
                schema: g.schema,
                table: g.table,
                keys: g.keys,
                include: Vec::new(),
                source: CandidateSource::EngineBuilt,
                reason: reason.join(" ").into(),
                sql,
                filter: None,
                widens: None,
                queries,
                requests: Vec::new(),
                db_time_share,
                lookups: None,
                estimated_improvement: None,
                table_rows,
                writes_per_day,
                write_cost,
                finding_id,
            });
        }
    }

    pub(super) fn merge_foreign_keys(
        &self,
        candidates: &mut Vec<IndexCandidate>,
        statements: &RecordedStatements<'_, P, C, V, W>,
        catalog_for_key: impl Fn(&culprit_model::catalog::ForeignKey) -> bool,
        plans: culprit_model::CheckPlans<'_>,
        constraints: &[ConstraintIssue],
        links: &CatalogLinks<'_>,
    ) -> usize
    where
        P: crate::refine::RefinePlan,
    {
        let missing = self.catalog.unindexed_keys(
            observed_keys(self.catalog.foreign_keys, constraints, |schema, table| self.tables.ambiguous(schema, table)),
            catalog_for_key,
            |key| self.tables.unique(&key.schema, &key.table).map(|row| (row.partition_of.is_some(), row.rows)),
        );
        let small = missing.iter().filter_map(|lookup| lookup.small_table()).count();
        let workload = self.workload.map_or(&[][..], |w| w.queries.as_slice());
        for lookup in missing {
            let Some(rows) = lookup.large_table() else { continue };
            let fk = lookup.key;
            let evidence = self.catalog.key_reads(fk, self.database(), self.tables.identities(), workload, plans);
            if let Some(planned) = candidates.iter_mut().find(|c| {
                covered(c, &fk.schema, &fk.table, &fk.columns)
                    && c.filter.is_none()
                    && !admission::all_historical(c, statements)
            }) {
                let slowed = evidence
                    .iter()
                    .filter(|read| read.plan_reads_child)
                    .map(|read| advice_query(self.workload, read.query));
                let added = add_queries(&mut planned.queries, slowed);
                if added > 0 {
                    planned.db_time_share =
                        statements.share(planned.queries.iter().map(|q| q.id.as_str())).or(planned.db_time_share);
                    let also = match planned.db_time_share {
                        Some(share) => t!(
                            "view.advisor.foreign_key.also_share",
                            n = added,
                            count = format::digits(added.to_string()),
                            parent = &fk.ref_table,
                            share = format::percent(share)
                        ),
                        None => t!(
                            "view.advisor.foreign_key.also",
                            n = added,
                            count = format::digits(added.to_string()),
                            parent = &fk.ref_table
                        ),
                    };
                    planned.reason = format!("{} {also}", planned.reason).into();
                }
                if planned.finding_id.is_none() {
                    planned.finding_id = unindexed_fk_finding_id(fk).and_then(|id| links.foreign_key(id, fk));
                }
                continue;
            }
            let parent = self.tables.unique(&fk.ref_schema, &fk.ref_table).map(|row| (row.deletes, row.updates));
            let quiet = parent_quiet(parent, fk, self.catalog.usage.covers_week())
                .map(|quiet| quiet_parent_sentence(&quiet, self.reading.period.say()));
            let (writes_per_day, write_cost) = self.writes(&fk.schema, &fk.table);
            let child = format!("{}.{}", fk.schema, fk.table);
            candidates.push(IndexCandidate {
                reason: std::iter::once(t!(
                    "view.advisor.foreign_key.reason",
                    columns = format::list(&fk.columns),
                    parent = &fk.ref_table,
                    rows = format::count(rows),
                    child = &child
                ))
                .chain(quiet)
                .collect::<Vec<_>>()
                .join(" ")
                .into(),
                verify: vec![t!("view.advisor.foreign_key.verify", parent = &fk.ref_table, table = &fk.table).into()],
                schema: fk.schema.clone(),
                table: fk.table.clone(),
                keys: fk.columns.clone(),
                include: Vec::new(),
                source: CandidateSource::ForeignKey,
                sql: self.create_index(&fk.schema, &fk.table, &fk.columns),
                filter: None,
                widens: None,
                queries: evidence.into_iter().take(5).map(|read| advice_query(self.workload, read.query)).collect(),
                requests: Vec::new(),
                db_time_share: None,
                lookups: None,
                estimated_improvement: None,
                table_rows: Some(rows),
                writes_per_day,
                write_cost,
                finding_id: unindexed_fk_finding_id(fk).and_then(|id| links.foreign_key(id, fk)),
            });
        }
        small
    }
}
