//! Attach the SQL Server owner's tuning diagnosis to the paired scan.
use crate::analysis::checks::indexes;
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::{self, Handle, query_handle_of};
use crate::{CheckEngines, CheckPlans, EngineAccess, Finding, ResolvedSnapshot, SnapshotBase};
use culprit_model::catalog::IndexStat as PortableIndex;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::plan::{PlanNode, PortablePlan};
use culprit_model::workload::QueryStat as PortableQuery;
use culprit_model::{Capability, Result, t};
use culprit_mssql::workload_advice::{RecommendedIndex, tuning as owner};
use owner::{Measurements, PredicateColumns, QueryImpact, TuningCheck};

pub(crate) use owner::{
    create_index_finding_id as tuning_create_index_finding_id, drop_index_finding_id as tuning_drop_index_finding_id,
};

pub(crate) fn recommended_create<'a>(
    snapshot: &'a crate::SnapshotDraft,
    schema: &str,
    table: &str,
    keys: &[String],
) -> Option<&'a crate::TuningRecommendation> {
    owner::recommended_create(snapshot.tuning.as_ref()?, schema, table, keys)
}

pub fn tuning_advice_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let _ = engines;
    CheckInfo {
        id: culprit_model::CheckId::parse("tuning-advice").expect("declared check ID"),
        title: t!("check.tuning_advice.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![Capability::QueryStore],
        description: t!("check.tuning_advice.info.description"),
    }
}

check!(
    TuningAdviceCheck: tuning_advice_info,
    kit = run,
    evidence = &[Evidence::Source(crate::source_id::TUNING)],
);

fn run(source: ResolvedSnapshot<'_>, scan: &culprit_check_kit::Scan<'_>) -> Result<Vec<Finding>> {
    let diagnosis = bind(source, scan.base())?;
    Ok(culprit_checks::analyze(scan, source.roster(), &[&diagnosis])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind<'a>(
    source: ResolvedSnapshot<'a>,
    base: &'a SnapshotBase,
) -> Result<TuningCheck<'a, impl Measurements<'a>>> {
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    let plans = CheckEngines::Admitted(source.roster()).plans();
    let origin = culprit_model::SectionProvenance {
        engine: snapshot.server.engine.clone(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: culprit_model::UtcInstant::parse(&snapshot.taken_at)?,
    };
    let tuning = snapshot.tuning.as_ref().map(|tuning| culprit_check_kit::Contributed::new(origin, tuning));
    Ok(TuningCheck::bind(base, tuning, PairedMeasurements { snapshot, access, plans, base }))
}

struct PairedMeasurements<'a> {
    snapshot: &'a crate::SnapshotDraft,
    access: EngineAccess,
    plans: CheckPlans<'a>,
    base: &'a SnapshotBase,
}

impl<'a> PairedMeasurements<'a> {
    fn native_query(&self, query: &PortableQuery) -> Option<&'a crate::QueryStat> {
        let index = self.base.fields().workload.as_ref()?.queries.iter().position(|row| std::ptr::eq(row, query))?;
        self.snapshot.queries().get(index)
    }

    fn portable_query(&self, query: &crate::QueryStat) -> Option<&'a PortableQuery> {
        let index = self.snapshot.queries().iter().position(|row| std::ptr::eq(row, query))?;
        self.base.fields().workload.as_ref()?.queries.get(index)
    }

    fn native_index(&self, index: &PortableIndex) -> Option<&'a crate::IndexStat> {
        let position = self.base.fields().indexes.iter().position(|row| std::ptr::eq(row, index))?;
        self.snapshot.indexes.get(position)
    }
}

impl<'a> Measurements<'a> for PairedMeasurements<'a> {
    fn handle(&self, query: &PortableQuery) -> Handle {
        query_handle_of(query)
    }

    fn impact(&self, query: &PortableQuery) -> Option<QueryImpact> {
        let query = self.native_query(query)?;
        let impact = support::query_impact(self.snapshot, &[query])?;
        Some(QueryImpact {
            share: impact.share,
            per_day_ms: impact.per_day_ms,
            severity: support::severity_for_impact(self.snapshot, &[query], &impact),
        })
    }

    fn plan(&self, query: &PortableQuery) -> Option<&'a PortablePlan> {
        let plan = support::check_query_plan(self.native_query(query)?, Some(self.plans))?.wire();
        (plan.engine == self.access.id()).then(|| plan.portable())
    }

    fn plan_target(&self, node: &PlanNode) -> Option<(String, String)> {
        indexes::plan_target(self.snapshot, node)
    }

    fn scan_rows(&self, node: &PlanNode, schema: &str, table: &str) -> Option<f64> {
        indexes::scan_rows(self.snapshot, node, schema, table)
    }

    fn predicate_columns(&self, predicate: &str) -> PredicateColumns {
        let columns = support::predicate_columns(predicate);
        PredicateColumns { equality: columns.equality, range: columns.range }
    }

    fn leading_index(
        &self,
        schema: &str,
        table: &str,
        equality: &[String],
        keys: &[String],
    ) -> Option<&'a PortableIndex> {
        let index = indexes::leading_index(self.snapshot, schema, table, equality, keys)?;
        let position = self.snapshot.indexes.iter().position(|row| std::ptr::eq(row, index))?;
        self.base.fields().indexes.get(position)
    }

    fn compared_queries(&self, index: &RecommendedIndex) -> Vec<&'a PortableQuery> {
        let value = |text: &str| owner::is_index_comparison_value(text, indexes::is_literal);
        let mut queries = support::check_queries_touching(
            self.snapshot,
            &index.schema,
            &index.table,
            self.access.grammar(),
            Some(self.plans),
        )
        .filter(|(query, plan)| {
            plan.is_none_or(|plan| plan.wire().engine == self.access.id())
                && !support::check_monitoring_query(query, *plan)
                && !crate::sql::is_session_statement(&query.text)
        })
        .map(|(query, _)| query)
        .filter(|query| {
            index.columns.iter().all(|column| indexes::compared_to(&query.text, &index.table, column, value))
        })
        .filter_map(|query| self.portable_query(query))
        .collect::<Vec<_>>();
        queries.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms));
        queries
    }

    fn matches_filter(&self, index: &PortableIndex, query: &PortableQuery) -> bool {
        self.native_index(index)
            .zip(self.native_query(query))
            .is_some_and(|(index, query)| indexes::fits_index_filter(index, &[query]))
    }

    fn covered_create(&self, index: &RecommendedIndex) -> bool {
        indexes::merge_candidates_in(self.snapshot, self.access.id()).iter().any(|candidate| {
            candidate.schema.eq_ignore_ascii_case(&index.schema)
                && candidate.table.eq_ignore_ascii_case(&index.table)
                && support::lower_set(&candidate.keys()) == support::lower_set(&index.columns)
        })
    }

    fn covered_drop(&self, index: &PortableIndex) -> bool {
        self.native_index(index).is_some_and(|index| {
            indexes::is_unused_in(self.snapshot, index, self.access.profile())
                || indexes::redundant_indexes_in(self.snapshot, self.access)
                    .iter()
                    .any(|(redundant, _)| std::ptr::eq(*redundant, index))
        })
    }

    fn all_index_read_members(&self) -> bool {
        indexes::index_usage_covers_all_read_members(self.snapshot)
    }

    fn can_change_index(&self, schema: &str, table: &str) -> bool {
        indexes::permits_table_index_advice_in(self.snapshot, self.access.id(), schema, table)
    }

    fn readable_filter(&self, predicate: &str) -> String {
        indexes::readable_filter(predicate)
    }

    fn index_counter_period(&self) -> String {
        support::since_phrase_in(self.snapshot, self.access)
    }
}
