//! Attach the SQL Server owner's tuning diagnosis to the paired scan.
use crate::analysis::checks::indexes;
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support;
use crate::{CheckEngines, Finding, ResolvedSnapshot};
use culprit_check_kit::counter_period::CounterPeriod;
use culprit_checks::indexes::AdmittedCatalog;
use culprit_model::catalog::IndexStat as PortableIndex;
use culprit_model::engine_access::{CheckPlans, EngineAccess};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::plan::{PlanNode, PortablePlan};
use culprit_model::{Capability, Result, t};
use culprit_mssql::workload_advice::tuning::{Measurements, TableRead, TuningCheck};

pub fn tuning_advice_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let _ = engines;
    CheckInfo {
        id: culprit_model::CheckId::parse("tuning-advice").expect("declared check ID"),
        title: t!("check.tuning_advice.info.title"),
        category: Category::Queries,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![Capability::IntervalHistory],
        description: t!("check.tuning_advice.info.description"),
    }
}

check!(
    TuningAdviceCheck: tuning_advice_info,
    kit = run,
    evidence = &[Evidence::Source(crate::source_id::TUNING)],
);

fn run(source: ResolvedSnapshot<'_>, scan: &culprit_check_kit::Scan<'_>) -> Result<Vec<Finding>> {
    let diagnosis = bind(source, indexes::diagnosis::admitted_catalog(source, scan)?)?;
    Ok(culprit_checks::analyze(scan, source.roster(), &[&diagnosis])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind<'a>(
    source: ResolvedSnapshot<'a>,
    catalog: AdmittedCatalog<'a>,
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
    Ok(TuningCheck::bind(catalog.base(), tuning, PairedMeasurements { snapshot, access, plans, catalog }))
}

struct PairedMeasurements<'a> {
    snapshot: &'a crate::SnapshotDraft,
    access: EngineAccess,
    plans: CheckPlans<'a>,
    catalog: AdmittedCatalog<'a>,
}

impl<'a> Measurements<'a> for PairedMeasurements<'a> {
    fn plan(&self, position: usize) -> Option<&'a PortablePlan> {
        let query = self.snapshot.queries().get(position)?;
        let plan = support::check_query_plan(query, Some(self.plans))?.wire();
        (plan.engine == self.access.id()).then(|| plan.portable())
    }

    fn plan_target(&self, node: &PlanNode) -> Option<(String, String)> {
        culprit_checks::indexes::filtered_scan::plan_target_in(
            &self.snapshot.server.database,
            self.access.profile().plan,
            node,
        )
    }

    fn scan_rows(&self, node: &PlanNode, schema: &str, table: &str) -> Option<f64> {
        culprit_checks::indexes::filtered_scan::scan_rows_in(
            &indexes::IndexCatalogRows::from_snapshot(self.snapshot),
            node,
            schema,
            table,
        )
    }

    fn leading_index(
        &self,
        schema: &str,
        table: &str,
        equality: &[String],
        keys: &[String],
    ) -> Option<&'a PortableIndex> {
        let position = culprit_checks::indexes::filtered_scan::leading_index(
            &indexes::IndexCatalogRows::from_snapshot(self.snapshot),
            schema,
            table,
            equality,
            keys,
        )?;
        self.catalog.base().fields().indexes.get(position)
    }

    fn application_reads(&self, schema: &str, table: &str) -> Vec<TableRead<'a>> {
        let queries = self.catalog.base().queries();
        support::check_queries_touching(self.snapshot, schema, table, self.access.grammar(), Some(self.plans))
            .filter(|row| {
                row.plan.is_none_or(|plan| plan.wire().engine == self.access.id())
                    && !support::check_monitoring_query(row.query, row.plan, self.access.profile())
            })
            .filter_map(|row| {
                Some(TableRead { query: queries.get(row.position)?, plan: row.plan.map(|plan| plan.wire().portable()) })
            })
            .collect()
    }

    fn covered_drop(&self, position: usize) -> Option<bool> {
        self.catalog.covered_drop(position)
    }

    fn all_index_read_members(&self) -> bool {
        self.catalog.usage().all_read_members
    }

    fn can_change_index(&self, schema: &str, table: &str) -> bool {
        super::missing_index::candidates::permits_table_advice(self.snapshot, schema, table)
    }

    fn index_counter_period(&self) -> CounterPeriod {
        self.catalog.reading().period
    }
}
