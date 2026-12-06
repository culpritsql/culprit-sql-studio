//! Supply admitted statement and timing facts to the portable table scan diagnosis.
use super::{
    Capability, Category, CheckInfo, Finding, Handle, QueryStat, check_query_plan, counter_days_for_rate,
    counters_measure_a_day_in, mentions_word, query_impact, scan_groups_in, severity_for_statement_share,
};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::indexes::{IndexWriteCost, index_write_cost, wording::CounterPeriod};
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::{check_monitoring_query, check_queries_touching, query_handle_of};
use culprit_checks::indexes::scan_heavy as portable;
use culprit_model::catalog::TableStat as PortableTable;
use culprit_model::t;
use culprit_model::workload::QueryStat as PortableQuery;

const ID: &str = "scan-heavy";

pub fn scan_heavy_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = portable::declaration(culprit_model::CheckId::parse(ID).expect("declared check ID"));
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.scan_heavy.info.title"),
        category: Category::Indexes,
        engines: roster.engines().filter(|engine| declaration.applies(*engine)).map(|engine| engine.id()).collect(),
        requires: vec![Capability::TableStats],
        description: t!("check.scan_heavy.info.description"),
    }
}

check!(
    ScanHeavyCheck: scan_heavy_info,
    kit = run,
    evidence = &[Evidence::Tables(crate::analysis::evidence::TableMeasure::Scans)],
);

fn run(source: crate::ResolvedSnapshot<'_>, scan: &culprit_check_kit::Scan<'_>) -> crate::Result<Vec<Finding>> {
    let diagnosis = bind(source, scan.base())?;
    Ok(culprit_checks::analyze(scan, source.roster(), &[&diagnosis])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn full_scans_measured(snapshot: &Snapshot, table: &crate::TableStat) -> Option<(f64, f64, f64)> {
    portable::full_scans_measured(table.rows, table.seq_scans, table.seq_rows_read, counter_days_for_rate(snapshot))
}

pub(crate) fn bind<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &'a crate::SnapshotBase,
) -> crate::Result<portable::ScanHeavyCheck<'a, impl portable::Measurements<'a>>> {
    let snapshot = source.wire();
    let access = crate::EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let days = counter_days_for_rate(snapshot);
    let origin = culprit_model::SectionProvenance {
        engine: source.engine().id(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: culprit_model::UtcInstant::parse(&snapshot.taken_at)?,
    };
    let reading = culprit_check_kit::Contributed::new(
        origin,
        portable::CounterReading {
            period: CounterPeriod::from_snapshot(snapshot, access).portable(),
            days,
            say_per_day: days.is_some_and(|days| counters_measure_a_day_in(snapshot, days, access.profile())),
        },
    );
    let planned = if source.engine().spec().check_support().scan_heavy {
        scan_groups_in(snapshot, access, Some(plans)).into_iter().map(|group| (group.schema, group.table)).collect()
    } else {
        Vec::new()
    };
    Ok(portable::ScanHeavyCheck::bind(
        base,
        reading,
        Measurements { snapshot, access, plans, base, planned },
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
    ))
}

struct Measurements<'a> {
    snapshot: &'a Snapshot,
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'a>,
    base: &'a crate::SnapshotBase,
    planned: Vec<(String, String)>,
}

impl<'a> Measurements<'a> {
    fn native_queries(&self, queries: &[&PortableQuery]) -> Option<Vec<&'a QueryStat>> {
        queries
            .iter()
            .map(|query| {
                let position = self.base.queries().iter().position(|row| std::ptr::eq(row, *query))?;
                self.snapshot.queries().get(position)
            })
            .collect()
    }
}

impl<'a> portable::Measurements<'a> for Measurements<'a> {
    fn touching(&self, table: &PortableTable) -> Vec<portable::QueryTouch<'a>> {
        let grammar = self.access.grammar();
        check_queries_touching(self.snapshot, &table.schema, &table.name, grammar, Some(self.plans))
            .filter(|(query, plan)| !check_monitoring_query(query, *plan))
            .filter_map(|(query, plan)| {
                let position = self.snapshot.queries().iter().position(|row| std::ptr::eq(row, query))?;
                Some(portable::QueryTouch {
                    query: self.base.queries().get(position)?,
                    plan: plan.map(|plan| plan.wire().portable()),
                    has_where: mentions_word(&query.text, "where"),
                    single_table: crate::sql::tables_in_for_grammar(&query.text, grammar).len() == 1,
                })
            })
            .collect()
    }

    fn filtered_scan_covers(&self, table: &PortableTable) -> bool {
        self.planned
            .iter()
            .any(|(schema, name)| table.schema.eq_ignore_ascii_case(schema) && table.name.eq_ignore_ascii_case(name))
    }

    fn impact(&self, queries: &[&PortableQuery]) -> Option<portable::QueryImpact> {
        let queries = self.native_queries(queries)?;
        let impact = query_impact(self.snapshot, &queries)?;
        Some(portable::QueryImpact {
            share: impact.share,
            per_day_ms: impact.per_day_ms,
            severity: severity_for_statement_share(self.snapshot, &queries, impact.share),
        })
    }

    fn all_stopped(&self, queries: &[&PortableQuery]) -> bool {
        self.native_queries(queries).is_some_and(|queries| crate::analysis::all_stopped(self.snapshot, &queries))
    }

    fn handle(&self, query: &PortableQuery) -> culprit_check_kit::statement_handle::Handle {
        query_handle_of(query)
    }

    fn write_cost(&self, table: &PortableTable) -> Option<IndexWriteCost> {
        index_write_cost(self.snapshot, self.access, &table.schema, &table.name)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Capability, Category, CheckInfo, CounterPeriod, Evidence, Finding, Handle, ID, IndexWriteCost, Measurements,
        PortableQuery, PortableTable, QueryStat, ScanHeavyCheck, bind, check_monitoring_query, check_queries_touching,
        check_query_plan, counter_days_for_rate, counters_measure_a_day_in, index_write_cost, mentions_word, portable,
        query_handle_of, query_impact, run, scan_groups_in, scan_heavy_info, severity_for_statement_share, t,
    };
    use crate::{CheckEngines, EngineAccess, NodeKind};

    #[test]
    fn a_registered_check_refuses_an_excluded_plan_but_accepts_absent_plan_evidence() {
        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES);
        snapshot.pressure.get_or_insert_with(Default::default).uptime_hours = Some(240.0);
        snapshot.tables.retain(|table| table.name == "orders");
        let table = &mut snapshot.tables[0];
        table.seq_scans = Some(1_000.0);
        table.rows = Some(100_000.0);
        table.seq_rows_read = Some(100_000_000.0);
        let mut query = snapshot.queries().iter().find(|q| q.plan.is_some()).unwrap().clone();
        query.id = "orders-read".into();
        query.text = "SELECT * FROM public.orders JOIN pg_class ON true WHERE customer_id = $1".into();
        let plan = query.plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.engine = crate::engine_ids::YUGABYTE;
            plan.root.kind = NodeKind::Scan;
            plan.root.object = Some("public.orders".into());
            plan.root.children.clear();
        });
        // Using the excluded engine's policy would classify this query as monitoring.
        assert!({
            let query: &crate::QueryStat = &query;
            let roster = query
                .plan
                .as_ref()
                .map(|plan| culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap());
            let plans = roster.as_ref().map(|r| crate::CheckEngines::Admitted(r).plans());
            crate::analysis::support::check_monitoring_query(
                query,
                crate::analysis::support::check_query_plan(query, plans),
            )
        });
        snapshot.workload.as_mut().unwrap().queries = vec![query];

        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let access = EngineAccess::admitted(roster.require(&crate::engine_ids::POSTGRES).unwrap());
        let plans = CheckEngines::Admitted(&roster).plans();
        let check = crate::analysis::all()
            .into_iter()
            .find(|check| check.info_in(CheckEngines::Admitted(&roster)).id == ID)
            .unwrap();
        assert!(check.run_in(&snapshot, access, plans).is_err());

        snapshot.workload.as_mut().unwrap().queries[0].plan = None;
        let without_plan = check.run_in(&snapshot, access, plans).unwrap();
        assert_eq!(without_plan.len(), 1);
        assert_eq!(without_plan[0].queries[0].id, "orders-read");
        assert!(without_plan[0].fix.as_ref().unwrap().sql.is_none());
    }
}
