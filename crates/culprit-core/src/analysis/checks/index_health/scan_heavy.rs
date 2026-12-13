//! Supply admitted statement and timing facts to the portable table scan diagnosis.
use super::{Capability, Category, CheckInfo, Finding, scan_groups_in};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::indexes::diagnosis;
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
    evidence = &[Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::Scans)],
);

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    let diagnosis = bind(source, diagnosis::admitted_catalog(source, scan)?);
    Ok(culprit_checks::analyze(scan, source.roster(), &[&diagnosis])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind<'a>(
    source: crate::ResolvedSnapshot<'a>,
    catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
) -> portable::ScanHeavyCheck<'a, impl portable::Measurements> {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let planned = if source.engine().spec().check_support().scan_heavy {
        scan_groups_in(snapshot, access, Some(plans)).into_iter().map(|group| (group.schema, group.table)).collect()
    } else {
        Vec::new()
    };
    portable::ScanHeavyCheck::bind(
        catalog,
        Measurements { snapshot, access, plans, planned },
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
    )
}

struct Measurements<'a> {
    snapshot: &'a Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'a>,
    planned: Vec<(String, String)>,
}

impl portable::Measurements for Measurements<'_> {
    fn touching(&self, table: &PortableTable) -> Vec<portable::TableRead> {
        let grammar = self.access.grammar();
        check_queries_touching(self.snapshot, &table.schema, &table.name, grammar, Some(self.plans))
            .filter(|row| !check_monitoring_query(row.query, row.plan, self.access.profile()))
            .map(|row| portable::TableRead { position: row.position, access: row.access })
            .collect()
    }

    fn filtered_scan_covers(&self, table: &PortableTable) -> bool {
        self.planned
            .iter()
            .any(|(schema, name)| table.schema.eq_ignore_ascii_case(schema) && table.name.eq_ignore_ascii_case(name))
    }

    fn handle(&self, query: &PortableQuery) -> culprit_check_kit::statement_handle::Handle {
        query_handle_of(query)
    }
}

#[cfg(test)]
mod tests {
    use super::ID;
    use crate::CheckEngines;
    use culprit_model::{engine_access::EngineAccess, plan::NodeKind};

    fn frequent_table_scans() -> super::Snapshot {
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        snapshot.pressure.get_or_insert_with(Default::default).uptime_hours = Some(240.0);
        snapshot.tables.retain(|table| table.name == "orders");
        let table = &mut snapshot.tables[0];
        table.seq_scans = Some(1_000.0);
        table.rows = Some(100_000.0);
        table.seq_rows_read = Some(100_000_000.0);
        snapshot
    }

    #[test]
    fn a_late_foreign_statement_position_refuses_the_whole_scan_measurement() {
        use super::{PortableQuery, PortableTable, portable};
        use culprit_check_kit::{
            Check, Contributions, Scan,
            statement_handle::{Handle, TableAccess},
        };

        struct Reads([usize; 2]);

        impl portable::Measurements for Reads {
            fn touching(&self, _: &PortableTable) -> Vec<portable::TableRead> {
                self.0.map(|position| portable::TableRead { position, access: TableAccess::PlanScan }).into()
            }

            fn filtered_scan_covers(&self, _: &PortableTable) -> bool {
                false
            }

            fn handle(&self, query: &PortableQuery) -> Handle {
                super::query_handle_of(query)
            }
        }

        let snapshot = frequent_table_scans();
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let contributions = Contributions::default();
        let scan = Scan::open(inputs.base(), source.engine(), &contributions).unwrap();
        let catalog = super::diagnosis::admitted_catalog(source, &scan).unwrap();
        let statement_count = scan.base().queries().len();
        assert!(statement_count >= 2);
        let check = |last| {
            portable::ScanHeavyCheck::bind(
                catalog.clone(),
                Reads([0, last]),
                culprit_model::CheckId::parse(ID).unwrap(),
            )
        };
        assert!(check(1).run(&scan).is_ok());
        assert!(check(statement_count).run(&scan).is_err());
    }

    #[test]
    fn a_registered_check_refuses_an_excluded_plan_but_accepts_absent_plan_evidence() {
        let mut snapshot = frequent_table_scans();
        let mut query = snapshot.queries().iter().find(|q| q.plan.is_some()).unwrap().clone();
        query.id = "orders-read".into();
        query.text = "SELECT * FROM public.orders JOIN pg_class ON true WHERE customer_id = $1".into();
        let plan = query.plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.engine = culprit_portable_roster::engine_ids::YUGABYTE;
            plan.root.kind = NodeKind::Scan;
            plan.root.object = Some("public.orders".into());
            plan.root.children.clear();
        });
        // Using the excluded engine's policy would classify this query as monitoring.
        assert!(crate::analysis::support::tests::monitored_plan(&query));
        let mut unrelated = query.clone();
        unrelated.id = "unrelated".into();
        unrelated.text = "SELECT 1".into();
        unrelated.plan = None;
        snapshot.workload.as_mut().unwrap().queries = vec![unrelated, query];

        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let access = EngineAccess::admitted(roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap());
        let plans = CheckEngines::Admitted(&roster).plans();
        let check = crate::analysis::all()
            .into_iter()
            .find(|check| check.info_in(CheckEngines::Admitted(&roster)).id == ID)
            .unwrap();
        assert!(check.run_in(&snapshot, access, plans).is_err());

        snapshot.workload.as_mut().unwrap().queries[1].plan = None;
        let without_plan = check.run_in(&snapshot, access, plans).unwrap();
        assert_eq!(without_plan.len(), 1);
        assert_eq!(without_plan[0].queries[0].id, "orders-read");
        assert!(without_plan[0].fix.as_ref().unwrap().sql.is_none());
    }
}
