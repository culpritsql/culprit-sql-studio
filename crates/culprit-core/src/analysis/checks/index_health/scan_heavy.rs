//! Supply admitted statement and timing facts to the portable table scan diagnosis.
use super::{Capability, Category, CheckInfo, Finding};
#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::indexes::diagnosis;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::scan_heavy as portable;
use culprit_model::t;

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
    let scans = diagnosis::admitted_scans(source, scan)?;
    let diagnosis = bind(&scans);
    Ok(culprit_checks::analyze(scan, source.roster(), &[&diagnosis])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind<'a>(
    scans: &'a culprit_checks::indexes::filter_groups::PreparedScans<'a>,
) -> portable::ScanHeavyCheck<'a> {
    portable::ScanHeavyCheck::bind(scans, culprit_model::CheckId::parse(ID).expect("declared check ID"))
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
        use culprit_check_kit::{Check, Contributions, Scan};

        let mut snapshot = frequent_table_scans();
        for query in &mut snapshot.workload.as_mut().unwrap().queries {
            query.plan = None;
        }
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let contributions = Contributions::default();
        let scan = Scan::open(inputs.base(), source.engine(), &contributions).unwrap();
        let scans = super::diagnosis::admitted_scans(source, &scan).unwrap();
        let statement_count = scan.base().queries().len();
        assert!(statement_count >= 2);
        let check = super::bind(&scans);
        assert!(check.run(&scan).is_ok());

        // A missing final observation cannot borrow the prepared reads of the longer scan.
        let mut shortened = snapshot.clone();
        shortened.workload.as_mut().unwrap().queries.pop();
        let other = crate::ResolvedSnapshot::resolve(&shortened, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(other).unwrap();
        let incomplete = Scan::open(inputs.base(), other.engine(), &contributions).unwrap();
        assert_eq!(incomplete.base().queries().len(), statement_count - 1);
        assert!(check.run(&incomplete).is_err());
    }

    #[test]
    fn full_scan_diagnosis_refuses_a_same_origin_statement_substitution_at_the_final_position() {
        let mut snapshot = frequent_table_scans();
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        queries.truncate(2);
        assert_eq!(queries.len(), 2);
        for query in &mut *queries {
            query.plan = None;
            query.text = "SELECT * FROM public.orders WHERE amount > 0".into();
        }
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let contributions = culprit_check_kit::Contributions::default();
        let scan = inputs.scan(&contributions).unwrap();
        let run = |snapshot: &super::Snapshot| {
            let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
            super::run(source, &scan)
        };
        assert!(run(&snapshot).is_ok());

        let mut changed = snapshot.clone();
        let queries = &mut changed.workload.as_mut().unwrap().queries;
        queries[1].id.push_str("-other");
        assert!(run(&changed).is_err());
        let mut shortened = snapshot.clone();
        shortened.workload.as_mut().unwrap().queries.pop();
        assert!(run(&shortened).is_err());
        let mut longer = snapshot.clone();
        let mut foreign = snapshot.queries()[1].clone();
        foreign.id.push_str("-foreign");
        longer.workload.as_mut().unwrap().queries.push(foreign);
        assert!(run(&longer).is_err());
    }

    #[test]
    fn a_registered_check_refuses_an_excluded_plan_but_accepts_absent_plan_evidence() {
        // An ordinary source table shares a qualified name with a different engine's catalog.
        check_excluded_plan(
            culprit_portable_roster::engine_ids::MSSQL,
            ("sys", "objects"),
            "SELECT * FROM sys.objects WHERE object_id = 42",
            true,
        );
    }

    #[test]
    fn a_mixed_application_read_stays_visible_after_an_excluded_plan_is_removed() {
        check_excluded_plan(
            culprit_portable_roster::engine_ids::YUGABYTE,
            ("public", "orders"),
            "SELECT * FROM public.orders JOIN pg_class ON true WHERE customer_id = $1",
            false,
        );
    }

    fn check_excluded_plan(
        owner: culprit_model::EngineId,
        (schema, table): (&str, &str),
        sql: &str,
        monitoring_for_plan: bool,
    ) {
        let mut snapshot = frequent_table_scans();
        snapshot.tables[0].schema = schema.into();
        snapshot.tables[0].name = table.into();
        let mut query = snapshot.queries().iter().find(|q| q.plan.is_some()).unwrap().clone();
        let expected_id = format!("{table}-read");
        query.id = expected_id.clone();
        query.text = sql.into();
        let plan = query.plan.as_mut().unwrap();
        *plan = crate::analysis::plan_fixture::for_owner(plan, owner);
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.root.kind = NodeKind::Scan;
            plan.root.object = Some(format!("{schema}.{table}"));
            plan.root.children.clear();
        });
        assert_eq!(crate::analysis::support::tests::monitored_plan(&query), monitoring_for_plan);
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
        assert!(!access.profile().is_monitoring_text(sql));
        assert!(check.run_in(&snapshot, access, plans).is_err());

        snapshot.workload.as_mut().unwrap().queries[1].plan = None;
        let without_plan = check.run_in(&snapshot, access, plans).unwrap();
        assert_eq!(without_plan.len(), 1);
        assert_eq!(without_plan[0].queries[0].id, expected_id);
        assert!(without_plan[0].fix.as_ref().unwrap().sql.is_none());
    }
}
