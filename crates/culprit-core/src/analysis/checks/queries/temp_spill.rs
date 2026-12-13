//! Register portable temporary work against the admitted application statements.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::temporary_work::TemporaryWorkDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, t};

const ID: &str = "temp-spill";

pub fn temp_spill_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.temp_spill.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.temp_spill.info.description"),
    }
}

check!(
    TempSpillCheck: temp_spill_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::TemporaryWork)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> TemporaryWorkDiagnosis {
    TemporaryWorkDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        crate::analysis::portable::application_queries(source, scan.base()),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan)])?.into_iter().map(Finding::from).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn registered_statement_work_keeps_exact_counts_on_replay() {
        use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
        use crate::synthesis_report::RetainedReportParts;
        use culprit_model::{Counter, workload::StatementTemporaryWork};

        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let slots = culprit_check_kit::Contributions::default();
        let pipeline = crate::analysis::Pipeline::builtin();
        let live = |snapshot| pipeline.run_with_contributions(snapshot, &roster, owner, &slots).unwrap();
        let replay = |snapshot| {
            culprit_protocol::assemble_report::<RetainedReportParts, _>(
                ReportInput { snapshot, roster: &roster, owner, contributions: &slots },
                |input| pipeline.build(input),
            )
            .unwrap()
        };
        let project = |report: &crate::Report| {
            report
                .findings
                .iter()
                .filter(|finding| ["temp-spill", "parallel-worker-shortfall"].contains(&finding.check.as_str()))
                .map(|finding| serde_json::to_value(finding).unwrap())
                .collect::<Vec<_>>()
        };

        let observe = |snapshot: &mut crate::SnapshotDraft, written, requested, launched| {
            let workload = snapshot.workload.as_mut().unwrap();
            let query = workload.queries.iter_mut().find(|query| query.id == "9065391607317686058").unwrap();
            query.temporary_work = Some(StatementTemporaryWork::BlockIo {
                source: "pg_stat_statements".into(),
                bytes_per_block: Some(8192),
                read_blocks: Some(Counter::new(0)),
                written_blocks: Some(Counter::new(written)),
                read_time_ms: None,
                write_time_ms: None,
            });
            query.costs.get_or_insert_with(Default::default).parallel_workers =
                Some(culprit_postgres_knowledge::parallel_workers::ParallelWorkerCounts {
                    requested: String::from(requested),
                    launched: String::from(launched),
                });
        };
        observe(&mut snapshot, u64::MAX, "8", "3");
        let observed = project(&live(snapshot.clone()));
        assert!(observed.iter().any(|finding| finding["check"] == "parallel-worker-shortfall"));
        assert!(observed.iter().any(|finding| finding["check"] == "temp-spill"
            && finding["metrics"].as_array().unwrap().iter().any(|metric| metric["text"] == "18446744073709551615")));
        assert_eq!(observed, project(&replay(snapshot.clone())));
        observe(&mut snapshot, 0, "0", "0");
        assert!(project(&replay(snapshot)).iter().all(|finding| {
            !finding["queries"].as_array().unwrap().iter().any(|query| query["id"] == "9065391607317686058")
        }));
    }
}
