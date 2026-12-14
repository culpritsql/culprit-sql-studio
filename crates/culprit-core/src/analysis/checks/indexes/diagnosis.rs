//! Adapter for the index diagnoses during the split between portable and native catalog evidence.

use crate::{Finding, IndexStat, SnapshotDraft as Snapshot};
use culprit_check_kit::{self as kit, CheckDecl, Scan};
use culprit_model::engine_access::EngineAccess;
#[cfg(test)]
use {crate::CheckEngines, culprit_model::engine_access::CheckPlans};

pub(crate) fn index_subject_key(index: &IndexStat) -> String {
    format!("{}.{}.{}", index.schema, index.table, index.name)
}

use culprit_checks::indexes::AdmittedCatalog;
use culprit_checks::indexes::catalog::{SearchIndex, Usage};

pub(crate) fn search_index(index: &IndexStat) -> SearchIndex<'_> {
    SearchIndex::from_catalog(&index.base, index.key_layout())
}

pub(crate) fn usage(snapshot: &Snapshot, profile: &culprit_model::Profile) -> Usage {
    Usage {
        all_read_members: super::index_usage_covers_all_read_members(snapshot),
        watched_days: crate::analysis::support::watched_days_in(snapshot, profile),
    }
}

pub(crate) fn catalog_finding_id(
    index: &IndexStat,
    finding: culprit_checks::indexes::catalog::IndexFinding,
) -> Option<culprit_model::FindingId> {
    use culprit_checks::indexes::catalog::IndexFinding;
    match finding {
        IndexFinding::Duplicate => super::duplicate_index_finding_id(index),
        IndexFinding::Overlapping => crate::analysis::index_health::overlapping_index_finding_id(index),
        IndexFinding::Unused => super::unused_index_finding_id(index),
        IndexFinding::Invalid => super::invalid_index_finding_id(index),
    }
}

pub(crate) fn catalog_review<'a>(
    snapshot: &'a Snapshot,
    profile: &'a culprit_model::Profile,
) -> culprit_checks::indexes::catalog::CatalogReview<'a> {
    culprit_checks::indexes::catalog::CatalogReview::new(
        snapshot.indexes.iter().map(search_index).collect(),
        &snapshot.foreign_keys,
        usage(snapshot, profile),
        &snapshot.taken_at,
        profile,
    )
}

pub(crate) fn counter_reading(
    snapshot: &Snapshot,
    access: EngineAccess,
) -> culprit_check_kit::counter_period::CounterWindow {
    culprit_check_kit::counter_period::CounterWindow::observed(
        &snapshot.server,
        snapshot.workload.as_ref(),
        snapshot.pressure.as_ref().and_then(|p| p.uptime_hours),
        &snapshot.taken_at,
        access.profile(),
    )
}

pub(crate) fn catalog_origin(source: crate::ResolvedSnapshot<'_>) -> kit::Result<culprit_model::SectionProvenance> {
    let snapshot = source.wire();
    Ok(culprit_model::SectionProvenance {
        engine: source.engine().id(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: culprit_model::UtcInstant::parse(&snapshot.taken_at)?,
    })
}

fn catalog_contribution(
    source: crate::ResolvedSnapshot<'_>,
) -> kit::Result<kit::Contributed<culprit_checks::indexes::CatalogFacts<'_>>> {
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    let origin = catalog_origin(source)?;
    Ok(kit::Contributed::new(
        origin,
        culprit_checks::indexes::CatalogFacts {
            layouts: snapshot.indexes.iter().map(IndexStat::key_layout).collect(),
            catalog_available: crate::analysis::evidence::index_catalog_in(snapshot, access).is_none(),
            usage: usage(snapshot, access.profile()),
        },
    ))
}

pub(crate) fn admitted_catalog<'a>(
    source: crate::ResolvedSnapshot<'a>,
    scan: &Scan<'a>,
) -> kit::Result<AdmittedCatalog<'a>> {
    if !std::ptr::eq(scan.engine().spec(), source.engine().spec()) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    culprit_check_kit::statement_handle::verify_plan_rows(scan.base(), source.wire().queries())?;
    AdmittedCatalog::admit(scan, &catalog_contribution(source)?)
}

pub(crate) fn admitted_scans<'a>(
    source: crate::ResolvedSnapshot<'a>,
    scan: &Scan<'a>,
) -> kit::Result<culprit_checks::indexes::filter_groups::PreparedScans<'a>> {
    let catalog = admitted_catalog(source, scan)?;
    let owner = crate::native_spec(source.engine());
    culprit_checks::indexes::filter_groups::PreparedScans::admit(catalog, scan, source.roster(), |schema, table| {
        owner.permits_table_index_advice(source.wire(), schema, table)
    })
}

pub(crate) fn catalog_checks<'a>(catalog: &AdmittedCatalog<'a>) -> [culprit_checks::indexes::CatalogCheck<'a>; 3] {
    use culprit_checks::indexes::{CatalogCheck, CatalogRule};
    [
        CatalogCheck::bind(catalog.clone(), CatalogRule::Duplicate, super::duplicate_index_declaration().id),
        CatalogCheck::bind(
            catalog.clone(),
            CatalogRule::Overlapping,
            crate::analysis::index_health::overlapping_index_declaration().id,
        ),
        CatalogCheck::bind(
            catalog.clone(),
            CatalogRule::OverIndexed,
            crate::analysis::index_health::over_indexed_declaration().id,
        ),
    ]
}

pub(crate) fn catalog_check(
    source: crate::ResolvedSnapshot<'_>,
    scan: &Scan<'_>,
    rule: culprit_checks::indexes::CatalogRule,
    declaration: CheckDecl,
) -> kit::Result<Vec<Finding>> {
    let check = culprit_checks::indexes::CatalogCheck::bind(admitted_catalog(source, scan)?, rule, declaration.id);
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

#[cfg(test)]
pub(crate) fn run_registered(
    id: &str,
    snapshot: &Snapshot,
    access: EngineAccess,
    plans: CheckPlans<'_>,
) -> Vec<Finding> {
    let engines = CheckEngines::Admitted(plans.roster());
    crate::analysis::all()
        .into_iter()
        .find(|check| check.info_in(engines).id == id)
        .unwrap()
        .run_in(snapshot, access, plans)
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::{CheckEngines, EngineAccess, Scan, Snapshot, admitted_catalog, catalog_checks, run_registered};
    use crate::analysis::{index_health, indexes};
    use culprit_check_kit as kit;
    use culprit_check_kit::Contributions;

    #[test]
    fn only_a_registered_storage_policy_can_add_cost_to_new_index_advice() {
        let snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/yugabyte-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let table = &snapshot.tables[0];
        let propose = |policies: &kit::engine_policy::AnalysisPolicies| {
            let target = indexes::IndexCatalogRows::from_snapshot(&snapshot).target(&table.schema, &table.name);
            culprit_checks::indexes::wording::NewIndexAdvice::observe(
                source.server(),
                policies,
                target,
                &["account_id".into()],
                &[],
                None,
            )
            .fix(String::new())
        };

        let registered = propose(source.policies());
        let unregistered = propose(&kit::engine_policy::AnalysisPolicies::new([]).unwrap());
        assert_eq!(registered.cost, Some(culprit_model::t!("common.new_index.ysql_cost")));
        assert!(unregistered.cost.is_none());
        assert_eq!(registered.sql, unregistered.sql);
    }

    #[test]
    fn catalog_index_slots_run_in_order_for_live_and_retained_reports() {
        use crate::analysis::Pipeline;
        use crate::analysis::checks::builtins;
        use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
        use crate::synthesis_report::RetainedReportParts;
        use culprit_model::{check_evidence::CheckStatus, coverage::SourceState};

        let roster = culprit_portable_roster::builtin_roster();
        let engines = CheckEngines::Admitted(&roster);
        let ids = [
            "missing-index",
            "filtered-scan",
            "unused-index",
            "duplicate-index",
            "unindexed-fk",
            "overlapping-index",
            "over-indexed",
            "scan-heavy",
        ];
        let ordered = builtins()
            .into_iter()
            .filter_map(|slot| {
                let metadata = slot.info_in(engines);
                ids.contains(&metadata.id.as_str()).then(|| metadata.id.to_string())
            })
            .collect::<Vec<_>>();
        assert_eq!(ordered, ids);

        for fixture in [
            include_str!("../../../../../../fixtures/mssql-demo.json"),
            include_str!("../../../../../../fixtures/postgres-demo.json"),
        ] {
            let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let slots = Contributions::default();
            let pipeline = Pipeline::builtin();
            let replay = |snapshot| {
                culprit_protocol::assemble_report::<RetainedReportParts, _>(
                    ReportInput { snapshot, roster: &roster, owner, contributions: &slots },
                    |input| pipeline.build(input),
                )
                .unwrap()
            };
            let select = |report: &crate::Report| {
                report
                    .findings
                    .iter()
                    .filter(|finding| ids.contains(&finding.check.as_str()))
                    .map(|finding| serde_json::to_value(finding).unwrap())
                    .collect::<Vec<_>>()
            };
            let live = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &slots).unwrap();
            assert_eq!(select(&live), select(&replay(snapshot.clone())));
            let optimizer_requests = live.findings.iter().filter(|finding| finding.check == "missing-index");
            let optimizer_requests = optimizer_requests.collect::<Vec<_>>();
            if owner.id() == culprit_portable_roster::engine_ids::MSSQL {
                assert!(!optimizer_requests.is_empty());
                assert!(optimizer_requests.iter().all(|finding| {
                    finding.facts.index_advice == Some(culprit_model::finding::IndexAdviceRole::Add)
                        && finding.facts.refine_role == Some(culprit_model::finding::FindingRole::MissingIndex)
                }));
            } else {
                assert!(optimizer_requests.is_empty());
            }

            for state in [SourceState::Unavailable, SourceState::Partial] {
                let mut incomplete = snapshot.clone();
                incomplete.sources.retain(|source| source.source != culprit_model::coverage::sources::INDEXES);
                incomplete.sources.push(culprit_model::coverage::SourceOutcome {
                    source: culprit_model::SourceId::parse(culprit_model::coverage::sources::INDEXES).unwrap(),
                    state,
                    reason: None,
                });
                let live = pipeline.run_with_contributions(incomplete.clone(), &roster, owner, &slots).unwrap();
                let retained = replay(incomplete);
                for report in [&live, &retained] {
                    assert!(
                        !report.findings.iter().any(|finding| ids[..ids.len() - 1].contains(&finding.check.as_str()))
                    );
                    assert_eq!(
                        report
                            .assessments
                            .iter()
                            .find(|assessment| assessment.check == "duplicate-index")
                            .unwrap()
                            .status,
                        CheckStatus::Unavailable
                    );
                }
            }
        }
    }

    #[test]
    fn native_projection_keeps_the_selected_order_and_rejects_an_incomplete_set() {
        let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
        let source = snapshot.queries();
        use culprit_checks::indexes::filter_groups::selected_queries;
        let selected = selected_queries(source, [1, 0].into_iter()).unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].id, source[1].id);
        assert_eq!(selected[1].id, source[0].id);
        assert!(selected_queries(source, [0, source.len()].into_iter()).is_none());
    }

    #[test]
    fn optimizer_advice_rejects_reordered_statements_even_when_the_scan_id_matches() {
        let snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let resolved = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
        let contributions = Contributions::default();
        let scan = inputs.scan(&contributions).unwrap();
        let catalog = admitted_catalog(resolved, &scan).unwrap();
        assert!(crate::analysis::checks::mssql::optimizer_checks(resolved, catalog.clone()).is_ok());

        let mut reordered = snapshot.clone();
        let queries = &mut reordered.workload.as_mut().unwrap().queries;
        assert_ne!(queries[0].id, queries[1].id);
        queries.swap(0, 1);
        let reordered = crate::ResolvedSnapshot::resolve(&reordered, &roster).unwrap();
        assert!(
            crate::analysis::checks::mssql::optimizer_checks(reordered, catalog).is_err(),
            "the current scan alone cannot authorize an ordinal join to another statement"
        );
    }

    #[test]
    fn index_diagnoses_use_only_their_paired_scan_and_match_registered_checks() {
        let fixture = include_str!("../../../../../../fixtures/mssql-demo.json");
        let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
        let mut other: Snapshot = serde_json::from_str(fixture).unwrap();
        other.id = "independent-catalog-scan".into();
        let roster = culprit_portable_roster::builtin_roster();
        let resolved = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
        let other_pair = other.checked_pair().unwrap();
        let contributions = Contributions::default();
        let scan = Scan::open(inputs.base(), resolved.engine(), &contributions).unwrap();
        let another = Scan::open(other_pair.base(), resolved.engine(), &contributions).unwrap();
        let access = EngineAccess::admitted(resolved.engine());
        let plans = CheckEngines::Admitted(&roster).plans();

        assert!(admitted_catalog(resolved, &another).is_err());
        let scans = super::admitted_scans(resolved, &scan).unwrap();
        let admitted = scans.catalog();
        let size = scan.base().fields().indexes.len();
        assert!(admitted.covered_or_rebuilt([0, size].into_iter()).is_err());
        assert_eq!(culprit_check_kit::index_remedy::IndexCatalog::covered_drop(admitted, size), None);
        let mut incomplete = snapshot.clone();
        assert!(incomplete.indexes.pop().is_some());
        let incomplete = crate::ResolvedSnapshot::resolve(&incomplete, &roster).unwrap();
        assert!(admitted_catalog(incomplete, &scan).is_err());
        let [duplicate, overlap, over_indexed] = catalog_checks(admitted);
        let filtered = indexes::bind_filtered(resolved, &scans);
        let unused = indexes::bind_unused(resolved, &scans).unwrap();
        let foreign_key = indexes::bind_foreign_keys(resolved, admitted.clone());
        let full_scans = index_health::bind(&scans);
        let [missing, _, _] = crate::analysis::checks::mssql::optimizer_checks(resolved, admitted.clone()).unwrap();
        let catalog: [&dyn kit::Check; 8] =
            [&duplicate, &overlap, &over_indexed, &full_scans, &unused, &filtered, &foreign_key, missing.as_ref()];
        for check in catalog {
            if check.declaration().applies(resolved.engine()) {
                assert!(check.run(&another).is_err(), "{} must reject a foreign scan", check.declaration().id);
            } else {
                assert!(check.run(&another).unwrap().is_empty(), "{} skips this engine", check.declaration().id);
            }
            let expected = run_registered(check.declaration().id.as_str(), &snapshot, access, plans);
            assert_eq!(
                serde_json::to_value(check.run(&scan).unwrap()).unwrap(),
                serde_json::to_value(expected).unwrap()
            );
        }
        let findings = catalog[0].run(&scan).unwrap();
        assert!(!findings.is_empty(), "the fixture has duplicate index evidence");
        assert_eq!(findings[0].facts.fix_kind, Some(culprit_model::finding::FixActionKind::DropIndex));
        assert_eq!(findings[0].facts.index_advice, Some(culprit_model::finding::IndexAdviceRole::Cleanup));
    }

    #[test]
    fn advisor_add_membership_does_not_require_executable_sql() {
        let snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/yugabyte-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&snapshot.server.engine).unwrap();
        let report = crate::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
        let advice = report
            .findings
            .iter()
            .find(|f| f.check.as_str() == "filtered-scan")
            .expect("the prepared Yugabyte scan supports index advice");
        assert!(advice.fix.as_ref().is_some_and(|fix| fix.sql.is_none()));
        assert_eq!(advice.facts.index_advice, Some(culprit_model::finding::IndexAdviceRole::Add));
        assert_eq!(advice.facts.fix_kind, None);
    }
}
