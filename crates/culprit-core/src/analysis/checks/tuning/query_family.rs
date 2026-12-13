//! Bind the portable family check and its optional owner plan-cache diagnosis in one registry slot.

use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, ResolvedSnapshot};
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Check as PortableCheck, CheckDecl, Scan};
use culprit_checks::query_family::{self, QueryFamilyDiagnosis, StatementPolicy};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, QueryFamilyGrouping, SnapshotBase, t};
use culprit_mssql::plan_cache::{PlanCacheCheck, PlanCacheEvidence};

const ID: &str = "query-family";

fn declared_id() -> CheckId {
    CheckId::parse(ID).expect("declared check ID")
}

pub fn query_family_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let declaration = query_family::declaration(declared_id());
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        category: Category::Queries,
        title: t!("check.query_family.info.title"),
        description: t!("check.query_family.info.description"),
        engines: engines
            .roster()
            .engines()
            .filter(|owner| declaration.applies(*owner))
            .map(|owner| owner.id())
            .collect(),
        requires: vec![],
    }
}

check!(QueryFamilyCheck: query_family_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::FamiliesOrPlanCache)]);

fn run(source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let binding = bind(source, scan.base());
    Ok(culprit_checks::analyze(scan, source.roster(), &[&binding])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind<'a>(source: ResolvedSnapshot<'_>, base: &'a SnapshotBase) -> FamilyChecks<'a> {
    let owner = source.engine();
    let statement_handle = crate::analysis::support::statement_handle;
    let (policy, cache) = match owner.spec().query_family_grouping() {
        Some(QueryFamilyGrouping::CachedStatements) if owner.id() == culprit_portable_roster::engine_ids::MSSQL => {
            use culprit_mssql::statement_family as policy;
            let cache = source.wire().plan_cache.as_ref().map(|cache| {
                PlanCacheCheck::bind(
                    base,
                    PlanCacheEvidence {
                        total_bytes: cache.total_bytes,
                        single_use_bytes: cache.single_use_bytes,
                        single_use_plans: cache.single_use_plans,
                    },
                    declared_id(),
                )
            });
            (
                StatementPolicy {
                    sample_split: |text| Some(policy::sample_split(text)),
                    statement_body: policy::statement_body,
                    statement_handle,
                    parameterize_database: policy::parameterize_database,
                },
                cache,
            )
        }
        Some(QueryFamilyGrouping::NormalizedValueLists) => (
            StatementPolicy {
                sample_split: culprit_postgres_knowledge::family::statement_family::sample_split,
                statement_body: |text| text,
                statement_handle,
                parameterize_database: |_| None,
            },
            None,
        ),
        _ => (
            StatementPolicy {
                sample_split: |_| None,
                statement_body: |text| text,
                statement_handle,
                parameterize_database: |_| None,
            },
            None,
        ),
    };
    FamilyChecks { base, portable: QueryFamilyDiagnosis::new(declared_id(), policy), cache }
}

/// The owner cache contribution shares the family slot and follows any statement findings.
pub(crate) struct FamilyChecks<'a> {
    base: &'a SnapshotBase,
    portable: QueryFamilyDiagnosis,
    cache: Option<PlanCacheCheck<'a>>,
}

impl PortableCheck for FamilyChecks<'_> {
    fn declaration(&self) -> &CheckDecl {
        self.portable.declaration()
    }

    fn run(&self, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<culprit_check_kit::Finding>> {
        if !std::ptr::eq(scan.base(), self.base) {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        let mut findings = self.portable.run(scan)?;
        if let Some(cache) = &self.cache {
            findings.extend(cache.run(scan)?);
        }
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::workload::QueryFamily;

    #[test]
    fn statement_family_verification_distinguishes_retained_entries() {
        let retained = "After a deploy, no new copies should appear: pg_stat_statements keeps an entry for each copy until it evicts it or its statistics are reset, so compare the family's copies in a scan taken when the change ships and one a day or more later (12 in this scan): the count should stay as it is, or fall.";
        let shrinks = "Re-scan after a deploy: this family shrinks to one or a few statements.";
        for (engine, expected) in [
            (culprit_portable_roster::engine_ids::POSTGRES, retained),
            (culprit_portable_roster::engine_ids::YUGABYTE, retained),
            (culprit_portable_roster::engine_ids::MSSQL, shrinks),
        ] {
            let mut snapshot = crate::analysis::waits::snapshot_with(engine.clone());
            let mut family = QueryFamily {
                key: "orders-by-state".into(),
                sample: "SELECT id FROM orders WHERE state IN ('open', 'held')".into(),
                variants: 12.0,
                executions: 30.0,
                total_time_ms: 100.0,
                cached_bytes: None,
                query_ids: Vec::new(),
            };
            if engine == culprit_portable_roster::engine_ids::MSSQL {
                family.variants = 22.0;
            } else {
                family.sample = "SELECT id FROM orders WHERE state IN ($1, $2)".into();
            }
            snapshot.query_families = vec![family];
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let owner = roster.require(&engine).unwrap();
            let report =
                culprit_model::i18n::scope("en", || crate::analysis::analyze_admitted(snapshot, &[], &roster, owner))
                    .unwrap();
            let finding =
                report.findings.iter().find(|f| f.id == "query-family:orders-by-state").expect("query family finding");
            assert_eq!(finding.verify, [expected], "{engine:?}");
            assert_eq!(
                finding.fix.as_ref().and_then(|fix| fix.sql.as_ref()).is_some(),
                engine == culprit_portable_roster::engine_ids::MSSQL
            );
        }
    }

    #[test]
    fn native_plan_cache_finding_replays_in_the_same_tuning_slot() {
        use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
        use crate::synthesis_report::RetainedReportParts;
        use culprit_model::finding::FindingCause;

        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.plan_cache = Some(culprit_mssql::plan_cache::PlanCacheUse {
            single_use_plans: 10_000.0,
            total_plans: 12_000.0,
            single_use_bytes: 512.0 * 1024.0 * 1024.0,
            total_bytes: 768.0 * 1024.0 * 1024.0,
        });
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let pipeline = crate::analysis::Pipeline::builtin();
        let contributions = culprit_check_kit::Contributions::default();
        let original = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &contributions).unwrap();
        let replay = culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
            |input| pipeline.build(input),
        )
        .unwrap();

        let select = |report: &crate::Report| {
            let findings =
                report.findings.iter().filter(|finding| finding.id == "query-family:plan-cache").collect::<Vec<_>>();
            let [finding] = findings.as_slice() else { panic!("expected exactly one native plan-cache finding") };
            assert_eq!(finding.facts.cause, Some(FindingCause::PlanCache));
            assert_eq!(finding.impact.db_time_share, None);
            serde_json::to_value(finding).unwrap()
        };
        assert_eq!(select(&original), select(&replay));
    }
}
