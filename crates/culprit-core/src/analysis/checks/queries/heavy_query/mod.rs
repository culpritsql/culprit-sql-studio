//! Supply admitted statement and catalog evidence to the portable workload diagnosis.

#[cfg(test)]
use super::find_lock_holder_in;
use super::{Finding, LockHolder, QueryStat, check_query_plan};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::context::CheckContext;
use crate::{ResolvedSnapshot, analysis::plan_presentation::PlanInput};

use culprit_checks::heavy_query::{HeavyDiagnosis, Observations, RewriteCatalog, StatementPlan};
use culprit_checks::indexes::AdmittedCatalog;
use culprit_model::engine_access::{CheckPlans, EngineAccess};

#[cfg(test)]
use culprit_model::ReadUnit;
#[cfg(test)]
mod tests;

#[cfg(test)]
use culprit_checks::heavy_query::{self as portable, StatementKind};

check!(HeavyQueryCheck: culprit_checks::heavy_query::DECLARATION, kit = run);

#[cfg(test)]
pub(crate) fn heavy_query(snapshot: &Snapshot) -> Vec<Finding> {
    super::super::test_kit_run(&HeavyQueryCheck, snapshot)
}

pub(crate) fn bind<'a>(
    source: ResolvedSnapshot<'a>,
    catalog: AdmittedCatalog<'a>,
) -> culprit_model::Result<HeavyDiagnosis<'a>> {
    let plans = source.plans();
    culprit_check_kit::statement_handle::verify_plan_rows(catalog.base(), source.wire().queries())?;
    Ok(HeavyDiagnosis::bind(
        plans,
        catalog,
        Box::new(Readings {
            snapshot: source.wire(),
            access: source.access(),
            plans,
            policies: source.policies(),
            catalog: crate::native_spec(source.engine()).catalog(),
        }),
        crate::own_policies(&source.engine().id()).waits.history,
    ))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.catalog()?)?)
}

struct Readings<'a> {
    snapshot: &'a Snapshot,
    access: EngineAccess,
    plans: CheckPlans<'a>,
    policies: &'a culprit_check_kit::engine_policy::AnalysisPolicies,
    catalog: &'static dyn crate::NativeCatalogPolicy,
}

impl Observations for Readings<'_> {
    fn plan(&self, position: usize) -> Option<StatementPlan> {
        let query = self.snapshot.queries().get(position)?;
        let input = check_query_plan(query, Some(self.plans))?;
        let key_lookups =
            crate::analysis::plan_advice::catalog_advice(self.snapshot, query, input, Some(self.access), self.policies)
                .working_lookup();
        Some(StatementPlan { policy: input.policy(), key_lookups })
    }

    fn rules(&self) -> &'static culprit_check_kit::engine_policy::PlanAnalysisPolicy {
        self.policies.plan_for_engine(self.access.resolved())
    }

    fn permits_table(&self, schema: &str, table: &str) -> bool {
        self.catalog.permits_table_index_advice(self.snapshot, schema, table)
    }

    fn lock_holder(&self, position: usize) -> LockHolder {
        crate::analysis::support::find_lock_holder_with_policies(
            self.snapshot,
            &self.snapshot.queries()[position],
            None,
            self.access.profile(),
            self.policies,
        )
    }
}

#[cfg(test)]
pub(super) fn idle_time(snapshot: &Snapshot, q: &QueryStat, read_unit: ReadUnit) -> Option<portable::Idle> {
    portable::idle_time(super::recorded_waits::wait_source(snapshot), q, read_unit)
}

pub(crate) fn late_filter_rewrite_in(
    snapshot: &Snapshot,
    q: &QueryStat,
    input: PlanInput<'_>,
    engine: Option<EngineAccess>,
) -> Option<culprit_model::plan::PlanInsight> {
    let qualified =
        engine.is_some_and(|access| crate::analysis::evidence::index_catalog_in(snapshot, access).is_none());
    let catalog = RewriteCatalog {
        plan: input.policy().plan,
        database: &snapshot.server.database,
        indexes: snapshot
            .indexes
            .iter()
            .map(|index| crate::analysis::indexes::diagnosis::search_index(index, &snapshot.server.engine)),
        qualified,
    };
    catalog.statement_rewrite(q, input.portable())
}

#[cfg(test)]
pub(crate) fn slow_log_only(snapshot: &Snapshot) -> bool {
    snapshot.workload.as_ref().is_some_and(|w| w.kind() == Some(culprit_model::WorkloadKind::SlowLog))
}
