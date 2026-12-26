//! Owner contributions to the index, plan and query check slots.

pub trait NativeChecks: Send + Sync {
    /// Statistic references recorded in a compiled native plan, if this engine retains them.
    fn compiled_plan_statistics<'a>(
        &self,
        _plan: &'a culprit_portable_roster::BuiltinPlan,
        _out: &mut Vec<(&'a culprit_model::PlanRelationName, &'a culprit_model::SqlIdent)>,
    ) {
    }

    fn plan_warnings(
        &self,
        _plan: culprit_plans::insights::PlanInput<'_>,
        _query: &crate::QueryStat,
        _insights: &[culprit_model::plan::PlanInsight],
        _statistics: &[culprit_model::catalog::StatisticsInfo],
        _tables: &[culprit_model::catalog::TableStat],
    ) -> culprit_check_kit::plan_warnings::NativeWarnings {
        Default::default()
    }
}

impl NativeChecks for super::Portable {}
