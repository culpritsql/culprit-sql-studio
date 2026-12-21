//! Owner contributions to the configuration, index, plan and query check slots.

pub trait NativeChecks: Send + Sync {
    /// Configuration decisions and wording from the admitted native owner.
    fn configuration<'s>(
        &self,
        _source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(None)
    }

    /// Optional owner-specific invalid-index check sharing the `unused-index` slot.
    fn invalid_index<'a>(
        &self,
        _source: crate::ResolvedSnapshot<'a>,
        _scans: &culprit_checks::indexes::filter_groups::PreparedScans<'a>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 'a>>> {
        Ok(None)
    }

    /// Optional owner-specific plan-cache check sharing the `query-family` slot.
    fn query_family_companion<'a>(
        &self,
        _source: crate::ResolvedSnapshot<'a>,
        _base: &'a culprit_model::SnapshotBase,
    ) -> Option<Box<dyn culprit_check_kit::Check + 'a>> {
        None
    }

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
