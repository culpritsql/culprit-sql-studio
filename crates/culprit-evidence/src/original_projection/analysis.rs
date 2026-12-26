//! Apply coverage and size limits to the complete report over authenticated captures.
use culprit_model::{
    Result,
    derived_diagnosis::{CollectedAnalysisLimit as Limit, CollectedAnalysisLimitation as Limitation, LimitedPart},
    error_detail::DeliveryProblem,
    finding::Finding,
    locate_error,
    plan::{NativePlanFacts, PlanWire},
    serialization::{JsonSizeError, json_size},
    workload::Workload,
};
use culprit_protocol::derived_diagnosis::DerivedFindingScope;
use serde::Serialize;

pub const MAX_RETAINED_ANALYSIS_BYTES: usize = 256 * 1024 * 1024;

/// The header already contains the empty array. All rows and exactly one comma
/// between adjacent rows consume the remainder of this same serialized budget.
pub struct AnalysisBudget {
    remaining: usize,
    has_rows: bool,
}

impl AnalysisBudget {
    pub fn for_capture(envelope: &impl Serialize, limit: usize) -> Result<Self> {
        let header = output_bytes(envelope, limit)?;
        Ok(Self { remaining: limit - header, has_rows: false })
    }

    pub fn for_populations() -> Self {
        Self { remaining: MAX_RETAINED_ANALYSIS_BYTES - b"[]".len(), has_rows: false }
    }

    /// Streaming replay releases each population after projecting its evidence.
    /// It pays the same exact array cost as a retained, combined result.
    pub fn admit(&mut self, row: &impl Serialize) -> Result<()> {
        let available = self
            .remaining
            .checked_sub(usize::from(self.has_rows))
            .ok_or_else(|| output_size_error(JsonSizeError::LimitExceeded))?;
        self.remaining = available - output_bytes(row, available)?;
        self.has_rows = true;
        Ok(())
    }

    pub fn collect<Row: Serialize>(mut self, rows: impl IntoIterator<Item = Result<Row>>) -> Result<Vec<Row>> {
        rows.into_iter()
            .map(|row| {
                let row = row?;
                self.admit(&row)?;
                Ok(row)
            })
            .collect()
    }
}

pub fn output_bytes(value: &impl Serialize, limit: usize) -> Result<usize> {
    json_size(value, limit).map_err(output_size_error)
}

/// Give a large report one chance to replace inline detail with its verified
/// references. Every remaining field still pays the same exact byte budget.
pub fn fit_output<T: Serialize>(value: &mut T, limit: usize, compact: impl FnOnce(&mut T)) -> Result<()> {
    match json_size(value, limit) {
        Ok(_) => Ok(()),
        Err(JsonSizeError::LimitExceeded) => {
            compact(value);
            output_bytes(value, limit).map(|_| ())
        }
        Err(error) => Err(output_size_error(error)),
    }
}

fn output_size_error(error: JsonSizeError) -> culprit_model::error::Error {
    match error {
        JsonSizeError::LimitExceeded => DeliveryProblem::Capacity
            .error()
            .with_hint(culprit_model::t!("engine.collected_analysis.output_limit_hint")),
        JsonSizeError::Serialization => locate_error!(DeliveryProblem::Integrity.error()),
    }
}

/// A configuration companion can establish settings coverage. It cannot
/// establish current metadata or turn a historical sample into a schema scan.
pub fn report_limitations(scope: &DerivedFindingScope, settings_complete: bool) -> Vec<Limitation> {
    use Limit::{MissingCurrentServerMetadata, MissingResourceMeasurements, MissingSchema, MissingSettings};
    // Keep each report's declared order, including a settings read's own result after the environmental gaps.
    let requirements: &[Limit] = match scope {
        DerivedFindingScope::QueryHistory { .. }
        | DerivedFindingScope::StatementCounters
        | DerivedFindingScope::Operational => {
            &[MissingCurrentServerMetadata, MissingSchema, MissingSettings, MissingResourceMeasurements]
        }
        DerivedFindingScope::Catalog => &[MissingCurrentServerMetadata, MissingSettings, MissingResourceMeasurements],
        DerivedFindingScope::Settings => {
            &[MissingCurrentServerMetadata, MissingSchema, MissingResourceMeasurements, MissingSettings]
        }
    };
    requirements
        .iter()
        .copied()
        .filter(|reason| *reason != MissingSettings || !settings_complete)
        .map(|reason| Limitation::new(None, reason))
        .collect()
}

pub fn apply_executable_fix_policy<'a, Facts: 'a, F: NativePlanFacts, C, V, W>(
    findings: impl IntoIterator<Item = &'a mut Finding<Facts>>,
    workload: Option<&mut Workload<PlanWire<F>, C, V, W>>,
    limitations: &mut Vec<Limitation>,
) {
    let prerequisites_missing = limitations.iter().any(|limitation| {
        matches!(limitation.reason, Limit::MissingCurrentServerMetadata | Limit::MissingSchema | Limit::MissingSettings)
    });
    if !prerequisites_missing {
        return;
    }
    // This decision follows missing native prerequisites, not the age or storage location of the input.
    // Preserve the check's plain-language advice and verification while withholding unestablished executable SQL.
    for finding in findings {
        if let Some(fix) = &mut finding.fix
            && fix.sql.take().is_some()
        {
            limitations.push(Limitation::new(
                Some(LimitedPart::Finding(finding.id.to_string())),
                Limit::ExecutableFixPrerequisitesUnknown,
            ));
        }
    }
    for query in workload.into_iter().flat_map(|workload| &mut workload.queries) {
        let mut changed = false;
        for plan in query
            .plan
            .iter_mut()
            .chain(query.plan_history.iter_mut().filter_map(|history| history.captured_plan.as_mut()))
        {
            changed |= culprit_protocol::synthesis_archived_advice::withhold_plan_sql(plan);
        }
        if changed {
            limitations.push(Limitation::new(
                Some(LimitedPart::Query(query.id.clone())),
                Limit::ExecutableFixPrerequisitesUnknown,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_settings_clear_only_the_configuration_gap_for_each_retained_source() {
        for scope in [
            DerivedFindingScope::QueryHistory {
                population: culprit_model::derived_diagnosis::CollectedQueryPopulation::Unknown,
            },
            DerivedFindingScope::StatementCounters,
            DerivedFindingScope::Operational,
            DerivedFindingScope::Settings,
            DerivedFindingScope::Catalog,
        ] {
            let limits = |complete| {
                report_limitations(&scope, complete).into_iter().map(|limit| limit.reason).collect::<Vec<_>>()
            };
            let mut initial = limits(false);
            assert!(initial.contains(&Limit::MissingCurrentServerMetadata));
            assert!(initial.contains(&Limit::MissingResourceMeasurements));
            assert_eq!(initial.contains(&Limit::MissingSchema), scope != DerivedFindingScope::Catalog);
            assert_eq!(initial.iter().filter(|reason| **reason == Limit::MissingSettings).count(), 1);
            initial.retain(|reason| *reason != Limit::MissingSettings);
            assert_eq!(limits(true), initial);
        }
    }

    #[test]
    fn oversized_reports_stop_before_preparing_another_population() {
        let header: [u8; 0] = [];
        let budget = AnalysisBudget::for_capture(&header, 3).unwrap();
        let rows = [Ok(0u8), Ok(1)]
            .into_iter()
            .chain(std::iter::once_with(|| panic!("the second population already exceeded the capture budget")));
        let error = budget.collect(rows).unwrap_err();
        assert_eq!(error.code, DeliveryProblem::Capacity.error().code);
        assert!(error.hint.is_some());
    }
}
