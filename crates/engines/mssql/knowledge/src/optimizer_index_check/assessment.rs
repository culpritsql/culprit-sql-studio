//! Conditions common to the missing-index finding and its advisor entry.
use crate::included_columns::{self, LargeIncludes};
use crate::optimizer_requests::Candidate;
use crate::workload_advice::{TuningAdvice, tuning::recommended_create};
use culprit_check_kit::index_remedy::MAX_INCLUDE;
use culprit_check_kit::settings::counter_rate_per_day;
use culprit_check_kit::workload_finding::{QueryImpact, query_impact, severity_for_statement_share};
use culprit_model::catalog::{ColumnInfo, TableStat};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{Severity, plan::SCAN_ROWS};

const FREQUENT_LOOKUPS_PER_DAY: f64 = 1000.0;
const HIGH_IMPACT_PERCENT: f64 = 70.0;

/// The measured workload determines severity. Use the optimizer counters only when
/// no statement can be linked to the request.
pub struct Assessment {
    pub(super) impact: Option<QueryImpact>,
    pub(super) severity: Severity,
    pub(super) azure: Option<Option<f64>>,
}

impl Assessment {
    pub fn measure<P, C, V, W>(
        candidate: &Candidate,
        workload: Option<&Workload<P, C, V, W>>,
        linked: &[&QueryStat<P, C, V, W>],
        uptime_hours: Option<f64>,
        tuning: Option<&TuningAdvice>,
    ) -> Self {
        let measured = workload.and_then(|workload| query_impact(workload, linked).map(|impact| (workload, impact)));
        let (impact, severity) = match measured {
            Some((workload, impact)) => {
                let saved = impact.share * candidate.improvement();
                (Some(impact), severity_for_statement_share(workload, linked, saved))
            }
            None => {
                let often = counter_rate_per_day(uptime_hours, candidate.lookups())
                    .is_some_and(|daily| daily >= FREQUENT_LOOKUPS_PER_DAY);
                let high_impact = candidate.impact_pct >= HIGH_IMPACT_PERCENT;
                (None, if high_impact && often { Severity::Medium } else { Severity::Low })
            }
        };
        let azure = tuning
            .and_then(|tuning| recommended_create(tuning, &candidate.schema, &candidate.table, &candidate.keys()))
            .map(|r| r.score);
        Self { impact, severity, azure }
    }

    pub(super) fn too_small(&self, rows: Option<f64>) -> bool {
        rows.is_some_and(|rows| rows < SCAN_ROWS) && self.severity == Severity::Low && self.azure.is_none()
    }
}

/// Payload exclusions are applied before choosing a catalog remedy or a filtered remainder.
pub struct Omissions {
    pub(super) large: Option<LargeIncludes>,
    pub(super) wide: Option<usize>,
}

pub(super) fn trim_includes<Storage>(
    candidate: &mut Candidate,
    columns: &[ColumnInfo],
    table: &TableStat<Storage>,
) -> Omissions {
    let large = included_columns::assess_for_engine(
        &crate::ID,
        columns,
        table.lob_bytes,
        table.overflow_bytes,
        &candidate.schema,
        &candidate.table,
        &mut candidate.include,
    );
    let wide = (candidate.include.len() > MAX_INCLUDE).then_some(candidate.include.len());
    if wide.is_some() {
        candidate.include.clear();
    }
    Omissions { large, wide }
}
