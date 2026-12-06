//! Bind the original Query Store tuning row under its declared source.
use super::MssqlFact;
use crate::{
    facts::EngineFact,
    telemetry::{TelemetryRecord, TuningFact, TuningObservation},
};
use culprit_mssql::workload_advice::capture::{TuningRow, TuningSource};
pub fn bind_tuning_row(row: TuningRow) -> TelemetryRecord {
    let (source, fact) = match row {
        TuningRow::Option(v) => (TuningSource::Options, MssqlFact::MssqlTuningAutomaticOption(v)),
        TuningRow::Recommendation(v) => (TuningSource::Recommendations, MssqlFact::MssqlTuningRecommendation(v)),
        TuningRow::ForcedPlan(v) => (TuningSource::ForcedPlans, MssqlFact::MssqlTuningForcedPlan(v)),
        TuningRow::Hint(v) => (TuningSource::Hints, MssqlFact::MssqlTuningQueryHint(v)),
    };
    TelemetryRecord::Tuning(TuningObservation {
        source: source.source().name.into(),
        fact: TuningFact::Engine(EngineFact::Mssql(fact)),
    })
}
