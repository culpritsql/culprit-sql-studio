//! Bind the original Query Store tuning row under its declared source.
use super::MssqlFact;
use culprit_core::{
    facts::EngineFact,
    telemetry::{OwnStateObservation, TelemetryRecord},
};
use culprit_mssql::workload_advice::capture::TuningRow;
pub(super) fn bind_tuning_row(row: TuningRow) -> TelemetryRecord {
    let source = row.evidence().reader().source().name;
    let fact = match row {
        TuningRow::Option(v) => MssqlFact::MssqlTuningAutomaticOption(Box::new(v)),
        TuningRow::Recommendation(v) => MssqlFact::MssqlTuningRecommendation(v),
        TuningRow::ForcedPlan(v) => MssqlFact::MssqlTuningForcedPlan(v),
        TuningRow::Hint(v) => MssqlFact::MssqlTuningQueryHint(v),
    };
    TelemetryRecord::Tuning(OwnStateObservation { source: source.into(), fact: EngineFact::Mssql(fact) })
}
