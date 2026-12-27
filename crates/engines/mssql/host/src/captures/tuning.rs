//! Bind the original Query Store tuning row under its declared source.
use super::MssqlFact;
use culprit_core::{
    facts::EngineFact,
    telemetry::{TelemetryRecord, TuningFact, TuningObservation},
};
use culprit_mssql::workload_advice::capture::TuningRow;
pub(super) fn bind_tuning_row(row: TuningRow) -> TelemetryRecord {
    let source = row.evidence().reader().source().name;
    let fact = match row {
        TuningRow::Option(v) => MssqlFact::MssqlTuningAutomaticOption(v),
        TuningRow::Recommendation(v) => MssqlFact::MssqlTuningRecommendation(v),
        TuningRow::ForcedPlan(v) => MssqlFact::MssqlTuningForcedPlan(v),
        TuningRow::Hint(v) => MssqlFact::MssqlTuningQueryHint(v),
    };
    TelemetryRecord::Tuning(TuningObservation {
        source: source.into(),
        fact: TuningFact::Engine(EngineFact::Mssql(fact)),
    })
}
