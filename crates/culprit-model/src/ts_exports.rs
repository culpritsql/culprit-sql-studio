//! Explicit writer for the model's declarations. Referenced types are written by their own crates.

use std::path::Path;
use ts_rs::{Config, ExportError, TS};

use crate::{
    Ability, Capability, CapabilityAction, CleanupEvidence, CloudProvider, Connect, ConnectionSecurityMode,
    ConnectionSecuritySpec, ConstraintValidation, EngineAbilities, EngineFacts, EvidencePresentation, FileKind, Fix,
    IndexState, MaintenanceKind, MeasurementScope, MissingCapability, PartitionTail, PlanningStep, Platform,
    ProductFacts, ReadUnit, Refusal, ServerInfo, SessionAction, SessionIdFormat, SignalScope, StatementMetrics,
    StatisticsFreshness, WaitSampling, WaitScope, WriteLog, WriteRows,
};

use crate::{
    Digest, Metric, Period, PlanBitmapOperation, PlanJoinKind, PlanNodeNames, PlanRelationKind, PlanRelationName,
    PlanTemporaryTableUse, Severity, SqlIdent, Unit, UtcInstant,
};

pub fn write_typescript(directory: &Path) -> Result<(), ExportError> {
    let config = Config::from_env().with_out_dir(directory);
    EngineFacts::export(&config)?;
    ProductFacts::export(&config)?;
    ServerInfo::export(&config)?;
    EngineAbilities::export(&config)?;
    Ability::export(&config)?;
    Capability::export(&config)?;
    MissingCapability::export(&config)?;
    CapabilityAction::export(&config)?;
    Platform::export(&config)?;
    CloudProvider::export(&config)?;
    ConnectionSecurityMode::export(&config)?;
    ConnectionSecuritySpec::export(&config)?;
    SessionAction::export(&config)?;
    SessionIdFormat::export(&config)?;
    IndexState::export(&config)?;
    MaintenanceKind::export(&config)?;
    PartitionTail::export(&config)?;
    ConstraintValidation::export(&config)?;
    CleanupEvidence::export(&config)?;
    StatisticsFreshness::export(&config)?;
    EvidencePresentation::export(&config)?;
    Refusal::export(&config)?;
    Connect::export(&config)?;
    WaitSampling::export(&config)?;
    PlanningStep::export(&config)?;
    WriteLog::export(&config)?;
    ReadUnit::export(&config)?;
    WriteRows::export(&config)?;
    StatementMetrics::export(&config)?;
    Fix::export(&config)?;
    MeasurementScope::export(&config)?;
    WaitScope::export(&config)?;
    SignalScope::export(&config)?;
    FileKind::export(&config)?;
    Severity::export(&config)?;
    Unit::export(&config)?;
    Metric::export(&config)?;
    Period::export(&config)?;
    UtcInstant::export(&config)?;
    Digest::export(&config)?;
    SqlIdent::export(&config)?;
    PlanRelationKind::export(&config)?;
    PlanRelationName::export(&config)?;
    PlanNodeNames::export(&config)?;
    PlanTemporaryTableUse::export(&config)?;
    PlanJoinKind::export(&config)?;
    PlanBitmapOperation::export(&config)?;
    Ok(())
}

#[test]
fn write_model_typescript_when_requested() {
    if let Some(directory) = std::env::var_os("CULPRIT_MODEL_EXPORT_DIR") {
        write_typescript(Path::new(&directory)).expect("write model declarations");
    }
}
