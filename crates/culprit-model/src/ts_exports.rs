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
    Metric, Period, PlanBitmapOperation, PlanJoinKind, PlanNodeNames, PlanRelationKind, PlanRelationName,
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
    SqlIdent::export(&config)?;
    PlanRelationKind::export(&config)?;
    PlanRelationName::export(&config)?;
    PlanNodeNames::export(&config)?;
    PlanTemporaryTableUse::export(&config)?;
    PlanJoinKind::export(&config)?;
    PlanBitmapOperation::export(&config)?;
    crate::plan::PortablePlan::export(&config)?;
    crate::plan::PlanSample::<crate::plan::NoNativePlanFacts>::export(&config)?;
    crate::plan::PlanKind::export(&config)?;
    crate::plan::NodeKind::export(&config)?;
    crate::plan::PlanWarning::export(&config)?;
    crate::plan::PlanNode::export(&config)?;
    crate::plan::Guess::export(&config)?;
    crate::plan::PlanIndexHint::export(&config)?;
    crate::plan::InsightArea::export(&config)?;
    crate::plan::PlanInsight::export(&config)?;
    crate::plan::PlanInsights::export(&config)?;
    crate::plan::PlanFacts::export(&config)?;
    crate::plan::PlanNodeFacts::export(&config)?;
    crate::plan::ExecutionProtection::export(&config)?;
    crate::plan::PlanIndexSpool::export(&config)?;
    crate::plan::PlanParentRelationship::export(&config)?;
    crate::plan::PlanExecutionMode::export(&config)?;
    crate::plan::PlanIndexColumns::export(&config)?;
    crate::plan::PlanAutomaticIndex::export(&config)?;
    crate::plan::PlanConversion::export(&config)?;
    crate::plan::PlanConversionIssue::export(&config)?;
    crate::plan::PlanChangedColumn::export(&config)?;
    crate::plan::PlanSampleSource::export(&config)?;
    crate::plan::PlanAccessRows::export(&config)?;
    crate::plan::PlanMemoryGrantFeedback::export(&config)?;
    crate::plan::PlanMemoryGrantFeedbackIssue::export(&config)?;
    crate::plan::PlanMemoryGrantFeedbackState::export(&config)?;
    crate::plan::PlanParameter::export(&config)?;
    crate::plan::PlanParameterComparison::export(&config)?;
    crate::plan::PlanParameterContext::export(&config)?;
    crate::plan::PlanParameterIssue::export(&config)?;
    crate::plan::PlanParameterUse::export(&config)?;
    crate::plan::PlanParameterUseKind::export(&config)?;
    crate::plan::PlanParameterValueState::export(&config)?;
    crate::plan::RelationalInput::export(&config)?;
    crate::plan::RelationalInputKind::export(&config)?;
    crate::plan::RelationalInputProvenance::export(&config)?;
    crate::plan::PlanScanCompletion::export(&config)?;
    crate::plan::PlanScanThread::export(&config)?;
    crate::plan::NodeRuntime::export(&config)?;
    crate::plan::ActualSummary::export(&config)?;
    crate::plan::TriggerTiming::export(&config)?;
    crate::plan::WorkerSkew::export(&config)?;
    crate::plan::PlanView::export(&config)?;
    crate::plan::PlanOperatorView::export(&config)?;
    crate::plan::PlanInsightShare::export(&config)?;
    crate::plan::PlanPageServerIoView::export(&config)?;
    crate::plan::PlanMeasurementRef::export(&config)?;
    crate::plan::PlanCurrentTypeSchemaView::export(&config)?;
    crate::plan::Deadlock::export(&config)?;
    crate::plan::DeadlockFix::export(&config)?;
    crate::plan::DeadlockFixKind::export(&config)?;
    crate::plan::DeadlockPattern::export(&config)?;
    crate::plan::DeadlockProcess::export(&config)?;
    crate::plan::DeadlockReport::export(&config)?;
    crate::plan::DeadlockResource::export(&config)?;
    crate::plan::LockHolder::export(&config)?;
    crate::plan::ExportFile::export(&config)?;
    crate::plan::ExportFormat::export(&config)?;
    crate::plan::ExportNote::export(&config)?;
    crate::plan::ExportOptions::export(&config)?;
    crate::plan::DefinitionPayload::export(&config)?;
    crate::plan::PayloadUnavailable::export(&config)?;
    crate::plan::ActivityClient::export(&config)?;
    crate::plan::NativeLogLimits::export(&config)?;
    crate::plan::NativeLogIssue::export(&config)?;
    crate::plan::NativeLogProblem::export(&config)?;
    crate::CollectorNote::export(&config)?;
    crate::SourceOutcome::export(&config)?;
    crate::SourceState::export(&config)?;
    crate::StateSourceCoverage::export(&config)?;
    crate::ActivityKey::export(&config)?;
    crate::BaselinePurpose::export(&config)?;
    crate::BaselineReference::export(&config)?;
    crate::CaptureIdentity::export(&config)?;
    crate::CaptureRevision::export(&config)?;
    crate::ConfiguredConnectionIdentity::export(&config)?;
    crate::DatabaseIdentity::export(&config)?;
    crate::DatabaseLocation::export(&config)?;
    crate::NativeActivityIdentity::export(&config)?;
    crate::NativeIdentity::export(&config)?;
    crate::NativePlanIdentity::export(&config)?;
    crate::NativeQueryIdentity::export(&config)?;
    crate::ScanReference::export(&config)?;
    crate::SharedResourceIdentity::export(&config)?;
    crate::SharedResourceKind::export(&config)?;
    crate::CheckId::export(&config)?;
    crate::ConnectionName::export(&config)?;
    crate::FindingId::export(&config)?;
    crate::MetricKey::export(&config)?;
    crate::SourceId::export(&config)?;
    crate::StoreKind::export(&config)?;
    crate::Comparison::export(&config)?;
    crate::ComparisonReason::export(&config)?;
    crate::MeasurementContext::export(&config)?;
    crate::MeasurementPeriod::export(&config)?;
    crate::MeasurementSource::export(&config)?;
    crate::ObservationWindow::export(&config)?;
    crate::ResetMarker::export(&config)?;
    crate::SourceContinuity::export(&config)?;
    crate::TelemetryInterval::export(&config)?;
    crate::WorkloadKind::export(&config)?;
    crate::Counter::export(&config)?;
    Ok(())
}

#[test]
fn write_model_typescript_when_requested() {
    if let Some(directory) = std::env::var_os("CULPRIT_MODEL_EXPORT_DIR") {
        write_typescript(Path::new(&directory)).expect("write model declarations");
    }
}
