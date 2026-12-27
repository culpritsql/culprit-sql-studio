//! The canonical capture columns are shared by batch publication and authenticated replay.
use crate::delivery::range::{RangeDomain, RangeManifest};
use culprit_model::{Result, SourceContinuity, error_detail::DeliveryProblem};
use culprit_protocol::{
    CollectionTarget, DatasetFields, SourcePartition, TelemetryRange,
    derived_diagnosis::{DerivedDiagnosisDescription, JUDGED_INPUT},
    source_observation::SourceObservationEnvelope,
};
use serde_json::{Value, json};

/// Borrow authenticated source fields without a native observation or investigation discriminator.
pub trait PublishedSource {
    type NativeDataset: Copy + serde::Serialize;
    type DiagnosticScope;

    fn observation_envelope(
        &self,
    ) -> SourceObservationEnvelope<'_, DatasetFields<Self::NativeDataset>, Self::DiagnosticScope>;
    fn source_name(&self) -> &str;
    fn continuity(&self) -> &SourceContinuity;
    fn partition(&self) -> &SourcePartition;
}

/// Only admitted dimensions needed by both the publication receipt and individual rows.
#[derive(Clone, Debug, serde::Serialize)]
pub struct CaptureContext {
    pub contract_id: Value,
    pub manifest_sha256: Value,
    pub schema_digest: Value,
    pub resource_id: Value,
    pub source_id: Value,
    pub database_selector: Value,
    pub logical_source_id: Value,
    pub source_name: Value,
    pub engine: Value,
    pub range_id: Value,
    pub continuity: Value,
    pub references_complete: Value,
    pub collected_from: Value,
    pub collected_until: Value,
    pub resource_kind: Value,
    pub range_kind: Value,
    #[serde(flatten)]
    pub optional: OptionalDimensions,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct OptionalDimensions {
    /// Whether several reads may count as one database. Null for a target that isn't a database.
    #[serde(skip_serializing_if = "Value::is_null")]
    pub database_identified: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub interval_id: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub interval_from: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub interval_until: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub focus_key: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub observed_at: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub observed_from: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub observed_until: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub diagnostic: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub dataset: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub investigation: Value,
    /// Only the publication has these. The rows of an analysis carry them from its description.
    #[serde(skip)]
    pub analysis: PublishedAnalysis,
}

/// What the publication of an analysis says without its description: the labels, which read it judged, until when that
/// read lasted, what it could judge, and which rules made it when. A view that looks for one analysis among many doesn't
/// open the others for it.
/// All are null for a read of a database.
#[derive(Clone, Debug, Default)]
pub struct PublishedAnalysis {
    pub connection_alias: Value,
    pub database_name: Value,
    pub environment: Value,
    pub judged_source_id: Value,
    pub judged_read_until: Value,
    pub output_coverage: Value,
    pub analysis_id: Value,
    pub recorded_at: Value,
    pub analyzer: Value,
    pub rules_version: Value,
    /// A finding that one of these checks doesn't list isn't there.
    pub conclusive_checks: Value,
}

impl PublishedAnalysis {
    fn of(description: &DerivedDiagnosisDescription) -> Result<Self> {
        let judged = description.inputs.get(usize::from(JUDGED_INPUT)).ok_or_else(|| {
            culprit_model::locate_error!(DeliveryProblem::Integrity.error(), "evidence.capture_context.judged_read")
        })?;
        Ok(Self {
            connection_alias: json!(description.display.connection_alias),
            database_name: json!(description.display.database_name),
            environment: json!(description.display.environment),
            judged_source_id: json!(judged.capture.source_scope_id),
            judged_read_until: json!(description.judged_read_until),
            output_coverage: json!(description.output_coverage),
            analysis_id: json!(description.analysis_id),
            recorded_at: json!(description.recorded_at),
            analyzer: json!(description.analyzer),
            rules_version: json!(description.rules_version),
            conclusive_checks: json!(description.finding_evaluations.conclusive_checks(description.left_out.as_ref())),
        })
    }
}

impl OptionalDimensions {
    fn describe_capture<D: Copy + serde::Serialize, Scope>(
        &mut self,
        target: &CollectionTarget,
        observation: SourceObservationEnvelope<'_, DatasetFields<D>, Scope>,
    ) -> Result<()> {
        use culprit_protocol::source_observation::SourceObservationEnvelope as Env;
        match observation {
            Env::SampleHistory(header) => self.observed_at = json!(header.observed_at()),
            Env::EventHistory(history) => self.observed_at = json!(history.observed_at),
            Env::Activity(snapshot) => {
                self.observed_at = json!(snapshot.at);
                self.observed_from = json!(snapshot.observed_from);
                self.observed_until = json!(snapshot.observed_until);
            }
            Env::StateSnapshot(snapshot) => {
                self.dataset = Value::String(snapshot.dataset.qualified_name()?);
                self.observed_from = json!(snapshot.observed_from);
                self.observed_until = json!(snapshot.observed_until);
            }
            Env::CollectorConnection(_) => {
                if !matches!(target, CollectionTarget::ConfiguredConnection(_)) {
                    return Err(culprit_model::locate_error!(
                        DeliveryProblem::Integrity.error(),
                        "evidence.capture_context.configured_connection"
                    ));
                }
            }
            Env::DerivedDiagnosis(description) => {
                self.observed_from = json!(description.observed_from);
                self.observed_until = json!(description.observed_until);
                self.analysis = PublishedAnalysis::of(description)?;
            }
            Env::Diagnostics(description) => self.diagnostic = description.published_context()?,
            Env::QueryHistory(_) => (),
            Env::PagedSnapshot(_) => {
                return Err(culprit_model::locate_error!(
                    DeliveryProblem::Integrity.error(),
                    "evidence.capture_context.paged_snapshot"
                ));
            }
        }
        Ok(())
    }
}

pub fn capture_context<D: RangeDomain<Source: PublishedSource>>(
    manifest: &RangeManifest<D>,
    manifest_digest: &str,
    lineage: impl FnOnce(&D::Investigation) -> Result<Value>,
) -> Result<CaptureContext> {
    let source = &manifest.source;
    let captured = D::captured_range(source)?;
    let target = D::target(source).ok_or_else(|| {
        culprit_model::locate_error!(DeliveryProblem::Integrity.error(), "evidence.capture_context.target")
    })?;
    let resource_kind = match target {
        CollectionTarget::Database(_) => json!("database"),
        CollectionTarget::ConfiguredConnection(_) => json!("configured-connection"),
        CollectionTarget::Shared(resource) => json!(resource.kind),
    };
    let mut optional = OptionalDimensions {
        database_identified: json!(target.database().map(|_| source.partition().identifies_database(target))),
        ..Default::default()
    };
    if let Some(investigation) = &manifest.investigation {
        optional.investigation = lineage(investigation)?;
    }
    let range_kind = match captured.range {
        TelemetryRange::NativeInterval { interval } => {
            optional.interval_id = json!(interval.native_id);
            optional.interval_from = json!(interval.from);
            optional.interval_until = json!(interval.until);
            "native-interval"
        }
        TelemetryRange::TimeWindow { from, until } => {
            optional.interval_from = json!(from);
            optional.interval_until = json!(until);
            "time-window"
        }
        TelemetryRange::Current => "current",
        TelemetryRange::Focused { key } => {
            optional.focus_key = json!(key);
            "focused"
        }
    };
    let mut context = CaptureContext {
        contract_id: json!(manifest.contract.id()?),
        manifest_sha256: json!(manifest_digest),
        schema_digest: json!(manifest.contract.schema_digest()),
        resource_id: json!(target.telemetry_id()?),
        source_id: json!(captured.scope_id),
        database_selector: json!(
            target.database().map(culprit_protocol::IncidentDatabaseSelector::from_route).transpose()?
        ),
        logical_source_id: json!(D::logical_source_id(source)?),
        source_name: json!(source.source_name()),
        engine: json!(target.engine()),
        range_id: json!(manifest.range_id),
        continuity: json!(source.continuity()),
        references_complete: json!(manifest.reference_coverage.complete),
        collected_from: json!(manifest.collected_from),
        collected_until: json!(manifest.collected_until),
        resource_kind,
        range_kind: json!(range_kind),
        optional,
    };
    context.optional.describe_capture(target, source.observation_envelope())?;
    Ok(context)
}
