//! The collected evidence and component identities behind a report. Missing historical metadata stays unknown.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(feature = "telemetry")]
use crate::{ChangeEvent, Snapshot};
use crate::{DatabaseIdentity, MeasurementContext};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ComponentVersion {
    pub component: String,
    pub version: Option<String>,
    pub revision: Option<String>,
}

impl ComponentVersion {
    pub fn package(component: &str, version: &str, revision: Option<&str>) -> Self {
        Self {
            component: component.into(),
            version: Some(version.into()),
            revision: revision.filter(|v| !v.trim().is_empty()).map(str::to_string),
        }
    }

    pub fn unknown(component: &str) -> Self {
        Self { component: component.into(), version: None, revision: None }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum AnalysisStage {
    Prepare,
    Check,
    Refine,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct AnalysisExtension {
    pub stage: AnalysisStage,
    pub id: String,
    pub version: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PipelineProvenance {
    pub prepare: Vec<String>,
    pub checks: Vec<String>,
    pub refine: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum AnalysisOrigin {
    Snapshot,
    Collected,
    RetainedInput,
    PreparedReport,
    /// An explicit authenticated telemetry capture projected offline, without a newly collected server snapshot.
    ArchivedTelemetry,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CollectionProvenance {
    pub collector: ComponentVersion,
    pub started_at: String,
    pub completed_at: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ScanReference {
    pub id: Option<String>,
    pub taken_at: String,
    pub database: Option<DatabaseIdentity>,
}

impl ScanReference {
    #[cfg(feature = "telemetry")]
    pub fn of(snapshot: &Snapshot) -> Self {
        Self {
            id: (!snapshot.id.is_empty()).then(|| snapshot.id.clone()),
            taken_at: snapshot.taken_at.clone(),
            database: Some(snapshot.database_identity()),
        }
    }

    pub fn dated(taken_at: &str) -> Self {
        Self { id: None, taken_at: taken_at.into(), database: None }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum BaselinePurpose {
    Compilation,
    WorkloadTrend,
    QueryActivity,
    WindowInference,
    IndexAge,
    Escalations,
    Contention,
    Evictions,
    TableGrowth,
    Operations,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct BaselineReference {
    pub purpose: BaselinePurpose,
    pub scan: ScanReference,
    // Only the measurement actually used; index and operational counters never borrow a workload's clock.
    pub measurement: Option<MeasurementContext>,
}

#[cfg(feature = "telemetry")]
impl Snapshot {
    /// The historical inputs retained with these measurements. A baseline that names no scan keeps its date without
    /// inventing a scan id or borrowing the current endpoint. Workload clocks belong only to the workload inputs using them.
    pub fn baseline_references(&self) -> Vec<BaselineReference> {
        self.baseline_references_for(self.server.engine.clone())
    }

    pub fn baseline_references_for(&self, engine: crate::EngineId) -> Vec<BaselineReference> {
        let mut references = self.workload.as_ref().map(|w| w.history_inputs.clone()).unwrap_or_default();
        let mut record = |purpose, at: &str, reference: &Option<ScanReference>, measurement| {
            let reference = BaselineReference {
                purpose,
                scan: reference.clone().unwrap_or_else(|| ScanReference::dated(at)),
                measurement,
            };
            if !references.contains(&reference) {
                references.push(reference);
            }
        };
        if let Some(b) = &self.escalations_before {
            record(BaselinePurpose::Escalations, &b.taken_at, &b.reference, None);
        }
        if let Some(baseline) = &self.compilations_before
            && let Some(reference) = &baseline.reference
        {
            record(BaselinePurpose::Compilation, &reference.taken_at, &baseline.reference, None);
        }
        if let Some(b) = &self.contention_before {
            record(BaselinePurpose::Contention, &b.taken_at, &b.reference, None);
        }
        if let Some(b) = &self.evictions_before {
            record(BaselinePurpose::Evictions, &b.taken_at, &b.reference, b.measurement.clone());
        }
        if let Some(b) = &self.sizes_before {
            record(BaselinePurpose::TableGrowth, &b.taken_at, &b.reference, None);
        }
        for before in self.counters().filter_map(|c| c.before.as_ref()) {
            record(BaselinePurpose::Operations, &before.at, &before.reference, None);
        }
        if let Some(before) = crate::engines::native_spec_for_id(&engine).snapshot_baseline_reference(self) {
            record(BaselinePurpose::Operations, &before.at, &before.reference, None);
        }
        references
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct AnalysisProvenance {
    pub analyzer: ComponentVersion,
    pub pipeline: PipelineProvenance,
    pub extensions: Vec<AnalysisExtension>,
    pub origin: AnalysisOrigin,
    pub collection: Option<CollectionProvenance>,
    pub previous_analyzer: Option<ComponentVersion>,
    pub baselines: Vec<BaselineReference>,
}

/// Replay inputs are distinct from the prepared snapshot used by views. A collection is retained only when the
/// caller actually supplied the provider's picture before history enrichment; an ordinary snapshot isn't one.
/// When the collected snapshot is identical to `input`, serialization writes `"same-as-input"` instead of duplicating
/// the full snapshot payload on disk, and deserialization restores `Some(input.clone())`.
#[cfg(feature = "telemetry")]
#[derive(Clone, Debug, crate::EngineOwners)]
pub struct ReportEvidence {
    pub input: Box<Snapshot>,
    pub collected: Option<Box<Snapshot>>,
    pub recorded_changes: Vec<ChangeEvent>,
}

#[cfg(feature = "telemetry")]
const SAME_AS_INPUT: &str = "same-as-input";

#[cfg(feature = "telemetry")]
impl Serialize for ReportEvidence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("ReportEvidence", 3)?;
        state.serialize_field("input", &self.input)?;
        match &self.collected {
            None => state.serialize_field("collected", &None::<&Snapshot>)?,
            Some(collected) => {
                let same = serde_json::to_value(&self.input)
                    .ok()
                    .zip(serde_json::to_value(collected).ok())
                    .is_some_and(|(a, b)| a == b);
                if same {
                    state.serialize_field("collected", SAME_AS_INPUT)?;
                } else {
                    state.serialize_field("collected", collected)?;
                }
            }
        }
        state.serialize_field("recorded_changes", &self.recorded_changes)?;
        state.end()
    }
}

#[cfg(feature = "telemetry")]
impl<'de> Deserialize<'de> for ReportEvidence {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum CollectedWire {
            Same(String),
            Snapshot(Box<Snapshot>),
        }
        #[derive(Deserialize)]
        struct Wire {
            input: Box<Snapshot>,
            collected: Option<CollectedWire>,
            recorded_changes: Vec<ChangeEvent>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let collected = match wire.collected {
            None => None,
            Some(CollectedWire::Same(tag)) if tag == SAME_AS_INPUT => Some(wire.input.clone()),
            Some(CollectedWire::Same(other)) => {
                return Err(serde::de::Error::custom(format!("unexpected collected reference: {other}")));
            }
            Some(CollectedWire::Snapshot(snapshot)) => Some(snapshot),
        };
        Ok(ReportEvidence { input: wire.input, collected, recorded_changes: wire.recorded_changes })
    }
}
