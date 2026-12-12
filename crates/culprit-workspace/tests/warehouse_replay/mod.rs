use culprit_core::Result;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::warehouse_projection::replay::IncidentRequest;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_read::cancellation::CollectionCancellation;
use culprit_workspace::evidence::{
    EvidenceConfig, EvidenceRecoveryProvider, EvidenceRequest, EvidenceRuntime, EvidenceService, EvidenceStoreConfig,
    EvidenceStoreProvider, NamedWindowQuery,
};
use serde_json::Value;
use std::sync::Arc;

mod adapters;
mod boundary;
mod fleet;
mod query_helpers;
mod resources;
mod roster;
mod telemetry;
