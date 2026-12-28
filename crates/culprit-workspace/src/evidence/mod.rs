//! Source-free workspace composition of the warehouse reader and retained replay.
pub mod capture;
mod sections;
pub use crate::presentation::native::window_artifact_choices;
pub use culprit_core::collected_resource_analysis::CollectedEngineReport;
use culprit_core::evidence::NativeRange;
pub use culprit_core::retained_synthesis::collected_resources::ReportCompanions;
pub use culprit_core::warehouse_projection::{
    BuiltinWarehouseReplies, WarehouseArtifactsTask, WarehouseIncidentTask, WarehouseResourcesTask, WarehouseWindowTask,
};
pub use culprit_evidence::reader_contract::{
    FleetReadFailure, IncidentTime, WarehouseFleetReader, WarehouseFleetTask, WarehouseIncidentReader,
};
pub use culprit_warehouse::replay::{
    EvidenceReadPermit, EvidenceRequest, IncidentRequest, NamedWindowQuery, ReadFence, WindowArtifactChoice,
};
pub(crate) use sections::archived_report;
pub use sections::{archive_analyses, archive_analysis_named};

pub type BuiltinWarehouseReplay = culprit_warehouse::replay::ArchiveReplay<NativeRange>;
pub type EvidenceService = culprit_warehouse::replay::EvidenceService<NativeRange>;
pub type EvidenceSession<'a> = culprit_warehouse::replay::EvidenceSession<'a, NativeRange>;
pub type EvidenceMetadataLookup = culprit_warehouse::replay::EvidenceMetadataLookup<NativeRange>;
pub use culprit_warehouse::evidence::{
    Analysis, ArchivedReport, EvidenceConfig, EvidenceRecoveryProvider, EvidenceStoreConfig, EvidenceStoreProvider,
    recovery, stores,
};

pub use culprit_warehouse::evidence::{CompanionBinding, RetainedBaseline, RetainedDefinition};

pub type EvidenceRuntime = culprit_warehouse::evidence::EvidenceRuntime<BuiltinWarehouseReplay>;

pub fn builtin_runtime(roster: std::sync::Arc<culprit_model::Roster>) -> EvidenceRuntime {
    EvidenceRuntime::new(
        roster,
        BuiltinWarehouseReplay::default(),
        builtin_store_registry(),
        builtin_recovery_registry(),
    )
    .with_credential_providers(crate::credentials::profile_registry())
}

pub use culprit_store_registry::{builtin_recovery_registry, builtin_store_registry};

#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use culprit_evidence::analytical::evidence::{EvidenceFamily, EvidenceReadBudget};
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use std::sync::Arc;
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use tokio_util::sync::CancellationToken;

#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
mod tests;
