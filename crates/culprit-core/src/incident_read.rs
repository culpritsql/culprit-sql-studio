//! Bounded incident discovery is an authenticated historical read, never current native action authority.

use crate::DerivedIncident;
use culprit_model::derived_diagnosis::DerivedCatalogProvenance;
use culprit_protocol::{
    DiagnosticAncestryRole, derived_diagnosis::DerivedDiagnosisDescription,
    reports::incident_history_report::IncidentHistoryReport,
};
pub type IncidentAnalysisContext = culprit_protocol::IncidentAnalysisContext<DerivedDiagnosisDescription>;
pub type IncidentEvidenceRelationship =
    culprit_protocol::IncidentEvidenceRelationship<DiagnosticAncestryRole, DerivedCatalogProvenance>;
pub type IncidentReadReport = culprit_protocol::IncidentReadReport<
    DerivedIncident,
    DerivedDiagnosisDescription,
    IncidentHistoryReport,
    DiagnosticAncestryRole,
    DerivedCatalogProvenance,
>;
pub type WarehouseIncidentView = culprit_protocol::WarehouseIncidentView<DerivedIncident>;
