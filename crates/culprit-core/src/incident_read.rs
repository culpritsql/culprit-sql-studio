//! Bounded incident discovery is an authenticated historical read, never current native action authority.
pub use culprit_protocol::{IncidentEvidenceAvailability, IncidentReadGap};

use crate::{
    DerivedCatalogProvenance, DerivedDiagnosisDescription, DerivedIncident, DiagnosticAncestryRole,
    IncidentHistoryReport,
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
