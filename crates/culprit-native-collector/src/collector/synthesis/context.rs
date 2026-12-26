//! Explicit selection gaps do not change the EOF proof of available selected originals.

use culprit_protocol::DiagnosticCaptureRef;
use serde::{Deserialize, Serialize};

pub const MAX_SYNTHESIS_CONTEXT_ISSUES: usize = 20;

/// Selection gaps are independent of canonical EOF completion of the available, selected originals.
/// Captures in these private diagnostics never become native authority or user-facing identifiers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "reason", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SynthesisContextIssue {
    MissingLocalOriginal {
        capture: DiagnosticCaptureRef,
    },
    UnavailableOriginal {
        capture: DiagnosticCaptureRef,
    },
    /// It is there, and the captures before it took all the room. Nobody has read it.
    NoRoom {
        capture: DiagnosticCaptureRef,
    },
    ContextLimit,
    UnqualifiedCatalogScope,
    UnknownCatalogClock,
    CatalogNotRetainedAsOf,
    CatalogDropped,
    UnqualifiedPointScope,
    UnknownPointClock,
    PointNotRetainedNearObservation,
    PointOutsideObservationWindow,
    IndependentPointRole,
    AmbiguousPointContext,
}

impl SynthesisContextIssue {
    pub fn derived_issue(&self) -> culprit_model::derived_diagnosis::DerivedContextIssue {
        use culprit_model::derived_diagnosis::DerivedContextIssue;
        match self {
            Self::MissingLocalOriginal { .. } => DerivedContextIssue::MissingOriginal,
            Self::UnavailableOriginal { .. } => DerivedContextIssue::UnavailableOriginal,
            Self::NoRoom { .. } | Self::ContextLimit => DerivedContextIssue::ContextLimit,
            Self::UnqualifiedCatalogScope => DerivedContextIssue::UnqualifiedCatalogScope,
            Self::UnknownCatalogClock => DerivedContextIssue::UnknownCatalogClock,
            Self::CatalogNotRetainedAsOf => DerivedContextIssue::CatalogNotRetainedAsOf,
            Self::CatalogDropped => DerivedContextIssue::CatalogDropped,
            Self::UnqualifiedPointScope => DerivedContextIssue::UnqualifiedPointScope,
            Self::UnknownPointClock => DerivedContextIssue::UnknownPointClock,
            Self::PointNotRetainedNearObservation => DerivedContextIssue::PointNotRetainedNearObservation,
            Self::PointOutsideObservationWindow => DerivedContextIssue::PointOutsideObservationWindow,
            Self::IndependentPointRole => DerivedContextIssue::IndependentPointRole,
            Self::AmbiguousPointContext => DerivedContextIssue::AmbiguousPointContext,
        }
    }
}
