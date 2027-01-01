//! Pure qualification contract types and in-memory approval lease fencing.

use super::{CaptureRoute, CompletedQualificationOriginal, problem};
use crate::collector::capture::SourceFactory;
use culprit_core::{RecipeQualificationSummary, telemetry::*};
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::{CaptureIdentity, error_detail::OutboxProblem, plan::digest, valid_digest};
use culprit_protocol::RecipeQualificationGap;
use culprit_protocol::RecipeQualificationState;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio_util::sync::CancellationToken;

/// Bounded journal metadata copied by the existing exclusive owner. Original artifact bytes are read separately.
pub struct QualificationBindingsRead {
    pub bindings: Vec<IssuedQualification>,
    pub bytes_read: u64,
}

/// Safe display plus the live issuance capability from the same canonical verification/commit owner.
/// Only restart restoration needs to read those original artifacts again.
#[derive(Debug)]
pub struct NativeQualificationOutcome {
    pub summary: RecipeQualificationSummary,
    pub issued: Option<IssuedQualification>,
}

/// Trusted executable source policy, explicitly selected by the host's provider registration.
/// Implementing this interface is a trust decision, like replacing the provider factory. Serialized data cannot.
/// The source factory must observe native work through the same reader that performs the recipe.
pub trait NativeQualificationSource: Send + Sync {
    fn source_factory<'a>(
        &'a self,
        capture: &'a CaptureIdentity,
        logs: std::sync::Arc<dyn culprit_protocol::followed_log::LogPositions>,
    ) -> Box<dyn SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> + 'a>;
    /// The queue has to know whose read this was if nobody can confirm its end.
    fn capture_route(&self) -> CaptureRoute<'_>;
    fn assess(&self, evidence: NativeQualificationEvidence<'_>) -> Result<NativeQualificationDecision>;
}

/// Borrowed originals authenticated by this Outbox owner, never constructed from caller-supplied JSON.
pub struct NativeQualificationEvidence<'a> {
    pub manifest: &'a CollectionManifest,
    pub captured: &'a CompletedQualificationOriginal,
}

pub use culprit_core::RecipeQualificationAssessment as NativeQualificationDecision;

pub struct NativeQualificationRequest<'a> {
    pub connection: &'a str,
    /// Saved source route only, before adding this connection's installed approval-set revision.
    pub route_revision: &'a str,
    pub recipe: &'a RecipeDescriptor,
    pub request: CollectionRequest,
    pub cancellation: &'a CancellationToken,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QualificationBinding {
    pub(crate) connection: String,
    pub(crate) route_revision: String,
    pub(crate) receipt: RecipeCostReceipt,
    pub(crate) active: bool,
    pub(crate) collection: TelemetryCollection,
    pub(crate) revision: u64,
}

impl QualificationBinding {
    pub(crate) fn id(&self) -> Result<String> {
        if self.connection.is_empty()
            || self.connection.len() > 512
            || !valid_digest(&self.route_revision)
            || self.revision == 0
            || !self.receipt.is_valid()
        {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        serde_json::to_vec(&(
            "local-native-qualification-v2",
            &self.connection,
            &self.route_revision,
            self.receipt.proof()?,
            self.collection,
            self.revision,
        ))
        .map(|bytes| digest(&bytes))
        .map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
    }
}

/// A trusted local issuance association; the consumer must authenticate its original artifact before use.
/// It deliberately has no Deserialize/Serialize implementation or public data constructor.
#[derive(Clone, Debug)]
pub struct IssuedQualification {
    binding: QualificationBinding,
    live: Arc<AtomicBool>,
}

impl IssuedQualification {
    pub fn is_active(&self) -> bool {
        self.binding.active && self.live.load(Ordering::Acquire)
    }
    pub fn summary(&self) -> Result<RecipeQualificationSummary> {
        let (state, gaps) = if !self.binding.active {
            (RecipeQualificationState::Revoked, vec![])
        } else if self.is_active() {
            (RecipeQualificationState::Installed, vec![])
        } else {
            (RecipeQualificationState::Refused, vec![RecipeQualificationGap::ApprovalRetired])
        };
        Ok(RecipeQualificationSummary {
            recipe_id: self.binding.receipt.recipe_id.clone(),
            recipe_version: self.binding.receipt.recipe_version,
            state,
            approval_id: Some(self.id()?),
            capture: Some(self.binding.receipt.evidence.capture.clone()),
            source_queries: None,
            read_work: None,
            gaps,
        })
    }
    pub fn connection(&self) -> &str {
        &self.binding.connection
    }
    pub fn route_revision(&self) -> &str {
        &self.binding.route_revision
    }
    pub fn receipt(&self) -> &RecipeCostReceipt {
        &self.binding.receipt
    }
    pub fn collection(&self) -> TelemetryCollection {
        self.binding.collection
    }
    pub fn revision(&self) -> u64 {
        self.binding.revision
    }
    pub fn id(&self) -> Result<String> {
        self.binding.id()
    }
}

/// The existing Files owner fences every borrowed approval before it releases the exclusive Outbox lock.
/// This state is never serialized: restart must authenticate the journal association and original artifact again.
#[derive(Default)]
pub(crate) struct QualificationLeases(BTreeMap<String, Weak<AtomicBool>>);

impl QualificationLeases {
    pub(crate) fn issue(&mut self, binding: QualificationBinding) -> Result<IssuedQualification> {
        let id = binding.id()?;
        self.0.retain(|_, token| token.strong_count() > 0);
        let live = self
            .0
            .get(&id)
            .and_then(Weak::upgrade)
            .filter(|live| live.load(Ordering::Acquire))
            .unwrap_or_else(|| Arc::new(AtomicBool::new(binding.active)));
        self.0.insert(id, Arc::downgrade(&live));
        Ok(IssuedQualification { binding, live })
    }
    pub(crate) fn retire(&mut self, id: &str) {
        if let Some(live) = self.0.remove(id).and_then(|token| token.upgrade()) {
            live.store(false, Ordering::Release);
        }
    }
}

impl Drop for QualificationLeases {
    fn drop(&mut self) {
        for live in self.0.values().filter_map(Weak::upgrade) {
            live.store(false, Ordering::Release);
        }
    }
}
