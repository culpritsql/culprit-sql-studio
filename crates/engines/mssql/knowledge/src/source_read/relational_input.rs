//! A cache-selection answer preserves the distinction between an observed input, an empty observation and a replaced incarnation.
use super::MssqlQuestion;
use super::current_work::{admits_relational_input, valid_work_receipt};
use super::prerequisite::MssqlPrerequisite;
use crate::{
    plan_cache::{
        definitions::{MssqlRelationalInputProof, MssqlRetainedPlanDefinition},
        runtime::CachedStatementContext,
    },
    plan_capture::cache::RETAINED_PLANS_SOURCE,
};
use culprit_model::{ObservationBounds, Result, error_detail::CollectionStop, locate_error};
use culprit_protocol::source_read::SnapshotReceipts;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, TelemetryStream,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum RelationalInputGap {
    AffectedExecutionPlan,
    RuntimeParameterValues,
    RuntimeInputCardinality,
    ComparableExecutionWork,
    BlockingAndGrantDemand,
    StatisticsAndForcingContext,
}
impl RelationalInputGap {
    pub const ALL: &'static [Self] = &[
        Self::AffectedExecutionPlan,
        Self::RuntimeParameterValues,
        Self::RuntimeInputCardinality,
        Self::ComparableExecutionWork,
        Self::BlockingAndGrantDemand,
        Self::StatisticsAndForcingContext,
    ];
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum RelationalInputSelection {
    Observed {
        observation: Box<DiagnosticEvidenceRef>,
        /// Positive native classifications, independently bound to the retained body and module declaration.
        input_proof: Option<Box<MssqlRelationalInputProof>>,
        retained_plan_available: bool,
    },
    NotObserved,
    IncarnationChanged,
}

impl RelationalInputSelection {
    /// A replaced plan still produced a native definition, even when its original
    /// cached inputs cannot be used. Only a genuinely empty response has none.
    pub fn expects_definition(&self) -> bool {
        match self {
            Self::Observed { .. } | Self::IncarnationChanged => true,
            Self::NotObserved => false,
        }
    }

    /// A reused locator may identify a new cache entry. Only the exact incarnation and query hash
    /// retain a proof about this request's selected plan.
    pub fn from_retained(
        current: &CachedStatementContext,
        receipt: &DiagnosticEvidenceRef,
        retained: &MssqlRetainedPlanDefinition,
    ) -> Result<Self> {
        let key = retained_plan_key(receipt).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        if !retained.context.matches_locator(current) || !retained.context.identity.row_name()?.is_key(key) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        if !retained.context.identity.same_statement(&current.identity)
            || retained.context.query_hash != current.query_hash
        {
            return Ok(Self::IncarnationChanged);
        }
        Ok(Self::Observed {
            observation: Box::new(receipt.clone()),
            input_proof: retained.relational_input_proof.clone().map(Box::new),
            retained_plan_available: retained.batch_plan.payload.is_available(),
        })
    }
}

fn retained_plan_key(receipt: &DiagnosticEvidenceRef) -> Option<&str> {
    match &receipt.native_key {
        NativeRecordIdentity::ObjectDefinition { source, key }
            if source == RETAINED_PLANS_SOURCE && receipt.row_ordinal == 0 && receipt.is_valid() =>
        {
            Some(key)
        }
        _ => None,
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RelationalInputAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub work: DiagnosticEvidenceRef,
    pub current_cache: CachedStatementContext,
    pub cache_observed_from: String,
    pub cache_observed_until: String,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: culprit_model::coverage::SourceState,
    pub selection: RelationalInputSelection,
    /// These concern the affected original execution, even when another retained execution has measurements.
    pub unresolved: Vec<RelationalInputGap>,
}
impl RelationalInputAnswer {
    pub fn from_retained<Row>(
        read: SnapshotReceipts,
        prerequisite: &MssqlPrerequisite<Row>,
        plan: Option<(&DiagnosticEvidenceRef, &MssqlRetainedPlanDefinition)>,
    ) -> Result<Self> {
        let MssqlPrerequisite::ObservedCurrentRequestPlan { observation, context, observed_from, observed_until } =
            prerequisite
        else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        let selection = match plan {
            Some((receipt, retained)) if receipt.belongs_to(&read.result) => {
                RelationalInputSelection::from_retained(context, receipt, retained)?
            }
            None => RelationalInputSelection::NotObserved,
            _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        };
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            work: observation.as_ref().clone(),
            current_cache: context.as_ref().clone(),
            cache_observed_from: observed_from.clone(),
            cache_observed_until: observed_until.clone(),
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            selection,
            unresolved: RelationalInputGap::ALL.to_vec(),
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn matches_prerequisite<Row>(&self, prerequisite: &MssqlPrerequisite<Row>) -> bool {
        matches!(prerequisite, MssqlPrerequisite::ObservedCurrentRequestPlan {
            observation, context, observed_from, observed_until,
        } if observation.as_ref() == &self.work && context.as_ref() == &self.current_cache
            && observed_from == &self.cache_observed_from && observed_until == &self.cache_observed_until)
    }

    pub fn is_valid(&self) -> bool {
        let authority = super::authority(MssqlQuestion::RelationalInputContext);
        self.result.follows_local_read(crate::ID, authority, &self.basis, &self.basis_context, &self.result_context)
            && self.basis.stream == TelemetryStream::ActivityObservations
            && valid_work_receipt(&self.work)
            && self.work.capture != self.basis.capture
            && self.result.is_source_result_for(&self.work)
            && admits_relational_input(&self.current_cache, &self.cache_observed_from, &self.cache_observed_until)
            && ObservationBounds::new(&self.basis_context.observed_until, &self.cache_observed_from).is_some()
            && ObservationBounds::new(&self.cache_observed_until, &self.result_context.observed_from).is_some()
            && self.unresolved == RelationalInputGap::ALL
            && match &self.selection {
                RelationalInputSelection::Observed { observation, input_proof, retained_plan_available } => {
                    // The receipt is that of the first row of another read.
                    retained_plan_key(observation).is_some_and(|key| {
                        self.current_cache.identity.row_name_as_the_first().is_ok_and(|first| first.is_key(key))
                    }) && observation.belongs_to(&self.result)
                        && input_proof.as_ref().is_none_or(|proof| proof.is_valid() && *retained_plan_available)
                        && matches!(
                            self.source_state,
                            culprit_model::coverage::SourceState::Collected
                                | culprit_model::coverage::SourceState::Partial
                        )
                }
                RelationalInputSelection::NotObserved => true,
                RelationalInputSelection::IncarnationChanged => {
                    matches!(
                        self.source_state,
                        culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Partial
                    )
                }
            }
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let selected = match &self.selection {
            RelationalInputSelection::Observed { observation, .. } => Some(observation.as_ref()),
            _ => None,
        };
        [&self.basis, &self.work].into_iter().chain(selected)
    }
}
