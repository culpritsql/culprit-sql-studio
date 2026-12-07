//! SQL Server retained cached-plan limitation wording.
use culprit_model::{plan::PayloadUnavailable, t};

/// Which cached-plan definition payload was unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CachedPlanPayloadKind {
    Statement,
    EstimatedPlan,
    RetainedPlan,
}

/// Localized explanation for one unavailable cached-plan definition payload.
pub fn payload_unavailable_explanation(payload: CachedPlanPayloadKind, reason: PayloadUnavailable) -> String {
    let payload_label = match payload {
        CachedPlanPayloadKind::Statement => t!("engine.cached_plans.payload.statement"),
        CachedPlanPayloadKind::EstimatedPlan => t!("engine.cached_plans.payload.estimated"),
        CachedPlanPayloadKind::RetainedPlan => t!("engine.cached_plans.payload.retained"),
    };
    t!("engine.cached_plans.limit.payload", payload = payload_label, reason = payload_reason(reason))
}

/// Localized reason string for a [`PayloadUnavailable`] code on a retained SQL Server cached plan.
pub fn payload_reason(reason: PayloadUnavailable) -> String {
    match reason {
        PayloadUnavailable::Missing => t!("engine.cached_plans.reason.missing"),
        PayloadUnavailable::Restricted => t!("engine.cached_plans.reason.restricted"),
        PayloadUnavailable::Encrypted => t!("engine.cached_plans.reason.encrypted"),
        PayloadUnavailable::Oversized => t!("engine.cached_plans.reason.oversized"),
        PayloadUnavailable::RedactionFailed => t!("engine.cached_plans.reason.redaction"),
        PayloadUnavailable::NotCollected => t!("engine.cached_plans.reason.not_collected"),
        PayloadUnavailable::SourceUnavailable => t!("engine.cached_plans.reason.source"),
    }
}
