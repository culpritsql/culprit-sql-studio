//! SQL Server retained cached-plan limitation wording.
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{i18n::Message, message};

/// Which cached-plan definition payload was unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CachedPlanPayloadKind {
    Statement,
    EstimatedPlan,
    RetainedPlan,
}

/// Localized explanation for one unavailable cached-plan definition payload.
pub fn payload_unavailable_explanation(payload: CachedPlanPayloadKind, reason: PayloadUnavailable) -> Message {
    let payload_label = match payload {
        CachedPlanPayloadKind::Statement => message!("engine.cached_plans.payload.statement"),
        CachedPlanPayloadKind::EstimatedPlan => message!("engine.cached_plans.payload.estimated"),
        CachedPlanPayloadKind::RetainedPlan => message!("engine.cached_plans.payload.retained"),
    };
    message!("engine.cached_plans.limit.payload", payload = payload_label, reason = payload_reason(reason))
}

/// Localized reason string for a [`PayloadUnavailable`] code on a retained SQL Server cached plan.
pub fn payload_reason(reason: PayloadUnavailable) -> Message {
    match reason {
        PayloadUnavailable::Missing => message!("engine.cached_plans.reason.missing"),
        PayloadUnavailable::Restricted => message!("engine.cached_plans.reason.restricted"),
        PayloadUnavailable::Encrypted => message!("engine.cached_plans.reason.encrypted"),
        PayloadUnavailable::Oversized => message!("engine.cached_plans.reason.oversized"),
        PayloadUnavailable::RedactionFailed => message!("engine.cached_plans.reason.redaction"),
        PayloadUnavailable::NotCollected => message!("engine.cached_plans.reason.not_collected"),
        PayloadUnavailable::SourceUnavailable => message!("engine.cached_plans.reason.source"),
    }
}
