//! How a plan keeps a capture that can't be used, so that another try of the same analysis says the same about it.
use culprit_evidence::original_projection::references::RefusedOriginal;
use culprit_model::{
    Error, ErrorCode, ErrorDetail,
    error::{ErrorDiagnostic, ReadInterval},
    error_detail::{DeliveryProblem, OutboxProblem},
};
use culprit_protocol::DiagnosticCaptureRef;

/// The text of the error isn't kept, because it can repeat what was read. What the error means is its kind.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeptRefusal {
    pub capture: DiagnosticCaptureRef,
    is_intact: bool,
    machines_at: Option<ReadInterval>,
    code: ErrorCode,
    detail: Option<ErrorDetail>,
    diagnostic: Option<ErrorDiagnostic>,
}

impl From<&RefusedOriginal> for KeptRefusal {
    fn from(RefusedOriginal { capture, why, is_intact, machines_at }: &RefusedOriginal) -> Self {
        let (code, detail, diagnostic) = (why.code, why.detail, why.diagnostic().cloned());
        let (is_intact, machines_at) = (*is_intact, machines_at.clone());
        Self { capture: capture.clone(), is_intact, machines_at, code, detail, diagnostic }
    }
}

impl From<&KeptRefusal> for RefusedOriginal {
    fn from(kept: &KeptRefusal) -> Self {
        let mut why = Error::new(kept.code, String::new());
        if let Some(detail) = kept.detail {
            why = why.with_detail(detail);
        }
        if let Some(diagnostic) = &kept.diagnostic {
            why = why.with_diagnostic(Box::new(diagnostic.clone()));
        }
        let sentence = why.summary_message();
        let (is_intact, machines_at) = (kept.is_intact, kept.machines_at.clone());
        Self { capture: kept.capture.clone(), why: why.with_message(sentence), is_intact, machines_at }
    }
}

/// Nobody could read the content that this reference names. What was in it is unknown, so nothing in it is wrong.
pub(super) fn unreadable(capture: DiagnosticCaptureRef, why: Error) -> RefusedOriginal {
    let why = match why.detail {
        Some(ErrorDetail::Delivery(DeliveryProblem::Integrity | DeliveryProblem::Conflict)) => {
            OutboxProblem::Integrity.error().with_diagnostic_from(&why)
        }
        _ => why,
    };
    RefusedOriginal { capture, why, is_intact: false, machines_at: None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{CaptureIdentity, locate_error};

    #[test]
    fn a_kept_refusal_means_the_same_and_repeats_nothing_that_was_read() {
        let capture = DiagnosticCaptureRef {
            capture: CaptureIdentity { observation_id: "1".repeat(32), revision: None },
            source_scope_id: "a".repeat(64),
            manifest_sha256: "b".repeat(64).into(),
        };
        for (why, is_intact) in [
            (locate_error!(DeliveryProblem::Integrity.error(), "a.rule"), true),
            (locate_error!(DeliveryProblem::UnsupportedSchema.error()), true),
            (Error::internal("PRIVATE-TEXT-OF-A-ROW"), true),
            (OutboxProblem::MissingCapture.error(), false),
            (OutboxProblem::NoRoom.error(), false),
        ] {
            let machines_at = is_intact.then(|| ReadInterval { from: "one".into(), until: "two".into() });
            let refused = RefusedOriginal { capture: capture.clone(), why, is_intact, machines_at };
            let saved = serde_json::to_string(&KeptRefusal::from(&refused)).unwrap();
            assert!(!saved.contains("PRIVATE"), "{saved}");
            let kept: KeptRefusal = serde_json::from_str(&saved).unwrap();
            let again = RefusedOriginal::from(&kept);
            assert_eq!((&again.capture, again.is_intact), (&refused.capture, is_intact));
            assert_eq!(again.machines_at, refused.machines_at);
            assert_eq!((again.why.code, again.why.detail), (refused.why.code, refused.why.detail));
            let rule = culprit_collector::failing::rule_of;
            assert_eq!(rule(&again.why), rule(&refused.why));
        }
    }
}
