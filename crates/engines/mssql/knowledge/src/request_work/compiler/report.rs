//! Explanations reference raw compiler facts once. A waiting request is affected, never a named memory holder.
use std::cmp::Reverse;

use culprit_check_kit::sections::memory_source_limitation;
use culprit_model::i18n::ReportText;
use culprit_model::message;
use culprit_model::{ActivityKey, Error, Result, SourceOutcome, format, locate_error, t};

use super::{CompilerGatewayFacts, CompilerWaiterObservation, focus::CompilerEvidence, snapshot::valid_rows};
use crate::{operations::compiler_receipts::CompilerInput, request_work::participant::RequestObservation};
use culprit_model::derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext,
    activity::{ActivityLock, CodeContent, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{explanation::IncidentExplanation, participants::DerivedParticipant},
};

pub use culprit_mssql_portable::reports::admission::{
    CompilerAdmissionReport, CompilerGatewayExplanation, CompilerWaiterExplanation,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.compiler_admission.title"));

/// Scan snapshots, retained sources and incident replay borrow the same native rows.
/// Explicitly bind even an empty outcome to the gateway read that supplied it.
pub fn from_observations<'a, Row: CompilerEvidence + 'a>(
    source: &str,
    context: Option<&NativeReadContext>,
    observations: impl ExactSizeIterator<Item = &'a Row> + Clone,
    coverage: Option<&SourceOutcome>,
) -> Result<CompilerAdmissionReport> {
    if !valid_rows(source, context, observations.clone())
        || coverage.is_some_and(|outcome| outcome.source != source)
        || !culprit_model::coverage::consistent_source(
            coverage,
            observations.clone().map(|row| row.sample_identity().source.as_str()),
        )
    {
        return Err(locate_error!(invalid()));
    }
    let mut rows = Vec::with_capacity(observations.len());
    for row in observations {
        let key = row.sample_identity().key;
        let admitted = match row.compiler_sample() {
            Some(CompilerInput::Waiter(waiter)) => CompilerAdmissionRow::Waiter {
                key,
                activity: waiter.request.key(),
                waited_ms: waiter.request.waited_ms(),
                whole_batch: waiter
                    .request
                    .code()
                    .is_some_and(|code| matches!(code.content, CodeContent::Batch { .. })),
            },
            Some(CompilerInput::Gateway(_)) => {
                CompilerAdmissionRow::Gateway { key, facts: row.compiler_gateway_facts()? }
            }
            None => return Err(locate_error!(invalid())),
        };
        rows.push(admitted);
    }
    explain_rows(&rows, context.is_some_and(NativeReadContext::has_qualified_local_owner), coverage)
}

/// Gateways describe shared limits. Only the exact affected waiter can supply an incident.
pub fn incident<N: NativeSessionDetails, L: ActivityLock>(
    report: CompilerAdmissionReport,
    key: &str,
    waiter: Option<&CompilerWaiterObservation<RequestPoint<N, L>>>,
    receipt: &DiagnosticEvidenceRef,
) -> Result<IncidentExplanation> {
    let mut answer = report
        .waiters
        .iter()
        .find(|entry| entry.observation_key == key)
        .map(|entry| {
            IncidentExplanation::words(
                DerivedClaimKind::Observed,
                &entry.explanation,
                &entry.investigation,
                &entry.verify,
            )
        })
        .unwrap_or_default();
    answer.add_limits(report.limitations);
    if let Some(waiter) = waiter {
        let (role, at) = ([Role::Affected], &waiter.observed_at);
        answer.participants.add(DerivedParticipant::from_activity(&waiter.request, role, at, None, receipt.clone()))?;
    }
    Ok(answer)
}

pub fn explain_recorded_point<'a, N: NativeSessionDetails + 'a, L: ActivityLock + 'a, Row>(
    point: &'a Row,
    context: &NativeReadContext,
    observations: &[&'a Row],
    outcome: &SourceOutcome,
    receipt: &DiagnosticEvidenceRef,
    code_note: impl FnOnce(&culprit_model::request_code::RequestCode) -> culprit_model::i18n::Message,
) -> Result<IncidentExplanation>
where
    Row: CompilerEvidence<Request = RequestPoint<N, L>> + 'a,
{
    use culprit_protocol::StatementPayload as _;
    let sample = point.sample_identity();
    let report = from_observations(sample.source.as_str(), Some(context), observations.iter().copied(), Some(outcome))?;
    let waiter = match point.compiler_sample() {
        Some(CompilerInput::Waiter(waiter)) => Some(waiter),
        Some(CompilerInput::Gateway(_)) | None => None,
    };
    let mut explanation = incident(report, sample.key, waiter, receipt)?;
    if let Some(waiter) = waiter.filter(|waiter| waiter.request.recorded_text().1.is_available())
        && let Some(code) = &waiter.request.code
    {
        explanation.claim(DerivedClaimKind::Observed, code_note(code));
    }
    Ok(explanation)
}

enum CompilerAdmissionRow<'a> {
    Waiter { key: &'a str, activity: &'a ActivityKey, waited_ms: Option<u64>, whole_batch: bool },
    Gateway { key: &'a str, facts: CompilerGatewayFacts<'a> },
}

impl CompilerAdmissionRow<'_> {
    /// First who has waited longest. Of the gateways, first the one at which most compilers wait, then the fullest one.
    fn urgency(&self) -> Reverse<(Option<u64>, Option<u64>)> {
        Reverse(match self {
            Self::Waiter { waited_ms, .. } => (*waited_ms, None),
            Self::Gateway { facts, .. } => {
                let per_million = facts.active_compilers.saturating_mul(1_000_000);
                (Some(facts.waiting_compilers), per_million.checked_div(facts.maximum_compilers))
            }
        })
    }
}

fn invalid() -> Error {
    Error::invalid(t!("view.compiler_admission.invalid"))
}

fn explain_rows(
    rows: &[CompilerAdmissionRow<'_>],
    has_qualified_local_owner: bool,
    source: Option<&SourceOutcome>,
) -> Result<CompilerAdmissionReport> {
    let mut waiters = Vec::new();
    let mut gateways = Vec::new();
    let mut worst_first: Vec<_> = rows.iter().collect();
    worst_first.sort_by_key(|row| row.urgency());
    for row in worst_first {
        match row {
            CompilerAdmissionRow::Waiter { key, activity, whole_batch, .. } => {
                waiters.push(CompilerWaiterExplanation {
                    observation_key: (*key).to_owned(),
                    activity: (*activity).clone(),
                    title: t!(
                        "view.compiler_admission.waiter.title",
                        request = &activity.request.as_ref().ok_or_else(|| locate_error!(invalid()))?.id
                    ),
                    explanation: ReportText::from(message!("view.compiler_admission.waiter.explanation")),
                    investigation: ReportText::from(if *whole_batch {
                        message!("view.compiler_admission.waiter.investigate_batch")
                    } else {
                        message!("view.compiler_admission.waiter.investigate")
                    }),
                    verify: ReportText::from(message!("view.compiler_admission.waiter.verify")),
                })
            }
            CompilerAdmissionRow::Gateway { key, facts } => {
                let mut explanation = vec![t!(
                    "view.compiler_admission.gateway.counts",
                    active = format::digits(facts.active_compilers.to_string()),
                    maximum = format::digits(facts.maximum_compilers.to_string()),
                    waiting = format::digits(facts.waiting_compilers.to_string())
                )];
                explanation.push(if facts.required {
                    t!("view.compiler_admission.gateway.required")
                } else {
                    t!("view.compiler_admission.gateway.bypassed")
                });
                gateways.push(CompilerGatewayExplanation {
                    observation_key: (*key).to_owned(),
                    identity: facts.identity.clone(),
                    title: t!(
                        "view.compiler_admission.gateway.title",
                        gate = &facts.identity.id,
                        pool = facts.resource_pool_id
                    ),
                    explanation: explanation.join(" "),
                });
            }
        }
    }
    let mut limitations = vec![
        ReportText::from(message!("view.compiler_admission.limit.ownership")),
        ReportText::from(message!("view.compiler_admission.limit.memory")),
        ReportText::from(message!("view.compiler_admission.limit.clock")),
        ReportText::from(message!("view.compiler_admission.limit.history")),
    ];
    if !has_qualified_local_owner {
        limitations.push(ReportText::from(message!("view.compiler_admission.limit.context")));
    }
    limitations.extend(memory_source_limitation(source));
    Ok(CompilerAdmissionReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        title: REPORT_TITLE.display(),
        summary: if rows.is_empty() {
            t!("view.compiler_admission.summary.empty")
        } else if waiters.is_empty() {
            t!("view.compiler_admission.summary.gateways")
        } else {
            t!("view.compiler_admission.summary.waiter")
        },
        limitations,
        waiters,
        gateways,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;
    use culprit_model::NativeIdentity;

    /// A read that found nothing has no row that could say where it came from.
    enum NoRow {}

    impl crate::facts::snapshot::SnapshotSample for NoRow {
        type NativeFact = ();
        fn native_fact(&self) -> Option<&()> {
            match *self {}
        }
        fn sample_identity(&self) -> culprit_protocol::ObservedSample<'_> {
            match *self {}
        }
        fn is_valid(&self) -> bool {
            match *self {}
        }
    }

    impl CompilerEvidence for NoRow {
        type Request = crate::activity::MssqlActivityPoint;
        fn compiler_sample(&self) -> Option<CompilerInput<'_, Self::Request>> {
            match *self {}
        }
    }

    #[test]
    fn an_empty_read_is_explained_only_by_the_outcome_of_its_own_source() {
        use culprit_model::{SourceId, SourceState};
        let own = crate::read_sources::query_store::COMPILATION_GATEWAYS.id;
        let explained = |source: &str, outcome: Option<&str>| {
            let outcome = outcome.map(|source| SourceOutcome {
                source: SourceId::parse(source).unwrap(),
                state: SourceState::Empty,
                reason: None,
            });
            from_observations::<NoRow>(source, None, [].iter(), outcome.as_ref()).is_ok()
        };
        assert!(explained(own, None) && explained(own, Some(own)));
        assert!(!explained(own, Some("another-source")));
        assert!(!explained("another-source", Some("another-source")));
    }

    #[test]
    fn renders_empty_gateway_and_waiter_summaries_with_context_limitation() {
        let empty = explain_rows(&[], false, None).unwrap();
        assert_eq!(empty.summary, t!("view.compiler_admission.summary.empty"));
        assert!(empty.limitations.iter().any(|text| text == &t!("view.compiler_admission.limit.context")));

        let identity = NativeIdentity::new("Big Gateway");
        let gateway_facts = CompilerGatewayFacts {
            identity: &identity,
            resource_pool_id: "2",
            maximum_compilers: 4,
            active_compilers: 3,
            waiting_compilers: 1,
            threshold_bytes: None,
            threshold_factor: 8,
            required: false,
        };
        let gateways_only =
            explain_rows(&[CompilerAdmissionRow::Gateway { key: "k1", facts: gateway_facts }], true, None).unwrap();
        assert_eq!(gateways_only.summary, t!("view.compiler_admission.summary.gateways"));
        assert!(!gateways_only.limitations.iter().any(|text| text == &t!("view.compiler_admission.limit.context")));
        assert!(gateways_only.gateways[0].explanation.contains(&t!("view.compiler_admission.gateway.bypassed")));

        let waiter_key = ActivityKey {
            session: NativeActivityIdentity { id: "51".into(), generation: "2026-01-01T00:00:00Z".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "2026-01-01T00:00:01Z".into() }),
            transaction: None,
        };
        let waiter = |whole_batch| CompilerAdmissionRow::Waiter {
            key: "k2",
            activity: &waiter_key,
            waited_ms: None,
            whole_batch,
        };
        let with_waiter = explain_rows(&[waiter(false)], true, None).unwrap();
        assert_eq!(with_waiter.summary, t!("view.compiler_admission.summary.waiter"));
        assert_eq!(with_waiter.waiters.len(), 1);
        assert_eq!(with_waiter.waiters[0].investigation, t!("view.compiler_admission.waiter.investigate"));
        let batch = explain_rows(&[waiter(true)], true, None).unwrap();
        assert_eq!(batch.waiters[0].investigation, t!("view.compiler_admission.waiter.investigate_batch"));
    }

    #[test]
    fn of_hundreds_the_longest_wait_the_longest_queue_and_the_fullest_gateway_come_first() {
        let identity = NativeIdentity::new("Small Gateway");
        let keys: Vec<_> = (0..300).map(|row| row.to_string()).collect();
        let gateways = keys.iter().enumerate().map(|(row, key)| {
            let (maximum_compilers, active_compilers, waiting_compilers) = match row {
                100 => (100, 60, 0),
                200 => (4, 3, 0),
                250 => (100, 100, 2),
                299 => (4, 4, 7),
                _ => (4, 0, 0),
            };
            let facts = CompilerGatewayFacts {
                identity: &identity,
                resource_pool_id: "2",
                maximum_compilers,
                active_compilers,
                waiting_compilers,
                threshold_bytes: None,
                threshold_factor: 8,
                required: true,
            };
            CompilerAdmissionRow::Gateway { key, facts }
        });
        let activity = ActivityKey {
            session: NativeActivityIdentity { id: "51".into(), generation: "2026-01-01T00:00:00Z".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "2026-01-01T00:00:01Z".into() }),
            transaction: None,
        };
        let waiter =
            |key, waited_ms| CompilerAdmissionRow::Waiter { key, activity: &activity, waited_ms, whole_batch: false };
        let waiters = [waiter("unknown", None), waiter("short", Some(3)), waiter("long", Some(9_000))];
        let report = explain_rows(&gateways.chain(waiters).collect::<Vec<_>>(), true, None).unwrap();
        let first: Vec<_> = report.gateways.iter().take(6).map(|gateway| gateway.observation_key.as_str()).collect();
        assert_eq!(first, ["299", "250", "200", "100", "0", "1"]);
        let waiters: Vec<_> = report.waiters.iter().map(|waiter| waiter.observation_key.as_str()).collect();
        assert_eq!(waiters, ["long", "short", "unknown"]);
        assert_eq!(report.gateways.len(), 300, "the report keeps all of them");
    }
}
