//! Explanations reference raw compiler facts once. A waiting request is affected, never a named memory holder.
use culprit_check_kit::sections::memory_source_limitation;
use culprit_model::i18n::ReportText;
use culprit_model::message;
use culprit_model::{ActivityKey, Error, NativeIdentity, Result, SourceOutcome, SourceState, format, locate_error, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::CompilerGatewayFacts;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilerAdmissionReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<ReportText>,
    pub waiters: Vec<CompilerWaiterExplanation>,
    pub gateways: Vec<CompilerGatewayExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilerWaiterExplanation {
    pub observation_key: String,
    pub activity: ActivityKey,
    pub title: String,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilerGatewayExplanation {
    pub observation_key: String,
    pub identity: NativeIdentity,
    pub title: String,
    pub explanation: String,
}

pub enum CompilerAdmissionRow<'a> {
    Waiter { key: &'a str, activity: &'a ActivityKey },
    Gateway { key: &'a str, facts: CompilerGatewayFacts<'a> },
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.compiler_admission.invalid"))
}

pub fn explain_rows(
    rows: &[CompilerAdmissionRow<'_>],
    has_qualified_local_owner: bool,
    source: Option<&SourceOutcome>,
) -> Result<CompilerAdmissionReport> {
    let mut waiters = Vec::new();
    let mut gateways = Vec::new();
    for row in rows {
        match row {
            CompilerAdmissionRow::Waiter { key, activity } => waiters.push(CompilerWaiterExplanation {
                observation_key: (*key).to_owned(),
                activity: (*activity).clone(),
                title: t!(
                    "view.compiler_admission.waiter.title",
                    request = &activity.request.as_ref().ok_or_else(|| locate_error!(invalid()))?.id
                ),
                explanation: ReportText::from(message!("view.compiler_admission.waiter.explanation")),
                investigation: ReportText::from(message!("view.compiler_admission.waiter.investigate")),
                verify: ReportText::from(message!("view.compiler_admission.waiter.verify")),
            }),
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
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: t!("view.compiler_admission.title"),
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
        let with_waiter =
            explain_rows(&[CompilerAdmissionRow::Waiter { key: "k2", activity: &waiter_key }], true, None).unwrap();
        assert_eq!(with_waiter.summary, t!("view.compiler_admission.summary.waiter"));
        assert_eq!(with_waiter.waiters.len(), 1);
    }
}
