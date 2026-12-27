//! Words render the one native dependency interpreter; no new detector or client/network diagnosis.
use culprit_model::t;
use culprit_model::{
    blocking::{OutputBlockingIssue, OutputBlockingStatus},
    reports::blocking_explanations::BlockingExplanation,
};
use culprit_model::{
    i18n::{Message, ReportText},
    message,
};
use culprit_protocol::{
    blocking::output::{OutputBlockingDependency, OutputBlockingEvidence},
    reports::blocking::OutputBlockingReport,
};
pub fn report<Relation>(evidence: OutputBlockingEvidence<Relation>) -> OutputBlockingReport<Relation> {
    let summary = match evidence.status {
        OutputBlockingStatus::Observed => t!("view.output_blocking.summary.observed"),
        OutputBlockingStatus::NotEstablished => t!("view.output_blocking.summary.not_established"),
        OutputBlockingStatus::Unavailable => t!("view.output_blocking.summary.unavailable"),
    };
    let explanations = evidence
        .cases
        .iter()
        .map(|case| {
            let mechanism = match &case.dependency {
                OutputBlockingDependency::NativeSession => ReportText::from(native_session()),
                OutputBlockingDependency::GrantedRelation { .. } => ReportText::from(granted_relation()),
            };
            BlockingExplanation {
                key: case.key.clone(),
                victim_summary: ReportText::from(message!("view.output_blocking.victim")),
                mechanism,
                investigation: ReportText::from(message!("view.output_blocking.action")),
                verify: ReportText::from(message!("view.output_blocking.verify")),
            }
        })
        .collect();
    let mut limitations = vec![
        ReportText::from(message!("view.output_blocking.limit.point")),
        ReportText::from(message!("view.output_blocking.limit.cause")),
        ReportText::from(owner_sql()),
    ];
    if evidence.status != OutputBlockingStatus::Observed {
        limitations.push(ReportText::from(message!("view.output_blocking.limit.absence")));
    }
    if evidence.cases.iter().any(|case| matches!(&case.dependency, OutputBlockingDependency::NativeSession)) {
        limitations.push(ReportText::from(lock_unknown()));
    }
    if evidence.cases.iter().any(|case| case.owner.wait_ms.is_none()) {
        limitations.push(ReportText::from(message!("view.output_blocking.limit.duration")));
    }
    let mut seen_issue_keys = std::collections::BTreeSet::new();
    for issue in &evidence.issues {
        let key = match issue {
            OutputBlockingIssue::UnknownRequestPopulation => culprit_model::key!("view.output_blocking.limit.roster"),
            OutputBlockingIssue::MultipleCurrentRequests => culprit_model::key!("view.output_blocking.limit.mars"),
            OutputBlockingIssue::UnqualifiedStatement => culprit_model::key!("view.output_blocking.limit.statement"),
            OutputBlockingIssue::UnqualifiedOriginal
            | OutputBlockingIssue::IncompleteRead
            | OutputBlockingIssue::LockEvidenceLimited => culprit_model::key!("view.output_blocking.limit.coverage"),
            OutputBlockingIssue::PointChanged => culprit_model::key!("view.output_blocking.limit.changed"),
            OutputBlockingIssue::OwnerContextMissing
            | OutputBlockingIssue::NativeDetailsNotRecorded
            | OutputBlockingIssue::UnknownNativeWait => culprit_model::key!("view.output_blocking.limit.details"),
        };
        if seen_issue_keys.insert(key) {
            limitations.push(ReportText::from(Message::catalog(key, &[])));
        }
    }
    OutputBlockingReport { evidence, summary, explanations, limitations }
}

pub(super) fn native_session() -> Message {
    message!("view.output_blocking.mechanism.session")
}

pub(super) fn granted_relation() -> Message {
    message!("view.output_blocking.mechanism.relation")
}

pub(super) fn owner_sql() -> Message {
    message!("view.output_blocking.limit.sql")
}

pub(super) fn lock_unknown() -> Message {
    message!("view.output_blocking.limit.resource")
}
