//! SQL Server Query Store diagnoses over owner-qualified scan evidence.
use culprit_check_kit::{Applicability, CheckDecl, Decision, MetricEvidence, MetricValue, Verdict};
use culprit_model::finding::{Category, Confidence, ElapsedTimeExplanation, FindingRole, Subject, SubjectKind};
use culprit_model::{Capability, CheckId, MetricKey, Unit};

mod native;
pub mod plan_regression;
pub mod tuning;

const OWNERS: &[culprit_model::EngineId] = &[culprit_mssql_portable::ID];
pub use native::*;

fn declaration(
    id: &str,
    role: FindingRole,
    requires: &'static [culprit_check_kit::evidence::Requirement],
) -> CheckDecl {
    let mut declaration = CheckDecl::new(CheckId::parse(id).expect("declared check ID"), Category::Queries);
    declaration.applicability = Applicability::Engines(OWNERS);
    declaration.capabilities = &[Capability::QueryStore];
    declaration.requires = requires;
    declaration.refine_role = Some(role);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
}

fn decision<C>(case: C, key: impl Into<String>, kind: SubjectKind, name: impl Into<String>) -> Decision<C> {
    Decision {
        case,
        subject_key: key.into(),
        subject: Subject { kind, name: name.into() },
        evidence: Default::default(),
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
    }
}

fn verdict(category: Category, severity: culprit_model::Severity, confidence: Confidence) -> Verdict {
    Verdict { category, severity, confidence, actionability: Default::default() }
}

fn metric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared metric key")),
        value: MetricValue::Number { value, unit },
    }
}

fn text_metric(key: &str, value: impl Into<String>) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared metric key")),
        value: MetricValue::Text(value.into()),
    }
}

fn base_score(severity: culprit_model::Severity) -> f64 {
    match severity {
        culprit_model::Severity::High => 45.0,
        culprit_model::Severity::Medium => 22.0,
        culprit_model::Severity::Low => 8.0,
    }
}
