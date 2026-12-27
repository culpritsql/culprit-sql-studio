//! SQL Server Query Store diagnoses over owner-qualified scan evidence.
use culprit_check_kit::{Applicability, CheckDecl, Decision, MetricEvidence, MetricValue, Verdict};
use culprit_model::finding::{Category, Confidence, ElapsedTimeExplanation, FindingRole, Subject, SubjectKind};
use culprit_model::{Capability, MetricKey, Unit};

pub mod capture;
mod native;
pub mod plan_regression;
mod projection;
pub mod tuning;

pub use native::*;

pub mod originals;

pub(crate) fn handle(query: &culprit_model::workload::QueryStat) -> culprit_check_kit::statement_handle::Handle {
    culprit_check_kit::statement_handle::query_handle_of_with(
        query,
        culprit_mssql_portable::PROFILE.grammar(),
        crate::statistics_maintenance_table,
    )
}

fn declaration(
    check: crate::MssqlCheck,
    role: FindingRole,
    responsible: culprit_protocol::derived_diagnosis::responsibility::Responsibility,
    requires: &'static [culprit_check_kit::evidence::requirements::Requirement<'static>],
    text: fn() -> culprit_check_kit::CheckText,
) -> CheckDecl {
    let mut declaration = CheckDecl::new(check, Category::Queries, responsible, requires, text);
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration.capabilities = &[Capability::IntervalHistory];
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
