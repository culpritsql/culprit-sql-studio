//! Recognize requested checkpoints without attributing them to WAL volume.

use crate::PostgresCheck;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, GradedSignal, Judges, MetricEvidence, MetricValue, Scan, Verdict,
    Wording, Words, evidence::requirements::Requirement,
};
use culprit_model::finding::{Category, Confidence, Subject, SubjectKind};
use culprit_model::{Fix, MetricKey, Platform, Severity, Unit, format, resources::signal_id, t};
use std::sync::LazyLock;

const WAL_SIZE: &str = "max_wal_size";

/// The server's checkpoints, many of them requested rather than timed, and the WAL room a confirmed cause would need.
pub struct RequestedCheckpoints<'s> {
    /// Requested checkpoints, as a percentage of all of them.
    requested: f64,
    /// Checkpoints since the counters were reset.
    total: f64,
    /// max_wal_size as the server reports it.
    current: Option<&'s str>,
    /// More room than it has now: 8GB, or twice the current size when that's already at least 8GB.
    proposed: String,
}

/// A storage service that applies WAL directly does not flush a burst of data
/// at a checkpoint and owns the WAL size limit.
fn applies_wal_in_storage(platform: Platform) -> bool {
    matches!(platform, Platform::AmazonAurora | Platform::GoogleAlloyDb | Platform::Neon)
}

fn checkpoint_case(
    platform: Option<Platform>,
    requested: Option<f64>,
    total: Option<f64>,
    current: Option<&str>,
) -> Option<RequestedCheckpoints<'_>> {
    let (requested, total) = requested.zip(total)?;
    if !(30.0..=100.0).contains(&requested)
        || !total.is_finite()
        || total < 10.0
        || platform.is_some_and(applies_wal_in_storage)
    {
        return None;
    }
    let proposed_mb = current.and_then(size_in_mb).map_or(8192.0, |mb| (mb * 2.0).max(8192.0));
    let proposed = if proposed_mb >= 1024.0 && proposed_mb % 1024.0 == 0.0 {
        format!("{:.0}GB", proposed_mb / 1024.0)
    } else {
        format!("{proposed_mb:.0}MB")
    };
    Some(RequestedCheckpoints { requested, total, current, proposed })
}

const VERDICT: Verdict = Verdict {
    category: Category::Configuration,
    severity: Severity::Low,
    confidence: Confidence::Medium,
    actionability: culprit_model::finding::Actionability::OptionalImprovement,
};

fn evidence(case: RequestedCheckpoints<'_>) -> Decision<RequestedCheckpoints<'_>> {
    let mut decision = Decision {
        case,
        subject_key: WAL_SIZE.into(),
        subject: Subject { kind: SubjectKind::Setting, name: WAL_SIZE.into() },
        evidence: Default::default(),
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
    };
    let c = &decision.case;
    decision.evidence.impact.score =
        culprit_check_kit::ScoreBasis::Explicit(culprit_check_kit::severity_score(Severity::Low) + c.requested / 10.0);
    decision.evidence.metrics = vec![
        numeric("check.checkpoint_pressure.metric.requested", c.requested / 100.0, Unit::Ratio),
        numeric("check.checkpoint_pressure.metric.checkpoints", c.total, Unit::Count),
    ];
    decision
}

fn words(c: &RequestedCheckpoints<'_>, how: String) -> Words {
    let percent = format::digits(format!("{:.0}", c.requested));
    Words {
        title: t!("check.checkpoint_pressure.title", percent = &percent),
        summary: [
            t!(
                "check.checkpoint_pressure.summary.requested",
                requested = format::count(c.total * c.requested / 100.0),
                total = format::count(c.total)
            ),
            match c.current {
                Some(size) => t!("check.checkpoint_pressure.summary.causes_at", size = size),
                None => t!("check.checkpoint_pressure.summary.causes"),
            },
            t!("check.checkpoint_pressure.summary.not_proof"),
        ]
        .join(" "),
        impact_label: t!("check.checkpoint_pressure.impact", percent = &percent),
        metric_labels: vec![
            t!("check.checkpoint_pressure.metric.requested"),
            t!("check.checkpoint_pressure.metric.checkpoints"),
        ],
        fix: Some(Fix {
            summary: t!("check.checkpoint_pressure.fix", how = how),
            sql: None,
            cost: Some(t!("check.checkpoint_pressure.fix_cost")),
        }),
        verify: vec![t!("check.checkpoint_pressure.verify")],
        ..Words::default()
    }
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        PostgresCheck::CheckpointPressure,
        Category::Configuration,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Pressure {
            signal: Some(culprit_model::resources::signal_id::CHECKPOINTS_REQUESTED),
            timed_files: false,
            complete: true,
        }],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.checkpoint_pressure.info.title"),
            description: culprit_model::t!("check.checkpoint_pressure.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration.judges = Judges::WholeServerToo;
    declaration.graded_signal =
        Some(GradedSignal { key: MetricKey::parse(signal_id::CHECKPOINTS_REQUESTED).expect("signal key") });
    declaration
});

pub struct CheckpointPressureDiagnosis;

fn numeric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence { key: Some(MetricKey::parse(key).expect("metric key")), value: MetricValue::Number { value, unit } }
}

impl Diagnosis for CheckpointPressureDiagnosis {
    type Case<'s> = RequestedCheckpoints<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let signal = |key| {
            fields.pressure.as_ref()?.signal(&culprit_model::MetricKey::from_static(key)).map(|signal| signal.value)
        };
        Ok(checkpoint_case(
            scan.server().platform(),
            signal(signal_id::CHECKPOINTS_REQUESTED),
            signal(signal_id::CHECKPOINTS),
            fields.settings.iter().find(|setting| setting.name == WAL_SIZE).map(|setting| setting.value.as_str()),
        )
        .map(evidence)
        .into_iter()
        .collect())
    }

    fn verdict(&self, _case: &Self::Case<'_>) -> Verdict {
        VERDICT
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, wording.setting_change(WAL_SIZE, &culprit_model::SettingValue::user(case.proposed.as_str())).how)
    }
}

culprit_check_kit::diagnose!(CheckpointPressureDiagnosis);

/// A PostgreSQL size setting ("1GB", "512MB", "64kB", or a bare number of MB as `max_wal_size` reports it) in MB.
fn size_in_mb(text: &str) -> Option<f64> {
    let text = text.trim();
    let digits = text.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(text.len());
    let number: f64 = text[..digits].parse().ok()?;
    let factor = match text[digits..].trim().to_ascii_lowercase().as_str() {
        "" | "mb" => 1.0,
        "kb" => 1.0 / 1024.0,
        "gb" => 1024.0,
        "tb" => 1024.0 * 1024.0,
        _ => return None,
    };
    Some(number * factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_pressure_requires_measured_counters_on_a_server_applying_its_own_wal() {
        let assess = |platform, requested, total| checkpoint_case(platform, requested, total, None);
        assert!(assess(Some(Platform::AmazonAurora), Some(50.0), Some(20.0)).is_none());
        assert!(assess(None, Some(50.0), None).is_none());
        assert!(assess(None, None, Some(20.0)).is_none());
        assert!(assess(None, Some(101.0), Some(20.0)).is_none());
        let case = assess(None, Some(50.0), Some(20.0)).unwrap();
        assert_eq!(CheckpointPressureDiagnosis.verdict(&case).confidence, Confidence::Medium);
        assert_eq!(case.proposed, "8GB");
    }
}
