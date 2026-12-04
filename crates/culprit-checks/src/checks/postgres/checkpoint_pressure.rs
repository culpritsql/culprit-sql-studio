//! Requested checkpoints, with no inference of WAL pressure from the shared counter alone.

use crate::checks::config::kit;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use std::sync::LazyLock;

use crate::checks::pressure::*;
use crate::evidence::Requirement as Evidence;
use culprit_model::t;

pub fn checkpoint_pressure_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.checkpoint_pressure.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_core::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.checkpoint_pressure.info.description"),
    }
}

check!(
    CheckpointPressureCheck: checkpoint_pressure_info,
    decide = requested_checkpoints, policy = admitted,
    render = checkpoint_pressure_finding,
    case<'s> = (EngineAccess, RequestedCheckpoints<'s>),
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_core::signal_id::CHECKPOINTS_REQUESTED),
        timed_files: false,
        complete: true
    }],
);

/// The checkpoint-pressure findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn checkpoint_pressure(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &CheckpointPressureCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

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

fn requested_checkpoints(snapshot: &Snapshot, access: EngineAccess) -> Vec<(EngineAccess, RequestedCheckpoints<'_>)> {
    checkpoint_case(
        &snapshot.server,
        signal(snapshot, culprit_core::signal_id::CHECKPOINTS_REQUESTED),
        signal(snapshot, culprit_core::signal_id::CHECKPOINTS),
        snapshot.settings.iter().find(|setting| setting.name == "max_wal_size").map(|setting| setting.value.as_str()),
    )
    .into_iter()
    .map(|case| (access, case))
    .collect()
}

fn checkpoint_case<'a>(
    server: &culprit_core::ServerInfo,
    requested: Option<f64>,
    total: Option<f64>,
    current: Option<&'a str>,
) -> Option<RequestedCheckpoints<'a>> {
    let (requested, total) = requested.zip(total)?;
    if requested < 30.0 || total < 10.0 || server.platform().is_some_and(|p| p.applies_wal_in_storage()) {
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

fn checkpoint_pressure_finding(
    snapshot: &Snapshot,
    (access, case): (EngineAccess, RequestedCheckpoints<'_>),
) -> Finding {
    let decision = evidence(case);
    let change = setting_change_in(&snapshot.server, "max_wal_size", &decision.case.proposed, access.profile());
    let words = words(&decision.case, change.how);
    kit::legacy("checkpoint-pressure", decision, VERDICT, words)
}

const VERDICT: Verdict = Verdict {
    category: Category::Configuration,
    severity: Severity::Low,
    confidence: Confidence::Medium,
    actionability: culprit_model::finding::Actionability::OptionalImprovement,
};

fn evidence(case: RequestedCheckpoints<'_>) -> Decision<RequestedCheckpoints<'_>> {
    let mut decision = kit::decision(case, "max_wal_size", subject(SubjectKind::Setting, "max_wal_size"));
    let c = &decision.case;
    decision.evidence.impact.score =
        culprit_check_kit::ScoreBasis::Explicit(base_score(Severity::Low) + c.requested / 10.0);
    decision.evidence.metrics = vec![
        kit::numeric("check.checkpoint_pressure.metric.requested", c.requested / 100.0, Unit::Ratio),
        kit::numeric("check.checkpoint_pressure.metric.checkpoints", c.total, Unit::Count),
    ];
    decision
}

fn words(c: &RequestedCheckpoints<'_>, how: String) -> Words {
    let percent = format!("{:.0}", c.requested);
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

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("checkpoint-pressure", Category::Configuration, kit::POSTGRES);
    declaration.requires = &[Requirement::Source(culprit_core::source_id::CHECKPOINTS)];
    declaration.graded_signal = Some(culprit_check_kit::GradedSignal {
        key: culprit_model::MetricKey::parse(culprit_core::signal_id::CHECKPOINTS_REQUESTED).expect("signal key"),
    });
    declaration
});

pub struct CheckpointPressureDiagnosis;

impl Diagnosis for CheckpointPressureDiagnosis {
    type Case<'s> = RequestedCheckpoints<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let signal = |key| fields.pressure.as_ref()?.signal(key).map(|signal| signal.value);
        Ok(checkpoint_case(
            scan.server(),
            signal(culprit_core::signal_id::CHECKPOINTS_REQUESTED),
            signal(culprit_core::signal_id::CHECKPOINTS),
            fields.settings.iter().find(|setting| setting.name == "max_wal_size").map(|setting| setting.value.as_str()),
        )
        .map(evidence)
        .into_iter()
        .collect())
    }

    fn verdict(&self, _case: &Self::Case<'_>) -> Verdict {
        VERDICT
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, wording.setting_change("max_wal_size", &case.proposed).how)
    }
}

culprit_check_kit::diagnose!(CheckpointPressureDiagnosis);
