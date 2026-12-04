use crate::checks::config::kit;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use std::sync::LazyLock;

use crate::checks::signals::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::operations::ClusterHealth;
use culprit_model::finding::Actionability;
use culprit_model::t;

fn has_cluster_health(s: &Snapshot) -> bool {
    culprit_core::facts::mysql::cluster_health(s).is_some()
}

pub fn cluster_health_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.cluster_health.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_core::engine_ids::MYSQL],
        requires: vec![],
        description: t!("check.cluster_health.info.description"),
    }
}

check!(
    ClusterHealthCheck: cluster_health_info,
    decide = cluster_node,
    render = cluster_health_finding,
    case<'s> = ClusterNode<'s>,
    evidence = &[Evidence::ObservedFn(has_cluster_health, &[culprit_core::source_id::CLUSTER_HEALTH])],
);

/// A Galera node that says it can't serve, or that recorded a tenth or more of its time paused for flow control.
pub struct ClusterNode<'s> {
    health: &'s ClusterHealth,
    /// Not ready, disconnected or outside the primary component, by its own account.
    unavailable: bool,
    paused: Option<f64>,
}

fn cluster_node(s: &Snapshot) -> Vec<ClusterNode<'_>> {
    cluster_node_from(culprit_core::facts::mysql::cluster_health(s))
}

fn cluster_node_from(health: Option<&ClusterHealth>) -> Vec<ClusterNode<'_>> {
    let Some(c) = health else { return vec![] };
    let unavailable = c.ready == Some(false) || c.connected == Some(false) || c.primary_component == Some(false);
    let paused = c.flow_control_paused.filter(|p| p.is_finite() && (0.0..=1.0).contains(p));
    if !unavailable && paused.is_none_or(|p| p < 0.1) {
        return vec![];
    }
    vec![ClusterNode { health: c, unavailable, paused }]
}

fn cluster_health_finding(s: &Snapshot, node: ClusterNode<'_>) -> Finding {
    let decision = cluster_decision(&s.server.database, node);
    let verdict = verdict(&decision.case);
    let words = words(&decision.case);
    kit::legacy("cluster-health", decision, verdict, words)
}

fn cluster_decision<'s>(database: &str, node: ClusterNode<'s>) -> Decision<ClusterNode<'s>> {
    let mut decision = kit::decision(node, database, subject(SubjectKind::Database, database));
    if let Some(paused) = decision.case.paused {
        decision.evidence.metrics.push(kit::numeric("check.cluster_health.metric.paused", paused, Unit::Ratio));
    }
    decision
}

fn verdict(node: &ClusterNode<'_>) -> Verdict {
    Verdict {
        severity: if node.unavailable { Severity::Medium } else { Severity::Low },
        actionability: if node.unavailable { Actionability::NeedsAttention } else { Actionability::Information },
        confidence: Confidence::High,
        category: Category::Configuration,
    }
}

fn words(node: &ClusterNode<'_>) -> Words {
    let c = node.health;
    Words {
        title: if node.unavailable {
            t!("check.cluster_health.title.unavailable")
        } else {
            t!("check.cluster_health.title.flow_control")
        },
        summary: [
            t!(
                "check.cluster_health.summary.status",
                ready = flag(c.ready),
                connected = flag(c.connected),
                primary = flag(c.primary_component)
            ),
            match c.local_state.as_deref() {
                Some(state) => t!("check.cluster_health.summary.local_state", state = state),
                None => t!("check.cluster_health.summary.local_state_unknown"),
            },
            if node.unavailable {
                t!("check.cluster_health.summary.unavailable")
            } else {
                t!("check.cluster_health.summary.flow_control")
            },
        ]
        .join(" "),
        impact_label: if node.unavailable {
            t!("check.cluster_health.impact.unavailable")
        } else {
            t!("check.cluster_health.impact.flow_control")
        },
        metric_labels: node.paused.into_iter().map(|_| t!("check.cluster_health.metric.paused")).collect(),
        fix: Some(Fix { summary: t!("check.cluster_health.fix"), sql: None, cost: None }),
        verify: vec![t!("check.cluster_health.verify")],
        ..Words::default()
    }
}

/// A status the node reports, as the summary's `select` reads it.
fn flag(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("cluster-health", Category::Configuration, kit::MYSQL);
    declaration.requires = &[Requirement::Source(culprit_core::source_id::CLUSTER_HEALTH)];
    declaration.dashboard_slot = Some(culprit_model::finding::DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct ClusterHealthDiagnosis<'a>(kit::Bound<Option<&'a ClusterHealth>>);

impl<'a> ClusterHealthDiagnosis<'a> {
    pub fn from_snapshot(source: &'a Snapshot, access: culprit_core::EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&source.server.engine)?;
        access.require_owner(culprit_core::engine_ids::MYSQL)?;
        Ok(Self(kit::Bound::from_snapshot(source, culprit_core::facts::mysql::cluster_health(source))?))
    }
}

impl<'a> Diagnosis for ClusterHealthDiagnosis<'a> {
    type Case<'s> = ClusterNode<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(cluster_node_from(*self.0.read(scan)?)
            .into_iter()
            .map(|case| cluster_decision(&scan.server().database, case))
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(ClusterHealthDiagnosis<'_>);
