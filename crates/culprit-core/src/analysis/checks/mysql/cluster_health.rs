use crate::analysis::checks::config::kit;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use std::sync::LazyLock;

use crate::analysis::checks::signals::*;
use crate::analysis::evidence::Requirement as Evidence;
use crate::operations::ClusterHealth;
use culprit_model::t;
pub use culprit_mysql_knowledge::checks::ClusterNode;
use culprit_mysql_knowledge::checks::{ClusterReading, cluster_health_words, decide_cluster_reading};

fn has_cluster_health(s: &Snapshot) -> bool {
    crate::facts::mysql::cluster_health(s).is_some()
}

pub fn cluster_health_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.cluster_health.info.title"),
        category: Category::Configuration,
        engines: vec![crate::engine_ids::MYSQL],
        requires: vec![],
        description: t!("check.cluster_health.info.description"),
    }
}

check!(
    ClusterHealthCheck: cluster_health_info,
    decide = cluster_node,
    render = cluster_health_finding,
    case<'s> = ClusterNode<'s>,
    evidence = &[Evidence::ObservedFn(has_cluster_health, &[crate::source_id::CLUSTER_HEALTH])],
);

fn cluster_node(s: &Snapshot) -> Vec<ClusterNode<'_>> {
    cluster_node_from(crate::facts::mysql::cluster_health(s))
}

fn cluster_node_from(health: Option<&ClusterHealth>) -> Vec<ClusterNode<'_>> {
    health
        .and_then(|health| {
            decide_cluster_reading(ClusterReading {
                ready: health.ready,
                connected: health.connected,
                primary_component: health.primary_component,
                local_state: health.local_state.as_deref(),
                flow_control_paused: health.flow_control_paused,
            })
        })
        .into_iter()
        .collect()
}

fn cluster_health_finding(s: &Snapshot, node: ClusterNode<'_>) -> Finding {
    let decision = cluster_decision(&s.server.database, node);
    let verdict = verdict(&decision.case);
    let words = cluster_health_words(&decision.case);
    kit::assemble_finding("cluster-health", decision, verdict, words)
}

fn cluster_decision<'s>(database: &str, node: ClusterNode<'s>) -> Decision<ClusterNode<'s>> {
    let mut decision = kit::decision(node, database, subject(SubjectKind::Database, database));
    if let Some(paused) = decision.case.paused() {
        decision.evidence.metrics.push(kit::numeric("check.cluster_health.metric.paused", paused, Unit::Ratio));
    }
    decision
}

fn verdict(node: &ClusterNode<'_>) -> Verdict {
    let (severity, actionability) = node.verdict();
    Verdict { severity, actionability, confidence: Confidence::High, category: Category::Configuration }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("cluster-health", Category::Configuration, kit::MYSQL);
    declaration.requires = &[Requirement::Source(crate::source_id::CLUSTER_HEALTH)];
    declaration.dashboard_slot = Some(culprit_model::finding::DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct ClusterHealthDiagnosis<'a>(kit::Bound<Option<&'a ClusterHealth>>);

impl<'a> ClusterHealthDiagnosis<'a> {
    pub fn from_snapshot(source: &'a Snapshot, access: crate::EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&source.server.engine)?;
        access.require_owner(crate::engine_ids::MYSQL)?;
        Ok(Self(kit::Bound::from_snapshot(source, crate::facts::mysql::cluster_health(source))?))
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
        cluster_health_words(case)
    }
}

culprit_check_kit::diagnose!(ClusterHealthDiagnosis<'_>);
