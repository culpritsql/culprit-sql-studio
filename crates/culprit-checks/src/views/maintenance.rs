//! The session generation determines whether a maintenance request can be related to a lock wait.
use super::activity::ActivityRead;
use culprit_model::{MaintenanceKind, Metric, NativeActivityIdentity, SourceState, format, key, t};
use culprit_protocol::activity::{ActivityCounters, ActivityFrameEntry};
use culprit_protocol::maintenance::{
    MAX_MAINTENANCE_ENTRIES, MAX_MAINTENANCE_REFERENCES_PER_ENTRY, MaintenanceClassification, MaintenanceDirection,
    MaintenanceParticipation, MaintenanceReference, MaintenanceRelationIssue, MaintenanceReport,
};
use culprit_protocol::{ActivityBlockingStatus, ActivityWaitOwner};
use std::collections::{BTreeMap, BTreeSet};

pub struct MaintenanceRequest<'a, Row> {
    pub row: &'a Row,
    pub classification: MaintenanceClassification,
    pub blocking_status: ActivityBlockingStatus,
    pub waiting_on_lock: Option<bool>,
    pub elapsed_ms: Option<&'a str>,
    pub counters: Option<&'a ActivityCounters>,
}

/// Iterate the original presentation order. The frame index includes every captured participant,
/// even when that participant falls outside the displayed maintenance population.
pub fn explain<'a, Row: ActivityFrameEntry + 'a>(
    frame: ActivityRead<'_, 'a, Row>,
    requests: impl IntoIterator<Item = MaintenanceRequest<'a, Row>>,
) -> MaintenanceReport {
    let native = frame.native;
    let read_complete = frame.read_complete;
    let qualified = frame.qualified;
    let mut dependents = BTreeMap::new();
    let mut maintenance = Vec::new();
    let mut maintenance_observations = 0u32;
    let mut unclassified_requests = 0u32;
    for request in requests {
        let key = request.row.activity_key();
        let waiting = key.request.is_some()
            && request.waiting_on_lock == Some(true)
            && frame.index.has_session_generation_authority(&key.session);
        if qualified && waiting && request.blocking_status == ActivityBlockingStatus::Known {
            record_dependents(request.row, &frame, &mut dependents);
        }
        match request.classification {
            MaintenanceClassification::Maintenance { kind } => {
                maintenance_observations += 1;
                if maintenance.len() < MAX_MAINTENANCE_ENTRIES {
                    maintenance.push((request, kind, waiting));
                }
            }
            MaintenanceClassification::Unresolved { .. } if key.request.is_some() => unclassified_requests += 1,
            _ => {}
        }
    }
    let entries = maintenance
        .into_iter()
        .map(|(request, kind, waiting)| render(request, kind, waiting, &frame, &dependents))
        .collect();
    let source_state = if !read_complete && matches!(native.coverage.state, SourceState::Collected | SourceState::Empty)
    {
        SourceState::Partial
    } else {
        native.coverage.state
    };
    let mut limitations = vec![
        t!("view.maintenance.limit.session"),
        t!("view.maintenance.limit.population"),
        t!("view.maintenance.limit.resources"),
        t!("view.maintenance.limit.history"),
    ];
    if !qualified {
        limitations.push(t!("view.maintenance.limit.scope"));
    }
    if !read_complete {
        limitations.push(t!("view.maintenance.limit.read"));
    }
    if native.coverage.state == SourceState::Partial {
        limitations.push(t!("view.maintenance.limit.partial"));
    }
    if matches!(native.coverage.state, SourceState::Unavailable | SourceState::NotApplicable) {
        limitations.push(t!("view.maintenance.limit.unavailable"));
    }
    if unclassified_requests > 0 {
        limitations.push(t!(
            "view.maintenance.limit.classification",
            count = format::digits(unclassified_requests.to_string())
        ));
    }
    if maintenance_observations as usize > MAX_MAINTENANCE_ENTRIES {
        limitations
            .push(t!("view.maintenance.limit.entries", count = format::digits(MAX_MAINTENANCE_ENTRIES.to_string())));
    }
    MaintenanceReport {
        source: frame.source.to_owned(),
        context: frame.context,
        native_epoch: native.epoch.clone(),
        population: native.population,
        source_state,
        source_reason: native.coverage.stopped.map(|stop| stop.error().message),
        read_complete,
        observed_rows: frame.index.by_key().len() as u32,
        native_rows: native.native_rows,
        maintenance_observations,
        unclassified_requests,
        entries,
        title: t!("view.maintenance.title"),
        summary: t!("view.maintenance.summary", count = format::digits(maintenance_observations.to_string())),
        limitations,
    }
}

struct RelatedRequests<'a, Row> {
    total: u32,
    retained: Vec<&'a Row>,
}

impl<'a, Row> RelatedRequests<'a, Row> {
    fn new() -> Self {
        Self { total: 0, retained: Vec::new() }
    }

    fn push(&mut self, row: &'a Row) {
        self.total += 1;
        if self.retained.len() < MAX_MAINTENANCE_REFERENCES_PER_ENTRY {
            self.retained.push(row);
        }
    }
}

fn record_dependents<'a, Row: ActivityFrameEntry>(
    row: &'a Row,
    frame: &ActivityRead<'_, 'a, Row>,
    dependents: &mut BTreeMap<NativeActivityIdentity, RelatedRequests<'a, Row>>,
) {
    let owners = row.blocking_owners().iter().filter_map(ActivityWaitOwner::session).collect::<BTreeSet<_>>();
    for owner in owners {
        if owner == row.activity_key().session
            || !frame.index.has_session_generation_authority(&owner)
            || !frame
                .index
                .by_session()
                .get(&owner)
                .is_some_and(|peers| peers.iter().any(|peer| peer.activity_key().request.is_some()))
        {
            continue;
        }
        dependents.entry(owner).or_insert_with(RelatedRequests::new).push(row);
    }
}

fn render<'a, Row: ActivityFrameEntry>(
    request: MaintenanceRequest<'a, Row>,
    kind: MaintenanceKind,
    waiting: bool,
    frame: &ActivityRead<'_, 'a, Row>,
    dependents: &BTreeMap<NativeActivityIdentity, RelatedRequests<'a, Row>>,
) -> MaintenanceParticipation {
    let row = request.row;
    let key = row.activity_key();
    let reference = |other: &Row| MaintenanceReference {
        activity: other.activity_key().clone(),
        statement: other.current_statement_identity().cloned(),
        evidence: frame.references.get(other.activity_key()).copied().cloned(),
    };
    let affected = dependents.get(&key.session);
    let affected_count = affected.map_or(0, |entry| entry.total);
    let direction = match (affected_count > 0, waiting) {
        (true, true) => MaintenanceDirection::Both,
        (true, false) => MaintenanceDirection::BlockingSession,
        (false, true) => MaintenanceDirection::Waiting,
        (false, false) => MaintenanceDirection::Unlinked,
    };

    let mut competing = RelatedRequests::new();
    if frame.index.has_session_generation_authority(&key.session) {
        for &peer in frame.index.by_session().get(&key.session).into_iter().flatten() {
            if peer.activity_key().request.is_some() && peer.activity_key() != key {
                competing.push(peer);
            }
        }
    }
    let mut issues = Vec::new();
    if !frame.qualified {
        issues.push(MaintenanceRelationIssue::NativeScopeUnqualified);
    }
    if affected_count > 0 {
        issues.push(MaintenanceRelationIssue::SessionOwnershipOnly);
    }
    if competing.total > 0 {
        issues.push(MaintenanceRelationIssue::MultipleOwnerRequests);
    }
    let waiting_on = if waiting {
        row.blocking_owners()
            .iter()
            .filter(|owner| match owner {
                ActivityWaitOwner::Session { .. } => {
                    owner.session().is_some_and(|session| frame.index.has_session_generation_authority(&session))
                }
                _ => true,
            })
            .cloned()
            .collect()
    } else {
        vec![]
    };
    if waiting && !waiting_on.iter().any(ActivityWaitOwner::is_blocker) {
        issues.push(MaintenanceRelationIssue::WaitOwnerUnavailable);
    }
    if affected_count as usize > MAX_MAINTENANCE_REFERENCES_PER_ENTRY
        || competing.total as usize > MAX_MAINTENANCE_REFERENCES_PER_ENTRY
    {
        issues.push(MaintenanceRelationIssue::ReferencesLimited);
    }
    let explanation = match direction {
        MaintenanceDirection::BlockingSession => {
            t!("view.maintenance.entry.blocking", count = format::digits(affected_count.to_string()))
        }
        MaintenanceDirection::Waiting => t!("view.maintenance.entry.waiting"),
        MaintenanceDirection::Both => {
            t!("view.maintenance.entry.both", count = format::digits(affected_count.to_string()))
        }
        MaintenanceDirection::Unlinked => t!("view.maintenance.entry.unlinked"),
    };
    let mut details = vec![explanation];
    if competing.total > 0 {
        details.push(t!("view.maintenance.entry.competing", count = format::digits(competing.total.to_string())));
    }
    if issues.contains(&MaintenanceRelationIssue::WaitOwnerUnavailable) {
        details.push(t!("view.maintenance.entry.owner_unknown"));
    }
    MaintenanceParticipation {
        reference: reference(row),
        kind,
        direction,
        affected: affected.into_iter().flat_map(|entry| entry.retained.iter().copied()).map(reference).collect(),
        affected_count,
        waiting_on,
        competing_requests: competing.retained.iter().copied().map(reference).collect(),
        competing_request_count: competing.total,
        issues,
        title: t!("view.maintenance.entry.title", kind = kind_label(kind), session = key.session.id.as_str()),
        explanation: details.join(" "),
        metrics: metrics(request.elapsed_ms, request.counters),
        investigation: match direction {
            MaintenanceDirection::BlockingSession => t!("view.maintenance.investigate.blocking"),
            MaintenanceDirection::Both => t!("view.maintenance.investigate.both"),
            MaintenanceDirection::Waiting => t!("view.maintenance.investigate.waiting"),
            MaintenanceDirection::Unlinked => t!("view.maintenance.investigate.unlinked"),
        },
        verify: if direction == MaintenanceDirection::Both {
            t!("view.maintenance.verify.both")
        } else {
            t!("view.maintenance.verify")
        },
    }
}

fn kind_label(kind: MaintenanceKind) -> String {
    match kind {
        MaintenanceKind::IndexCreate => t!("view.maintenance.kind.index_create"),
        MaintenanceKind::IndexReplace => t!("view.maintenance.kind.index_replace"),
        MaintenanceKind::IndexRebuild => t!("view.maintenance.kind.index_rebuild"),
        MaintenanceKind::IndexReorganize => t!("view.maintenance.kind.index_reorganize"),
        MaintenanceKind::IndexReindex => t!("view.maintenance.kind.index_reindex"),
        MaintenanceKind::Cluster => t!("view.maintenance.kind.cluster"),
        MaintenanceKind::Vacuum => t!("view.maintenance.kind.vacuum"),
        MaintenanceKind::Statistics => t!("view.maintenance.kind.statistics"),
        MaintenanceKind::TableOptimize => t!("view.maintenance.kind.table_optimize"),
        MaintenanceKind::TableRepair => t!("view.maintenance.kind.table_repair"),
    }
}

fn metrics(elapsed_ms: Option<&str>, counters: Option<&ActivityCounters>) -> Vec<Metric> {
    let mut metrics = Vec::new();
    if let Some(elapsed) = elapsed_ms {
        metrics.push(Metric::said_text(
            key!("view.maintenance.metric.elapsed"),
            t!("view.maintenance.metric.milliseconds", count = format::digits(elapsed.to_owned())),
        ));
    }
    if let Some(counters) = counters {
        if let Some(cpu) = &counters.cpu_ms {
            metrics.push(Metric::said_text(
                key!("view.maintenance.metric.cpu"),
                t!("view.maintenance.metric.milliseconds", count = format::digits(cpu.clone())),
            ));
        }
        for (label, value) in [
            (key!("view.maintenance.metric.logical_reads"), &counters.logical_reads),
            (key!("view.maintenance.metric.physical_reads"), &counters.physical_reads),
            (key!("view.maintenance.metric.writes"), &counters.writes),
        ] {
            if let Some(value) = value {
                metrics.push(Metric::said_text(label, format::digits(value.clone())));
            }
        }
    }
    metrics
}
