//! A named filter selects sessions from one original census, independently of query work.
use super::{
    ActivityFrameEvidence, ClientSession, MAX_PRESENTED_CLIENT_GROUPS, RecentClientDisposition, RecentPolicy,
    SessionCensusClientGroups, SessionClientDatabase, entry, format, groups, t,
};
use culprit_protocol::ActivityPopulation;
use culprit_protocol::activity::ActivityFrameEntry;
use culprit_protocol::reports::session_census_report::{RecentClientPopulationCoverage, SessionCensusRecentClients};

struct SelectedSessions<'source, 'session, R> {
    selected: Vec<&'session ClientSession<'source, R>>,
    excluded: u32,
    outside_window: u32,
    unknown: u32,
}
impl<'source: 'session, 'session, R: 'session> SelectedSessions<'source, 'session, R> {
    fn from_sessions(
        sessions: &'session [ClientSession<'source, R>],
        observed: u32,
        policy: Option<&RecentPolicy<R>>,
    ) -> Self {
        let Some(policy) = policy else {
            return Self { selected: Vec::new(), excluded: 0, outside_window: 0, unknown: observed };
        };
        let mut selection =
            Self { selected: Vec::new(), excluded: 0, outside_window: 0, unknown: observed - sessions.len() as u32 };
        for session in sessions {
            match session.recent.as_ref().map_or(RecentClientDisposition::Unknown, policy.disposition) {
                RecentClientDisposition::Recent => selection.selected.push(session),
                RecentClientDisposition::OutsideWindow => selection.outside_window += 1,
                RecentClientDisposition::Excluded => selection.excluded += 1,
                RecentClientDisposition::Unknown => selection.unknown += 1,
            }
        }
        selection
    }
}
pub(super) fn explain<Row: ActivityFrameEntry, R, Source>(
    frame: &ActivityFrameEvidence<'_, Row, Source>,
    sessions: &[ClientSession<'_, R>],
    observed: u32,
    policy: Option<&RecentPolicy<R>>,
) -> culprit_model::error::Result<SessionCensusRecentClients> {
    let selected = SelectedSessions::from_sessions(sessions, observed, policy);
    let coverage = coverage(frame, sessions, observed, policy.is_some());
    let groups = groups(selected.selected.iter().copied());
    let available_groups = groups.len() as u32;
    let grouped_sessions = selected.selected.len() as u32;
    let requests = groups.values().map(|group| group.requests).sum::<u32>();
    let entries_limited = groups.len() > MAX_PRESENTED_CLIENT_GROUPS;
    let excluded = policy.map_or(&[][..], |policy| policy.excluded_programs);
    let mut limitations = limitations(coverage, excluded);
    if entries_limited {
        limitations.push(t!(
            "view.session_census.groups.limit.presentation",
            presented = format::digits(MAX_PRESENTED_CLIENT_GROUPS.to_string()),
            available = format::digits(available_groups.to_string())
        ));
    }
    Ok(SessionCensusRecentClients {
        window_ms: policy.map_or(0, |policy| policy.window_ms),
        reported_label_policy: policy.map_or_else(String::new, |policy| policy.reported_label_policy.into()),
        source: view_source(frame, coverage, grouped_sessions, selected.unknown)?,
        coverage,
        observed_sessions: observed,
        excluded_sessions: selected.excluded,
        outside_window_sessions: selected.outside_window,
        unknown_sessions: selected.unknown,
        groups: SessionCensusClientGroups {
            title: t!("view.session_census.recent.title"),
            summary: t!(
                "view.session_census.recent.summary",
                selected = format::digits(grouped_sessions.to_string()),
                observed = format::digits(observed.to_string()),
                requests = format::digits(requests.to_string()),
                excluded = format::digits(selected.excluded.to_string()),
                older = format::digits(selected.outside_window.to_string()),
                unknown = format::digits(selected.unknown.to_string())
            ),
            limitations,
            grouped_sessions,
            ungrouped_sessions: selected.unknown,
            available_groups,
            entries_limited,
            entries: groups
                .into_iter()
                .take(MAX_PRESENTED_CLIENT_GROUPS)
                .map(|(key, group)| entry(key, group, policy))
                .collect(),
        },
    })
}

fn coverage<Row: ActivityFrameEntry, R, Source>(
    frame: &ActivityFrameEvidence<'_, Row, Source>,
    sessions: &[ClientSession<'_, R>],
    observed: u32,
    recency_supported: bool,
) -> RecentClientPopulationCoverage {
    use RecentClientPopulationCoverage::*;
    if !frame.is_qualified() || !frame.read_complete() {
        return UnverifiedOriginalCensus;
    }
    if !recency_supported || (observed > 0 && !sessions.iter().any(|session| session.recent.is_some())) {
        return NativeRecencyUnavailable;
    }
    let context = frame.context();
    if !context.has_qualified_local_owner()
        || (context.target.database().is_some() && context.database_writable.is_none())
    {
        return UnverifiedOriginalCensus;
    }
    if frame.native().population != ActivityPopulation::UserSessionsCurrentRequestsAndBlockers
        || includes_uncovered_database(frame, sessions)
    {
        return OriginalPopulationSubset;
    }
    if !frame.native().coverage.complete_scope {
        return PartialOriginalCensus;
    }
    CompleteOriginalCensus
}
/// A request in this DB can belong to a session whose default DB is elsewhere. Its context is useful,
/// but the selected-DB query never declared a full idle-session census of that other database.
fn includes_uncovered_database<Row: ActivityFrameEntry, R, Source>(
    frame: &ActivityFrameEvidence<'_, Row, Source>,
    sessions: &[ClientSession<'_, R>],
) -> bool {
    let Some(target) = frame.context().target.database() else { return false };
    sessions.iter().any(|session| {
        matches!(&session.facts.key.database,
        SessionClientDatabase::CurrentSession { name, .. } if name.as_deref() != Some(target.database.as_str()))
    })
}

fn limitations(coverage: RecentClientPopulationCoverage, excluded_programs: &[&str]) -> Vec<String> {
    let programs: Vec<String> = excluded_programs.iter().map(ToString::to_string).collect();
    let mut limitations = vec![t!("view.session_census.recent.limit.selection")];
    if !programs.is_empty() {
        limitations.push(t!("view.session_census.recent.limit.labels", programs = format::list(&programs)));
    }
    limitations.extend([
        t!("view.session_census.recent.limit.lifetimes"),
        t!("view.session_census.recent.limit.connections"),
        t!("view.session_census.recent.limit.clocks"),
        t!("view.session_census.limit.client"),
    ]);
    limitations.push(coverage_message(coverage).render());
    limitations
}
fn coverage_message(coverage: RecentClientPopulationCoverage) -> culprit_model::i18n::Message {
    use RecentClientPopulationCoverage::*;
    match coverage {
        CompleteOriginalCensus => culprit_model::message!("view.session_census.recent.coverage.complete"),
        PartialOriginalCensus => culprit_model::message!("view.session_census.recent.coverage.partial"),
        OriginalPopulationSubset => culprit_model::message!("view.session_census.recent.coverage.subset"),
        UnverifiedOriginalCensus => culprit_model::message!("view.session_census.recent.coverage.unverified"),
        NativeRecencyUnavailable => culprit_model::message!("view.session_census.recent.coverage.unavailable"),
    }
}
fn view_source<Row: ActivityFrameEntry, Source>(
    frame: &ActivityFrameEvidence<'_, Row, Source>,
    coverage: RecentClientPopulationCoverage,
    selected: u32,
    unknown: u32,
) -> culprit_model::error::Result<culprit_model::coverage::SourceOutcome> {
    use RecentClientPopulationCoverage::*;
    use culprit_model::coverage::SourceState;
    let state = match (coverage, unknown, selected) {
        (CompleteOriginalCensus, 0, 0) => SourceState::Empty,
        (CompleteOriginalCensus, 0, _) => SourceState::Collected,
        (NativeRecencyUnavailable, _, _) => SourceState::Unavailable,
        _ => SourceState::Partial,
    };
    let reason = if coverage == CompleteOriginalCensus && unknown > 0 {
        culprit_model::message!("view.session_census.recent.coverage.unknown_selection")
    } else {
        coverage_message(coverage)
    };
    Ok(culprit_model::coverage::SourceOutcome {
        source: frame.native().coverage.source_id()?,
        state,
        reason: Some(culprit_model::LocalizedText::new(reason)),
    })
}
