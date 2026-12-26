//! Group only a consistent session across all its current requests, using one original activity census.
use super::{ActivityFrameEvidence, ClientReports, own_part, shared_part};
use culprit_check_kit::own_session::{OwnSession, RecentPolicy, SessionClient, SessionRow, SessionTimes};
use culprit_model::{ClientName, Counter, UtcInstant, format, plan::ActivityClient, t, time::parse_local_time};
use culprit_protocol::activity::{ActivityFrameEntry, RequestPoint};
use culprit_protocol::own_rows::Lends;
use culprit_protocol::reports::session_census_report::{
    RecentClientDisposition, SessionCensusClientGroup, SessionCensusClientGroups, SessionCensusField as Field,
    SessionClientDatabase, SessionClientGroupKey,
};
use std::collections::BTreeMap;

pub const MAX_PRESENTED_CLIENT_GROUPS: usize = 64;
mod recent;

pub(super) struct ClientObservation<'a, R> {
    facts: SessionFacts<'a>,
    recent: Option<R>,
}

struct ClientSession<'a, R> {
    facts: SessionFacts<'a>,
    requests: u32,
    recent: Option<R>,
}

#[derive(PartialEq, Eq)]
struct SessionFacts<'a> {
    key: SessionClientGroupKey,
    times: SessionTimes<'a>,
    elapsed_ms: Option<&'a str>,
    logical_reads: Option<Counter>,
    writes: Option<Counter>,
}

struct Group<'source, 'session, R> {
    sessions: Vec<&'session ClientSession<'source, R>>,
    requests: u32,
}

/// What one row says of the client that its session belongs to. `None` if the engine can't say.
pub(super) fn observed<'a, Own, Native, Lock, R>(
    row: &'a RequestPoint<Native, Lock>,
    recent: Option<fn(&'a Own, &SessionRow<'a>) -> R>,
) -> Option<ClientObservation<'a, R>>
where
    Own: OwnSession,
    Native: Lends<Own>,
{
    let own = own_part::<Own, _, _>(row)?;
    let shared = shared_part(row);
    let SessionClient { database, times, elapsed_ms } = own.client(&shared)?;
    // Clean the names before they are the key, or two groups with different passwords would look the same.
    let client = row.client.as_ref().map(ActivityClient::shown).unwrap_or_default();
    let library = row.session_context.as_deref()?.client_library.as_ref().map(ClientName::shown);
    let facts = SessionFacts {
        key: SessionClientGroupKey { database, host: client.host, application: client.application, library },
        times,
        elapsed_ms,
        logical_reads: row.session_counters.logical_reads,
        writes: row.session_counters.writes,
    };
    Some(ClientObservation { facts, recent: recent.map(|of| of(own, &shared)) })
}

pub(super) fn explain<'a, Row: ActivityFrameEntry + 'a, R, Source>(
    frame: &ActivityFrameEvidence<'a, Row, Source>,
    project: impl Fn(&'a Row) -> Option<ClientObservation<'a, R>>,
    policy: Option<RecentPolicy<R>>,
) -> culprit_model::Result<ClientReports> {
    let identities = frame.index().by_session();
    let observed = identities.len() as u32;
    let verified = frame.is_qualified() && frame.read_complete();
    let sessions = if verified {
        identities
            .iter()
            .filter(|(identity, _)| frame.has_session_generation_authority(identity))
            .filter_map(|(_, rows)| consistent_session(rows, &project, policy.as_ref()))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    Ok(ClientReports {
        captured: captured(verified, &sessions, observed),
        recent: recent::explain(frame, &sessions, observed, policy.as_ref())?,
    })
}

fn consistent_session<'a, Row: ActivityFrameEntry + 'a, R>(
    rows: &[&'a Row],
    project: &impl Fn(&'a Row) -> Option<ClientObservation<'a, R>>,
    policy: Option<&RecentPolicy<R>>,
) -> Option<ClientSession<'a, R>> {
    let (&first, peers) = rows.split_first()?;
    let ClientObservation { facts, recent } = project(first)?;
    let mut recent = recent.filter(|_| policy.is_some());
    let mut requests = u32::from(first.activity_key().request.is_some());
    for &peer in peers {
        let candidate = project(peer)?;
        if candidate.facts != facts {
            return None;
        }
        recent = match (policy, recent, candidate.recent) {
            (Some(policy), Some(left), Some(right)) => (policy.combine)(left, right),
            _ => None,
        };
        requests += u32::from(peer.activity_key().request.is_some());
    }
    Some(ClientSession { facts, requests, recent })
}

fn groups<'source: 'session, 'session, R: 'session>(
    sessions: impl IntoIterator<Item = &'session ClientSession<'source, R>>,
) -> BTreeMap<&'session SessionClientGroupKey, Group<'source, 'session, R>> {
    let mut groups = BTreeMap::new();
    for session in sessions {
        let group = groups.entry(&session.facts.key).or_insert_with(|| Group { sessions: Vec::new(), requests: 0 });
        group.sessions.push(session);
        group.requests += session.requests;
    }
    groups
}

fn captured<R>(verified: bool, sessions: &[ClientSession<'_, R>], observed: u32) -> SessionCensusClientGroups {
    let groups = groups(sessions);
    let grouped_sessions = groups.values().map(|group| group.sessions.len() as u32).sum::<u32>();
    let grouped_requests = groups.values().map(|group| group.requests).sum::<u32>();
    let ungrouped_sessions = observed - grouped_sessions;
    let available_groups = groups.len() as u32;
    let entries_limited = groups.len() > MAX_PRESENTED_CLIENT_GROUPS;
    let mut limitations = vec![
        t!("view.session_census.groups.limit.population"),
        t!("view.session_census.groups.limit.participants"),
        t!("view.session_census.limit.point"),
        t!("view.session_census.limit.database_ids"),
        t!("view.session_census.limit.client"),
        t!("view.session_census.groups.limit.lifetimes"),
        t!("view.session_census.groups.limit.consistency"),
    ];
    if !verified {
        limitations.push(t!("view.session_census.groups.limit.unverified"));
    }
    if entries_limited {
        limitations.push(t!(
            "view.session_census.groups.limit.presentation",
            presented = format::digits(MAX_PRESENTED_CLIENT_GROUPS.to_string()),
            available = format::digits(available_groups.to_string())
        ));
    }
    SessionCensusClientGroups {
        title: t!("view.session_census.groups.title"),
        summary: t!(
            "view.session_census.groups.summary",
            sessions = grouped_sessions,
            requests = grouped_requests,
            groups = available_groups,
            ungrouped = ungrouped_sessions
        ),
        limitations,
        grouped_sessions,
        ungrouped_sessions,
        available_groups,
        entries_limited,
        entries: groups
            .into_iter()
            .take(MAX_PRESENTED_CLIENT_GROUPS)
            .map(|(key, group)| entry(key, group, None))
            .collect(),
    }
}

fn entry<R>(
    key: &SessionClientGroupKey,
    group: Group<'_, '_, R>,
    policy: Option<&RecentPolicy<R>>,
) -> SessionCensusClientGroup {
    let mut limitations = if group.sessions.iter().any(|session| {
        session.facts.elapsed_ms.is_some_and(|value| value.parse::<i32>().is_ok_and(|native| native < 0))
    }) {
        vec![t!("view.session_census.groups.limit.elapsed")]
    } else {
        Vec::new()
    };
    match &key.database {
        SessionClientDatabase::Backend { .. } => limitations.push(t!("view.session_census.groups.limit.backend")),
        SessionClientDatabase::CurrentDefault { .. } => {
            limitations.push(t!("view.session_census.groups.limit.default_schema"))
        }
        SessionClientDatabase::CurrentSession { .. } => (),
    }
    let observed_sessions = group.sessions.len() as u32;
    let mut fields = vec![
        Field::text(
            "session_database_id",
            t!("view.session_census.field.session_database_id"),
            key.database.native_id().map(str::to_owned),
        ),
        Field::text(
            "session_database_name",
            t!("view.session_census.field.session_database_name"),
            key.database.name().map(str::to_owned),
        ),
        Field::text("host", t!("view.session_census.field.host"), key.host.clone().map(String::from)),
        Field::text(
            "application",
            t!("view.session_census.field.application"),
            key.application.clone().map(String::from),
        ),
        Field::text("library", t!("view.session_census.field.library"), key.library.clone().map(String::from)),
        Field::number(
            "observed_sessions",
            t!("view.session_census.groups.field.sessions"),
            Some(&observed_sessions.to_string()),
        ),
        Field::number(
            "observed_requests",
            t!("view.session_census.groups.field.requests"),
            Some(&group.requests.to_string()),
        ),
        Field::text(
            "database_basis",
            t!("view.session_census.groups.field.database_basis"),
            Some(match &key.database {
                SessionClientDatabase::CurrentSession { .. } => {
                    t!("view.session_census.groups.database.current_session")
                }
                SessionClientDatabase::Backend { .. } => t!("view.session_census.groups.database.backend"),
                SessionClientDatabase::CurrentDefault { .. } => {
                    t!("view.session_census.groups.database.current_default")
                }
            }),
        ),
    ];
    fields.extend(time_fields(&group.sessions));
    fields.extend([
        Field::total(
            "session_logical_reads",
            t!("view.session_census.groups.field.logical_reads"),
            group.sessions.iter().map(|session| session.facts.logical_reads),
        ),
        Field::total(
            "session_writes",
            t!("view.session_census.groups.field.writes"),
            group.sessions.iter().map(|session| session.facts.writes),
        ),
        Field::total(
            "session_age_ms",
            t!("view.session_census.groups.field.elapsed"),
            group.sessions.iter().map(|session| Counter::parse(session.facts.elapsed_ms?).ok()),
        ),
    ]);
    if let Some(policy) = policy {
        let details = group.sessions.iter().filter_map(|session| session.recent.as_ref()).collect::<Vec<_>>();
        (policy.append_fields)(&mut fields, &details);
    }
    SessionCensusClientGroup {
        key: key.clone(),
        observed_sessions,
        observed_requests: group.requests,
        limitations,
        fields,
    }
}

/// A partial set of session clocks cannot establish the earliest or latest time for the group.
fn complete_time<T: Ord>(mut values: impl Iterator<Item = Option<T>>, select: impl Fn(T, T) -> T) -> Option<T> {
    let first = values.next()??;
    values.try_fold(first, |current, next| Some(select(current, next?)))
}

/// A clock without its zone, before the text the server sent.
fn local_clock(text: &str) -> Option<(impl Ord, &str)> {
    Some((parse_local_time(text)?, text))
}

fn time_fields<R>(sessions: &[&ClientSession<'_, R>]) -> Vec<Field> {
    match sessions.first().map(|session| session.facts.times) {
        Some(SessionTimes::OffsetFree { .. }) => {
            let login = complete_time(
                sessions.iter().map(|session| match session.facts.times {
                    SessionTimes::OffsetFree { login, .. } => local_clock(login),
                    _ => None,
                }),
                std::cmp::min,
            )
            .map(|(_, text)| text.to_owned());
            let end = complete_time(
                sessions.iter().map(|session| match session.facts.times {
                    SessionTimes::OffsetFree { last_end, .. } => last_end.and_then(local_clock),
                    _ => None,
                }),
                std::cmp::max,
            )
            .map(|(_, text)| text.to_owned());
            vec![
                Field::text("earliest_login", t!("view.session_census.groups.field.earliest_login"), login),
                Field::text("latest_end", t!("view.session_census.groups.field.latest_end"), end),
            ]
        }
        Some(SessionTimes::BackendUtc { .. }) => {
            let started = complete_time(
                sessions.iter().map(|session| match session.facts.times {
                    SessionTimes::BackendUtc { started } => UtcInstant::parse(started).ok(),
                    _ => None,
                }),
                std::cmp::min,
            );
            vec![Field::text(
                "earliest_backend_start_utc",
                t!("view.session_census.groups.field.backend_start"),
                started.map(UtcInstant::into_string),
            )]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests;
