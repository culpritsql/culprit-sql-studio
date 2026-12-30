//! What nobody has read of a database for a while, and why. This only tells it: a server that is too busy is spared on
//! purpose, and what stops every read has a reason of its own that makes the collector unready.
use super::{Schedule, State, readiness::NOTHING_READ};
use crate::service::name_text;
use culprit_model::{
    SourceState,
    error::{DatabaseFailure, FailureClass},
    error_detail::CollectionStop,
    format,
    i18n::MessageValue,
    message, t,
};
use culprit_protocol::{DiagnosisRefusal, FleetCollectionEvent, MissingRead, RestingPool, UnreadCause, UnreadDatabase};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::Instant;

/// So many are named one by one. The metrics and the saved list have all of them.
const NAMED: usize = 20;

/// Its target and its connection. A database and the pool that it is in can use one connection.
type Database<'a> = (&'a str, &'a str);

struct Gap {
    missing: MissingRead,
    since_ms: i64,
    cause: Option<UnreadCause>,
}

/// Nothing of the last polls of a database could be used, so its incidents stand still.
#[derive(Clone, Debug, PartialEq)]
pub struct Standstill {
    /// The first of these polls, on the clock of the collector's machine.
    pub since_ms: i64,
    /// What the newest of them met.
    pub why: DiagnosisRefusal,
}

impl State {
    /// The worst first, and among those the longest. Whatever is missing of a database, only the worst is told.
    pub(super) fn unread(&self, now: Instant) -> Vec<UnreadDatabase> {
        let Some(watched_since) = self.initialized.filter(|_| self.source_enabled) else { return Vec::new() };
        let databases = by_database(self.offered());
        // What is held isn't tried, and it has a reason of its own.
        let looks = by_database(self.readable().filter(|(_, schedule)| schedule.finds_incidents));
        let mut unread = Vec::new();
        for (&database, schedules) in &databases {
            let looks = looks.get(&database).map_or(&[][..], Vec::as_slice);
            let is_watched = schedules.iter().any(|schedule| schedule.finds_incidents);
            let gap = self
                .nothing_read(database, schedules, watched_since, now)
                .or_else(|| self.stands_still(database).filter(|_| is_watched))
                .or_else(|| self.nobody_looks(database, looks, watched_since, now))
                .or_else(|| self.limited_sources(schedules, now));
            unread.extend(gap.map(|gap| self.unread_database(database, is_watched, gap)));
        }
        // Nothing of these is scheduled, unless the configuration names their reads itself.
        for connection in &self.unusable {
            let is_known = databases.keys().any(|(_, known)| known == connection);
            if !is_known && now.saturating_duration_since(watched_since) >= NOTHING_READ {
                let cause = Some(UnreadCause::Unusable);
                let gap = Gap { missing: MissingRead::Everything, since_ms: self.on_the_clock(watched_since), cause };
                unread.push(self.unread_database((connection, connection), true, gap));
            }
        }
        unread.sort_by_key(|database| (order(&database.missing), database.since_ms));
        unread
    }

    fn nothing_read(
        &self,
        database: Database<'_>,
        schedules: &[&Schedule],
        watched_since: Instant,
        now: Instant,
    ) -> Option<Gap> {
        let answered = schedules.iter().filter_map(|schedule| schedule.last_answer).max();
        let since = answered.unwrap_or(watched_since);
        let cause = self.unread_because(database, schedules);
        let rests = cause.is_none() && schedules.iter().any(|schedule| schedule.rests_by_itself(now));
        let is_long = now.saturating_duration_since(since) >= NOTHING_READ.max(shortest_silence(schedules));
        let since_ms = self.on_the_clock(since);
        (is_long && !rests).then_some(Gap { missing: MissingRead::Everything, since_ms, cause })
    }

    fn stands_still(&self, (_, connection): Database<'_>) -> Option<Gap> {
        let Standstill { since_ms, why } = self.standstills.get(connection)?.clone();
        Some(Gap { missing: MissingRead::Diagnoses, since_ms, cause: Some(UnreadCause::Unused { why }) })
    }

    /// The read that looks for incidents was tried, and it has shown nothing for longer than its schedule allows. The
    /// other reads of such a database may all be answered.
    fn nobody_looks(
        &self,
        database: Database<'_>,
        looks: &[&Schedule],
        watched_since: Instant,
        now: Instant,
    ) -> Option<Gap> {
        let seen = looks.iter().filter_map(|look| look.last_native_observation).max();
        let tried = looks.iter().filter_map(|look| look.last_attempt).max();
        // A read that waits for room in the outbox doesn't fail.
        let since = seen.max(self.room_refused).unwrap_or(watched_since);
        let is_long = now.saturating_duration_since(since) > shortest_silence(looks);
        let rests = looks.iter().any(|look| look.rests_by_itself(now));
        (tried > seen && is_long && !rests).then(|| {
            let cause = self.unread_because(database, looks);
            Gap { missing: MissingRead::Incidents, since_ms: self.on_the_clock(since), cause }
        })
    }

    fn unread_database(&self, (target, connection): Database<'_>, is_watched: bool, gap: Gap) -> UnreadDatabase {
        let Gap { missing, since_ms, cause } = gap;
        UnreadDatabase {
            target: target.to_owned(),
            connection: connection.to_owned(),
            missing,
            incidents_unseen: is_watched,
            since_ms,
            cause,
        }
    }

    /// The sources that a read has had nothing of for longer than its schedule allows, with the reason of the first one.
    fn limited_sources(&self, schedules: &[&Schedule], now: Instant) -> Option<Gap> {
        let mut sources = BTreeMap::<&str, &Limited>::new();
        for schedule in schedules {
            let limited = schedule.limited_sources.0.iter();
            let is_long = |limited: &Limited| now.saturating_duration_since(limited.since) > schedule.maximum_silence;
            sources.extend(
                limited.filter(|(_, limited)| is_long(limited)).map(|(source, limited)| (source.as_str(), limited)),
            );
        }
        let Limited { since, stop } = sources.values().min_by_key(|limited| limited.since)?;
        let cause = Some(UnreadCause::Stopped { stop: *stop, failure: None });
        let missing = MissingRead::Sources(sources.keys().map(|source| (*source).to_owned()).collect());
        Some(Gap { missing, since_ms: self.on_the_clock(*since), cause })
    }

    fn on_the_clock(&self, moment: Instant) -> i64 {
        self.began_ms.saturating_add(moment.saturating_duration_since(self.started).as_millis() as i64)
    }

    /// What keeps every read away comes before what the last one met.
    fn unread_because(&self, (target, connection): Database<'_>, schedules: &[&Schedule]) -> Option<UnreadCause> {
        if self.unusable.contains(connection) {
            return Some(UnreadCause::Unusable);
        }
        if let Some(stop) = schedules.iter().find_map(|schedule| self.held_back(target, schedule)) {
            return Some(UnreadCause::Stopped { stop, failure: None });
        }
        if self.outbox_limit.is_some() {
            return Some(UnreadCause::OutboxFull);
        }
        let last = schedules.iter().max_by_key(|schedule| schedule.last_attempt)?;
        let tried = last.last_attempt?;
        if let Some(refusal) = &last.refused {
            return Some(UnreadCause::Refused(refusal.clone()));
        }
        match last.stopped? {
            CollectionStop::SourceNotReady => None,
            CollectionStop::NoConnection => Some(UnreadCause::NoConnection { tried_ms: self.on_the_clock(tried) }),
            stop => Some(UnreadCause::Stopped { stop, failure: last.failure }),
        }
    }
}

impl Schedule {
    /// Its server answered and nothing went wrong since, and the next read isn't allowed yet.
    fn rests_by_itself(&self, now: Instant) -> bool {
        let went_well = self.stopped.is_none_or(CollectionStop::is_only_early);
        self.last_answer.is_some() && went_well && self.rests_until.is_some_and(|until| until > now)
    }
}

/// The worst comes first.
fn order(missing: &MissingRead) -> u8 {
    match missing {
        MissingRead::Everything => 0,
        MissingRead::Diagnoses => 1,
        MissingRead::Incidents => 2,
        MissingRead::Sources(_) => 3,
    }
}

fn by_database<'a>(
    schedules: impl Iterator<Item = (&'a str, &'a Schedule)>,
) -> BTreeMap<Database<'a>, Vec<&'a Schedule>> {
    let mut databases = BTreeMap::<_, Vec<_>>::new();
    for (target, schedule) in schedules {
        databases.entry((target, schedule.connection.as_str())).or_default().push(schedule);
    }
    databases
}

/// How long the most frequent of these reads may show nothing.
fn shortest_silence(schedules: &[&Schedule]) -> Duration {
    schedules.iter().map(|schedule| schedule.maximum_silence).min().unwrap_or_default()
}

/// By its name, each source that a limit of the read kept from answering. The other sources are there, so nothing else
/// says it.
#[derive(Clone, Default)]
pub(super) struct LimitedSources(pub(super) BTreeMap<String, Limited>);

#[derive(Clone)]
pub(super) struct Limited {
    /// The first complete read that had nothing of it.
    pub(super) since: Instant,
    stop: CollectionStop,
}

impl LimitedSources {
    /// What a complete read lacks. A source that it doesn't name is there again.
    pub(super) fn record(&mut self, event: &FleetCollectionEvent, now: Instant) {
        let limited = event.unavailable_sources.iter().filter_map(|source| {
            let nothing_came = source.state == SourceState::Unavailable;
            let stop = source.stopped.filter(|_| nothing_came).filter(|stop| {
                matches!(stop, CollectionStop::RowLimit | CollectionStop::ByteLimit | CollectionStop::TimedOut)
            })?;
            let since = self.0.get(&source.source).map_or(now, |known| known.since);
            Some((source.source.clone(), Limited { since, stop }))
        });
        self.0 = limited.collect();
    }
}

pub(super) fn failure(class: Option<FailureClass>) -> Option<DatabaseFailure> {
    match class? {
        FailureClass::Database { kind, .. } => Some(kind),
        FailureClass::Io { .. } | FailureClass::Http(_) => None,
    }
}

/// The reason in one word, for the texts and the metric.
fn word(missing: &MissingRead, cause: Option<&UnreadCause>) -> &'static str {
    let only_sources = matches!(missing, MissingRead::Sources(_));
    match cause {
        None => "unknown",
        Some(UnreadCause::Unusable) => "unusable",
        Some(UnreadCause::Refused(_)) => "refused",
        Some(UnreadCause::OutboxFull) => "room",
        Some(UnreadCause::NoConnection { .. }) => "no-connection",
        Some(UnreadCause::Unused { why }) => match why {
            DiagnosisRefusal::ClockWentBack => "clock",
            DiagnosisRefusal::HistoryMissing => "history",
            DiagnosisRefusal::Quarantined { .. } => "damaged",
            _ => "rule",
        },
        Some(UnreadCause::Stopped { stop, failure }) => match (stop, failure) {
            (CollectionStop::SourceChanged, _) => "changed",
            (CollectionStop::CancellationUnconfirmed, _) => "held",
            (CollectionStop::Pressure, _) => "busy",
            (CollectionStop::PressureUnavailable, _) => "load-unknown",
            (CollectionStop::DatabaseUnavailable, _) => "unavailable",
            (CollectionStop::RowLimit | CollectionStop::ByteLimit, _) => "too-much",
            (CollectionStop::TimedOut | CollectionStop::AfterSlowPart, _) if only_sources => "too-slow",
            (CollectionStop::TimedOut, _) | (_, Some(DatabaseFailure::Timeout)) => "late",
            (_, Some(DatabaseFailure::Permission)) => "denied",
            (_, Some(DatabaseFailure::Unavailable)) => "unreachable",
            _ => "failed",
        },
    }
}

/// What is missing in one word, for the texts and the metric.
fn missing_word(missing: &MissingRead) -> &'static str {
    match missing {
        MissingRead::Everything => "everything",
        MissingRead::Diagnoses => "diagnoses",
        MissingRead::Incidents => "incidents",
        MissingRead::Sources(_) => "sources",
    }
}

fn sentence(database: &UnreadDatabase, now_ms: i64) -> String {
    let UnreadDatabase { target, connection, missing, incidents_unseen, since_ms, cause } = database;
    let name = match target == connection {
        true => name_text(connection),
        false => format!("{} ({})", name_text(connection), name_text(target)),
    };
    let reason = match cause {
        Some(UnreadCause::Refused(refusal)) => refusal.message().render(),
        Some(UnreadCause::NoConnection { tried_ms }) => {
            let tried = MessageValue::Timestamp(format::iso_from_epoch(*tried_ms as f64 / 1_000.0));
            message!("collector.ready.no_connection", tried = tried).render()
        }
        Some(UnreadCause::Unused { why }) => {
            let reason = MessageValue::keyword(word(missing, cause.as_ref()));
            let rule = why.rule().unwrap_or("unknown").to_owned();
            message!("collector.ready.samples_unused", reason = reason, rule = rule).render()
        }
        cause => {
            let reason = MessageValue::keyword(word(missing, cause.as_ref()));
            message!("collector.ready.unread_reason", reason = reason).render()
        }
    };
    let waited = format::duration(now_ms.saturating_sub(*since_ms).max(0) as f64);
    let text = match missing {
        MissingRead::Everything => {
            t!("collector.ready.database_unread", database = name, waited = waited, reason = reason)
        }
        MissingRead::Diagnoses => {
            let since = MessageValue::Timestamp(format::iso_from_epoch(*since_ms as f64 / 1_000.0));
            message!("collector.ready.incidents_stand_still", database = name, since = since, reason = reason).render()
        }
        MissingRead::Incidents => {
            t!("collector.ready.incidents_unseen", database = name, waited = waited, reason = reason)
        }
        MissingRead::Sources(sources) => {
            let sources = sources.iter().map(|source| name_text(source)).collect::<Vec<_>>().join(", ");
            t!("collector.ready.sources_unread", database = name, sources = sources, waited = waited, reason = reason)
        }
    };
    let unnoticed = match missing {
        MissingRead::Everything if *incidents_unseen => t!("collector.ready.incidents_unseen_too"),
        MissingRead::Sources(_) if *incidents_unseen => t!("collector.ready.source_incidents_unseen"),
        _ => return text,
    };
    format!("{text} {unnoticed}")
}

/// What an operator reads about them, here and beside a running collector.
pub fn sentences(unread: &[UnreadDatabase], now_ms: i64) -> Vec<String> {
    let mut lines = unread.iter().take(NAMED).map(|database| sentence(database, now_ms)).collect::<Vec<_>>();
    if let Some(others) = unread.len().checked_sub(NAMED).filter(|others| *others > 0) {
        lines.push(t!("collector.ready.more_unread", count = format::count(others as f64)));
    }
    lines
}

/// The pools that rest because two of their databases gave no answer. There is one for a server, so all of them are named.
pub fn pool_rest_sentences(pools: &[RestingPool]) -> Vec<String> {
    let sentence = |RestingPool { pool, since, databases: [first, second] }: &RestingPool| {
        message!(
            "collector.pool_rests",
            pool = name_text(pool),
            since = MessageValue::Timestamp(since.clone()),
            first = name_text(first),
            second = name_text(second)
        )
        .render()
    };
    pools.iter().map(sentence).collect()
}

pub(super) fn write_metrics(
    body: &mut impl std::io::Write,
    unread: &[UnreadDatabase],
    now_ms: i64,
) -> std::io::Result<()> {
    for UnreadDatabase { target, connection, missing, incidents_unseen, since_ms, cause } in unread {
        let (connection, target) = (super::label(connection), super::label(target));
        let (reason, missing) = (word(missing, cause.as_ref()), missing_word(missing));
        let seconds = now_ms.saturating_sub(*since_ms).max(0) / 1000;
        write!(body, "culprit_collector_database_unread_seconds{{connection=\"{connection}\",target=\"{target}\",")?;
        write!(body, "missing=\"{missing}\",incidents_unseen=\"{incidents_unseen}\",")?;
        writeln!(body, "reason=\"{reason}\"}} {seconds}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
