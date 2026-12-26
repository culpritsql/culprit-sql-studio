//! Which databases nobody has read for a while, and why. This only tells it: a server that is too busy is spared on
//! purpose, and what stops every read has a reason of its own that makes the collector unready.
use super::{Schedule, State, readiness::NOTHING_READ};
use crate::service::name_text;
use culprit_model::{
    error::{DatabaseFailure, FailureClass},
    error_detail::CollectionStop,
    format,
    i18n::MessageValue,
    message, t,
};
use culprit_protocol::{FleetCollectionEvent, RestingPool, UnreadCause, UnreadDatabase};
use std::collections::{BTreeMap, BTreeSet};
use tokio::time::Instant;

/// So many are named one by one. The metrics and the saved list have all of them.
const NAMED: usize = 20;

impl State {
    /// The longest first.
    pub(super) fn unread(&self, now: Instant) -> Vec<UnreadDatabase> {
        let Some(watched_since) = self.initialized.filter(|_| self.source_enabled) else { return Vec::new() };
        let mut databases = BTreeMap::<(&str, &str), Vec<&Schedule>>::new();
        for ((target, _), schedule) in &self.schedules {
            databases.entry((target.as_str(), schedule.connection.as_str())).or_default().push(schedule);
        }
        let mut unread = Vec::new();
        for (&(target, connection), schedules) in &databases {
            let answered = schedules.iter().filter_map(|schedule| schedule.last_answer).max();
            let since = answered.unwrap_or(watched_since);
            let usual = schedules.iter().map(|schedule| schedule.maximum_silence).min().unwrap_or_default();
            let cause = self.unread_because(target, connection, schedules);
            let rests = cause.is_none() && schedules.iter().any(|schedule| schedule.rests_by_itself(now));
            if now.saturating_duration_since(since) >= NOTHING_READ.max(usual) && !rests {
                unread.push(self.unread_database(target, connection, since, cause));
            }
        }
        // Nothing of these is scheduled, unless the configuration names their reads itself.
        for connection in &self.unusable {
            let is_known = databases.keys().any(|(_, known)| known == connection);
            if !is_known && now.saturating_duration_since(watched_since) >= NOTHING_READ {
                unread.push(self.unread_database(connection, connection, watched_since, Some(UnreadCause::Unusable)));
            }
        }
        unread.sort_by_key(|database| database.since_ms);
        unread
    }

    fn unread_database(
        &self,
        target: &str,
        connection: &str,
        since: Instant,
        cause: Option<UnreadCause>,
    ) -> UnreadDatabase {
        let since_ms = self.on_the_clock(since);
        UnreadDatabase { target: target.to_owned(), connection: connection.to_owned(), since_ms, cause }
    }

    fn on_the_clock(&self, moment: Instant) -> i64 {
        self.began_ms.saturating_add(moment.saturating_duration_since(self.started).as_millis() as i64)
    }

    /// The sources that the last poll of a database asked for in vain, because they have more than one statement may go
    /// over or answer too slowly. The other sources of the poll are there, so nothing else says it here.
    pub(super) fn unread_sources(&self) -> Vec<String> {
        let mut databases = BTreeMap::<(&str, &str), BTreeSet<&str>>::new();
        for ((target, _), schedule) in &self.schedules {
            if !schedule.unread_sources.is_empty() {
                let sources = databases.entry((target.as_str(), schedule.connection.as_str())).or_default();
                sources.extend(schedule.unread_sources.iter().map(String::as_str));
            }
        }
        let sentence = |((target, connection), sources): (&(&str, &str), &BTreeSet<&str>)| {
            let sources = sources.iter().copied().collect::<Vec<_>>().join(", ");
            t!("collector.ready.sources_unread", database = database_name(target, connection), sources = sources)
        };
        let mut lines = databases.iter().take(NAMED).map(sentence).collect::<Vec<_>>();
        if let Some(others) = databases.len().checked_sub(NAMED).filter(|others| *others > 0) {
            lines.push(t!("collector.ready.more_sources_unread", count = format::count(others as f64)));
        }
        lines
    }

    /// What keeps every read away comes before what the last one met.
    fn unread_because(&self, target: &str, connection: &str, schedules: &[&Schedule]) -> Option<UnreadCause> {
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

/// The sources of a complete poll that a limit of the read kept from answering.
pub(super) fn limited_sources(event: &FleetCollectionEvent) -> BTreeSet<String> {
    let is_limit =
        |stop| matches!(stop, CollectionStop::RowLimit | CollectionStop::ByteLimit | CollectionStop::TimedOut);
    let limited = event.unavailable_sources.iter().filter(|source| source.stopped.is_some_and(is_limit));
    limited.map(|source| source.source.clone()).collect()
}

pub(super) fn failure(class: Option<FailureClass>) -> Option<DatabaseFailure> {
    match class? {
        FailureClass::Database { kind, .. } => Some(kind),
        FailureClass::Io { .. } | FailureClass::Http(_) => None,
    }
}

/// The reason in one word, for the texts and the metric.
fn word(cause: Option<&UnreadCause>) -> &'static str {
    match cause {
        None => "unknown",
        Some(UnreadCause::Unusable) => "unusable",
        Some(UnreadCause::Refused(_)) => "refused",
        Some(UnreadCause::OutboxFull) => "room",
        Some(UnreadCause::NoConnection { .. }) => "no-connection",
        Some(UnreadCause::Stopped { stop, failure }) => match (stop, failure) {
            (CollectionStop::SourceChanged, _) => "changed",
            (CollectionStop::CancellationUnconfirmed, _) => "held",
            (CollectionStop::Pressure, _) => "busy",
            (CollectionStop::PressureUnavailable, _) => "load-unknown",
            (CollectionStop::DatabaseUnavailable, _) => "unavailable",
            (CollectionStop::TimedOut, _) | (_, Some(DatabaseFailure::Timeout)) => "late",
            (_, Some(DatabaseFailure::Permission)) => "denied",
            (_, Some(DatabaseFailure::Unavailable)) => "unreachable",
            _ => "failed",
        },
    }
}

/// A database and the pool that it is in can use one connection.
fn database_name(target: &str, connection: &str) -> String {
    match target == connection {
        true => name_text(connection),
        false => format!("{} ({})", name_text(connection), name_text(target)),
    }
}

fn sentence(database: &UnreadDatabase, now_ms: i64) -> String {
    let UnreadDatabase { target, connection, since_ms, cause } = database;
    let name = database_name(target, connection);
    let reason = match cause {
        Some(UnreadCause::Refused(refusal)) => refusal.message().render(),
        Some(UnreadCause::NoConnection { tried_ms }) => {
            let tried = MessageValue::Timestamp(format::iso_from_epoch(*tried_ms as f64 / 1_000.0));
            message!("collector.ready.no_connection", tried = tried).render()
        }
        cause => {
            message!("collector.ready.unread_reason", reason = MessageValue::keyword(word(cause.as_ref()))).render()
        }
    };
    let waited = format::duration(now_ms.saturating_sub(*since_ms).max(0) as f64);
    t!("collector.ready.database_unread", database = name, waited = waited, reason = reason)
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
    for UnreadDatabase { target, connection, since_ms, cause } in unread {
        let (connection, target) = (super::label(connection), super::label(target));
        let (reason, seconds) = (word(cause.as_ref()), now_ms.saturating_sub(*since_ms).max(0) / 1000);
        writeln!(
            body,
            "culprit_collector_database_unread_seconds{{connection=\"{connection}\",target=\"{target}\",reason=\"{reason}\"}} {seconds}"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
