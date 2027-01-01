//! Writes the numbers of the hours that were read, and keeps them within their room. `culprit-checks` decides what
//! counts and what goes first.
use crate::collector::outbox::{
    records::ledger as saved,
    repository::{CaptureTx, JournalRead},
};
use culprit_checks::ledger::{self as rules, DAYS_KEPT, DaysBefore, HoursBefore, LedgerPages, PageSize, Saving, Taken};
use culprit_core::{
    retained_synthesis::collected_evidence::{other_members, series_of, server_of},
    telemetry::{CollectionDescription, ExportedRecord, SourceObservation, TelemetryRecord},
};
use culprit_model::{
    Result, UtcInstant,
    error_detail::DeliveryProblem,
    ledger::{DayPage, EarlierPages, HourPage, LedgerMeasure, UtcDay, UtcHour},
    locate_error,
};
use culprit_protocol::{OutboxLimits, blocking::LongRequest};
use std::collections::{BTreeMap, BTreeSet};

/// How many pages get smaller before the room is measured again.
const SAVINGS_AT_ONCE: usize = 24;

/// A saved read with its rows.
type Read<'a> = (&'a CollectionDescription, &'a [ExportedRecord]);

pub(crate) struct SavedPages<'a>(pub &'a JournalRead<'a>);

impl LedgerPages for SavedPages<'_> {
    fn hours(&self, scope: &str, hours: HoursBefore) -> Result<Vec<HourPage>> {
        saved::hours(self.0, scope, hours.before.earlier(hours.hours.into())..hours.before)
    }

    fn days(&self, scope: &str, days: DaysBefore) -> Result<Vec<DayPage>> {
        saved::days(self.0, scope, days.before.earlier(days.days.into())..days.before)
    }
}

/// What an analysis is compared with. A diagnosis has no numbers of its own, so the reads beside it that its incidents came
/// from say which hours belong to them.
pub(crate) fn for_analysis<'r>(
    conn: &JournalRead<'_>,
    (source, rows): Read<'_>,
    beside: impl Iterator<Item = Read<'r>>,
) -> Result<EarlierPages> {
    if !matches!(source.observation, SourceObservation::Diagnostics(_)) {
        return to_compare(conn, source, rows);
    }
    let mut known = EarlierPages::default();
    for (source, rows) in beside.filter(|(source, _)| source.observation.events().is_some()) {
        // Two of the reads can need the same hour.
        for page in of_deadlocks(conn, source, rows)?.hours {
            if !known.hours.contains(&page) {
                known.hours.push(page);
            }
        }
    }
    Ok(known)
}

/// What is known of the hours that this original is compared with or continues, from each history of its database.
pub(crate) fn to_compare(
    conn: &JournalRead<'_>,
    source: &CollectionDescription,
    rows: &[ExportedRecord],
) -> Result<EarlierPages> {
    let database = source.target.telemetry_id()?;
    let scopes = saved::scope_names(conn)?;
    let mut own = scopes.iter().map(String::as_str).filter(|scope| rules::is_history_of(&database, scope));
    if let Some(from) = source.recorded_from(rows.iter().map(|row| &row.record)) {
        let mut earlier = rules::read_earlier(&SavedPages(conn), own, UtcHour::containing(&from))?;
        if let Some(((log, _), report)) = source.logged_parts().zip(source.observation.snapshot()) {
            // The report has other numbers beside those of the log, and they have pages of their own.
            earlier.hours.retain(|page| page.source == log);
            earlier.older.retain(|hours| hours.source == log);
            let reported = of_same_source(conn, source, &report.observed_until)?;
            earlier.hours.extend(reported.hours);
            earlier.days.extend(reported.days);
        }
        return Ok(earlier);
    }
    if let Some(snapshot) = source.observation.snapshot() {
        return of_same_source(conn, source, &snapshot.observed_until);
    }
    if let Some(poll) = source.observation.activity() {
        return of_polls(conn, source, &poll.at);
    }
    if source.observation.events().is_some() {
        return of_deadlocks(conn, source, rows);
    }
    let samples = source.observation.samples();
    let Some(window) = samples.and_then(|read| rules::hours_for_limits(read.from(), read.until())) else {
        return Ok(EarlierPages::default());
    };
    let hours = own.try_fold(Vec::new(), |mut hours, scope| {
        hours.extend(SavedPages(conn).hours(scope, window)?);
        Ok::<_, culprit_model::error::Error>(hours)
    })?;
    Ok(EarlierPages { hours, ..EarlierPages::default() })
}

/// Everything that a source read before about limits, and what the other members of its cluster counted. Most sources know
/// none, and then nothing is read.
fn of_same_source(conn: &JournalRead<'_>, source: &CollectionDescription, until: &str) -> Result<EarlierPages> {
    let scope = source.target.telemetry_id()?;
    let own = series_of(source)?;
    let counts_itself = other_members(source).is_some();
    if !counts_itself && !saved::saved_hours(conn, &scope)?.iter().any(|page| page.source == own) {
        return Ok(EarlierPages::default());
    }
    let until = UtcInstant::parse(until).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
    let today = UtcHour::containing(&until).in_day().0;
    let window = DaysBefore { before: today.earlier(-1), days: DAYS_KEPT };
    let pages = SavedPages(conn);
    let (mut hours, mut days) = (pages.hours(&scope, window.hours())?, pages.days(&scope, window)?);
    // Also of a member that has left the cluster: its last page says what it still read.
    let is_wanted =
        |page: &HourPage| page.source == own || counts_itself && page.measured.contains(&LedgerMeasure::IndexReads);
    hours.retain(&is_wanted);
    days.retain(|page| page.source == own);
    Ok(EarlierPages { hours, days, ..EarlierPages::default() })
}

/// The last day of the polls that saw many sessions wait for the same thing. Most polls see none and save nothing.
fn of_polls(conn: &JournalRead<'_>, source: &CollectionDescription, at: &str) -> Result<EarlierPages> {
    let at = UtcInstant::parse(at).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
    let window = rules::hours_for_crowds(&at);
    let database = source.target.telemetry_id()?;
    let own = series_of(source)?;
    let mut hours = Vec::new();
    if saved::saved_hours(conn, &database)?.iter().any(|page| page.source == own) {
        hours.extend(SavedPages(conn).hours(&database, window)?);
    }
    // What belongs to the server is known from the polls of all its databases.
    if let Some(server) = server_of(source)? {
        hours.extend(SavedPages(conn).hours(&server, window)?);
    }
    hours.retain(|page| page.measured.contains(&LedgerMeasure::WaitingAtOnce));
    Ok(EarlierPages { hours, ..EarlierPages::default() })
}

/// The day before each of these deadlocks. The server and the collector can both have recorded them, so every source of the
/// database counts.
fn of_deadlocks(
    conn: &JournalRead<'_>,
    source: &CollectionDescription,
    rows: &[ExportedRecord],
) -> Result<EarlierPages> {
    let events = rows.iter().filter_map(|row| match &row.record {
        TelemetryRecord::Deadlock(event) => Some(UtcInstant::parse(&event.at)),
        _ => None,
    });
    let at = events.collect::<Result<Vec<_>>>().map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
    let Some(window) = rules::hours_for_deadlocks(&at) else { return Ok(EarlierPages::default()) };
    let mut hours = SavedPages(conn).hours(&source.target.telemetry_id()?, window)?;
    hours.retain(|page| !page.events.is_empty());
    Ok(EarlierPages { hours, ..EarlierPages::default() })
}

/// The caller's transaction also saves the result that the numbers come from. The same evidence again changes nothing.
pub(crate) fn save(tx: &CaptureTx<'_>, parts: Vec<HourPage>, journal: &OutboxLimits) -> Result<()> {
    let mut changed = BTreeSet::new();
    for mut part in parts {
        let newest = newest_hour(tx, &part.scope)?;
        if is_closed(newest, part.hour) {
            continue;
        }
        if newest.is_some_and(|newest| part.hour < rules::first_hour_with_details(newest)) {
            rules::come_without_details(&mut part);
        }
        let hour = part.hour;
        let same_hour = saved::hours(tx, &part.scope, part.hour..UtcHour(part.hour.0 + 1))?;
        let page = match same_hour.into_iter().find(|page| page.source == part.source) {
            None => part,
            Some(mut page) => {
                if rules::take(&mut page, part) == Taken::Unchanged {
                    continue;
                }
                page
            }
        };
        saved::save_hour(tx, &page)?;
        if let Some(newest) = newest.filter(|newest| *newest < hour) {
            forget_details(tx, &page.scope, newest, hour)?;
        }
        changed.insert(page.scope);
    }
    keep_within_room(tx, changed, journal)
}

/// The longest time that polls saw each of these requests of a database run. The caller's transaction also saves what the
/// polls remember from now on. The same run again changes nothing.
pub(crate) fn save_runs<'r>(
    tx: &CaptureTx<'_>,
    database: &str,
    runs: impl Iterator<Item = &'r LongRequest>,
    journal: &OutboxLimits,
) -> Result<()> {
    let scope = rules::scope_of_polls(database);
    let mut changed = BTreeSet::new();
    for run in runs {
        let hour = rules::began_in(&run.seen_at, run.longest_ms);
        if is_closed(newest_hour(tx, &scope)?, hour) {
            continue;
        }
        let page = saved::hours(tx, &scope, hour..UtcHour(hour.0 + 1))?.pop();
        if let Some(page) = rules::with_run(page, &scope, run)? {
            saved::save_hour(tx, &page)?;
            changed.insert(page.scope);
        }
    }
    keep_within_room(tx, changed, journal)
}

/// The day of a closed hour is saved, and it doesn't change any more.
fn is_closed(newest: Option<UtcHour>, hour: UtcHour) -> bool {
    newest.is_some_and(|newest| hour < rules::first_open_hour(newest))
}

fn keep_within_room(tx: &CaptureTx<'_>, changed: BTreeSet<String>, journal: &OutboxLimits) -> Result<()> {
    for scope in changed {
        close_old_days(tx, &scope)?;
        make_room(tx, &scope, saved::room(saved::scopes(tx)?, journal))?;
    }
    Ok(())
}

/// Every hour that is a day old since the newest hour is `now` and no longer `before`.
fn forget_details(tx: &CaptureTx<'_>, scope: &str, before: UtcHour, now: UtcHour) -> Result<()> {
    let first = rules::first_hour_with_details(now);
    let hours = saved::hours(tx, scope, rules::first_hour_with_details(before)..UtcHour(now.0 + 1))?;
    for page in hours.iter().filter(|page| page.hour < first && rules::has_details(page)) {
        let mut page = page.clone();
        rules::forget_details(&mut page, &hours);
        saved::save_hour(tx, &page)?;
    }
    Ok(())
}

fn close_old_days(tx: &CaptureTx<'_>, scope: &str) -> Result<()> {
    let Some(newest) = newest_hour(tx, scope)? else { return Ok(()) };
    let mut days = BTreeMap::<(String, UtcDay), Vec<HourPage>>::new();
    for page in saved::hours(tx, scope, UtcHour(i64::MIN)..rules::first_open_hour(newest))? {
        days.entry((page.source.clone(), page.hour.in_day().0)).or_default().push(page);
    }
    let first = newest.in_day().0.earlier(i64::from(DAYS_KEPT) - 1);
    let is_old = |day| day < first;
    if days.is_empty() && !saved::oldest_day(tx, scope)?.is_some_and(is_old) {
        return Ok(());
    }
    for hours in days.into_values() {
        if let Some(day) = rules::day(hours) {
            saved::close_day(tx, &day)?;
        }
    }
    saved::forget_before(tx, scope, first)?;
    saved::forget_scopes_before(tx, first)
}

fn newest_hour(conn: &JournalRead<'_>, scope: &str) -> Result<Option<UtcHour>> {
    Ok(saved::saved_hours(conn, scope)?.into_iter().map(|page| page.hour).max())
}

fn make_room(tx: &CaptureTx<'_>, scope: &str, room: u64) -> Result<()> {
    while saved::scope_bytes(tx, scope)? > room {
        let mut has_saved = false;
        for _ in 0..SAVINGS_AT_ONCE {
            let pages: Vec<_> = saved::saved_hours(tx, scope)?
                .into_iter()
                .map(|page| PageSize { hour: page.hour, source: page.source, subjects: page.subjects })
                .collect();
            match rules::next_saving(&pages) {
                None => break,
                Some(Saving::Drop { page }) => saved::remove_hour(tx, scope, &page.source, page.hour)?,
                Some(Saving::Thin { page: size, keep }) => {
                    let hour = saved::hours(tx, scope, size.hour..UtcHour(size.hour.0 + 1))?;
                    for mut page in hour.into_iter().filter(|page| page.source == size.source) {
                        rules::thin(&mut page, keep);
                        saved::save_hour(tx, &page)?;
                    }
                }
            }
            has_saved = true;
        }
        // Only now is it known which subjects nobody names any more. Without hours to save, the oldest day goes.
        match (has_saved, saved::oldest_day(tx, scope)?) {
            (true, oldest) => saved::forget_before(tx, scope, oldest.unwrap_or(UtcDay(i64::MIN)))?,
            (false, Some(oldest)) => saved::forget_before(tx, scope, UtcDay(oldest.0 + 1))?,
            (false, None) => return Ok(()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
