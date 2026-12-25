//! Writes the numbers of the hours that were read, and keeps them within their room. `culprit-checks` decides what
//! counts and what goes first.
use crate::collector::outbox::{
    records::ledger as saved,
    repository::{CaptureTx, JournalRead},
};
use culprit_checks::ledger::{self as rules, DAYS_KEPT, DaysBefore, HoursBefore, LedgerPages, PageSize, Saving, Taken};
use culprit_core::telemetry::CollectionDescription;
use culprit_model::{
    Result,
    ledger::{DayPage, HourPage, UtcDay, UtcHour},
};
use culprit_protocol::OutboxLimits;
use std::collections::{BTreeMap, BTreeSet};

/// How many pages get smaller before the room is measured again.
const SAVINGS_AT_ONCE: usize = 24;

pub(crate) struct SavedPages<'a>(pub &'a JournalRead<'a>);

impl LedgerPages for SavedPages<'_> {
    fn hours(&self, scope: &str, hours: HoursBefore) -> Result<Vec<HourPage>> {
        saved::hours(self.0, scope, hours.before.earlier(hours.hours.into())..hours.before)
    }

    fn days(&self, scope: &str, days: DaysBefore) -> Result<Vec<DayPage>> {
        saved::days(self.0, scope, days.before.earlier(days.days.into())..days.before)
    }
}

/// What is known of the hours that this original's interval is compared with, from each history of its database.
pub(crate) fn to_compare(conn: &JournalRead<'_>, source: &CollectionDescription) -> Result<Vec<HourPage>> {
    let Some(window) = source.query_history().and_then(|history| rules::hours_to_compare(&history.interval)) else {
        return Ok(Vec::new());
    };
    let database = source.target.telemetry_id()?;
    let mut pages = Vec::new();
    for scope in saved::scope_names(conn)?.iter().filter(|scope| rules::is_history_of(&database, scope)) {
        pages.extend(SavedPages(conn).hours(scope, window)?);
    }
    Ok(pages)
}

/// The caller's transaction also saves the result that the numbers come from. The same evidence again changes nothing.
pub(crate) fn save(tx: &CaptureTx<'_>, parts: Vec<HourPage>, journal: &OutboxLimits) -> Result<()> {
    let mut changed = BTreeSet::new();
    for part in parts {
        let newest = newest_hour(tx, &part.scope)?;
        if newest.is_some_and(|newest| part.hour < rules::first_open_hour(newest)) {
            continue;
        }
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
        changed.insert(page.scope);
    }
    for scope in changed {
        close_old_days(tx, &scope)?;
        make_room(tx, &scope, saved::room(saved::scopes(tx)?, journal))?;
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
