//! The rows that a check looks at as they are. A live scan asks their read as the collector's capture does, so a new one
//! needs no line here. They come in the session of the scan, because another one could lead to another node. And they come
//! last in it, so a read that has to be stopped costs nothing else.
use super::ScanDriver;
use crate::{
    paged_capture::PageRead,
    reads::{OwnRow, native::invalid, one_node::OneNode},
};
use culprit_model::{
    Coverage, Result,
    limits::{OBSERVE_TIMEOUT, STOP_CONFIRMATION_TIMEOUT, timeout_error},
};
use culprit_protocol::{declared_reads::CheckedRows, saved_scan::ObservedFact, text_query::NoticeRead};
use std::time::Duration;

/// All of them together, also the wait for the end of one that had to be stopped.
const TOGETHER: Duration = OBSERVE_TIMEOUT;

pub(super) async fn read(
    driver: &impl ScanDriver,
    session: &mut OneNode<'_, impl NoticeRead>,
    asked: impl IntoIterator<Item = (PageRead, CheckedRows)>,
    coverage: &mut Coverage,
) -> Vec<ObservedFact<OwnRow>> {
    let mut asked = asked.into_iter().peekable();
    let mut checked = Vec::new();
    if asked.peek().is_none() {
        return checked;
    }
    session.before_deadline().await;
    let end = driver.deadline_in(TOGETHER - STOP_CONFIRMATION_TIMEOUT);
    // Why the others aren't asked. Another login would need more time than they have.
    let mut lost = session.refused().err();
    for (list, rows) in asked {
        let answer = match &lost {
            Some(error) => Err(error.clone()),
            None => {
                let own = Duration::from_millis(list.budget().total_timeout_ms.into());
                let answer = driver.until(end.min(driver.deadline_in(own)), driver.read_list(session, list)).await;
                let was_stopped = answer.is_err();
                let answer = answer.unwrap_or_else(|_| Err(timeout_error()));
                lost = answer.as_ref().err().filter(|_| was_stopped || session.refused().is_err()).cloned();
                answer
            }
        };
        let found = answer.and_then(|(found, ended)| {
            let found: Vec<_> =
                found.into_iter().map(|row| rows.observed(row).ok_or_else(invalid)).collect::<Result<_>>()?;
            coverage.captured(rows.source(), &ended, found.len())?;
            Ok(found)
        });
        match found {
            Ok(found) => checked.extend(found),
            Err(error) => coverage.source_failed(rows.source(), &error),
        }
    }
    checked
}

#[cfg(test)]
mod tests;
