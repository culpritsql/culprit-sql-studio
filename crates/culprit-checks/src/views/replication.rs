//! Coverage, presentation limits, and labels for original replication evidence.
use culprit_check_kit::replication::Details;
use culprit_model::coverage::{SourceOutcome, SourceState, StateSourceCoverage};
use culprit_model::replication::{
    NativeReplicationSample, ReplicationCondition, ReplicationEntry, ReplicationReference,
};
use culprit_model::{Error, MeasurementScope, Result, format, locate_error, t};
use culprit_protocol::{
    ObservationReadContext, replication_membership::Membership, reports::replication_report::ReplicationReport,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.replication.title"));

pub const MAX_REPLICATION_REPORT_ENTRIES: usize = 256;

pub fn invalid_read() -> Error {
    locate_error!(Error::invalid(t!("view.replication.invalid")), "view.replication.read")
}

pub fn unknown(scope: MeasurementScope) -> Details {
    Details::new(
        scope,
        t!("view.replication.unknown.title"),
        culprit_model::message!("view.replication.unknown.detail"),
    )
}

pub fn condition_label(condition: ReplicationCondition) -> String {
    match condition {
        ReplicationCondition::MovementSuspended => t!("view.replication.condition.movement_suspended"),
        ReplicationCondition::NotSynchronizing => t!("view.replication.condition.not_synchronizing"),
        ReplicationCondition::Disconnected => t!("view.replication.condition.disconnected"),
        ReplicationCondition::ReceiverStopped => t!("view.replication.condition.receiver_stopped"),
        ReplicationCondition::ApplyingStopped => t!("view.replication.condition.applying_stopped"),
        ReplicationCondition::ThreadsStopped => t!("view.replication.condition.threads_stopped"),
        ReplicationCondition::Connecting => t!("view.replication.condition.connecting"),
        ReplicationCondition::SlotInvalid => t!("view.replication.condition.slot_invalid"),
        ReplicationCondition::WalUnreserved => t!("view.replication.condition.wal_unreserved"),
        ReplicationCondition::ReplayPaused => t!("view.replication.condition.replay_paused"),
    }
}

/// Every admitted observation contributes to coverage and condition counts,
/// including rows outside the presentation budget.
pub fn explain<'a, Row: 'a>(
    read: Membership<'a, Row>,
    context: ObservationReadContext,
    max_entries: usize,
    native_limitations: Vec<String>,
    conditions: impl Fn(&'a Row) -> Vec<ReplicationCondition>,
    describe: impl Fn(&'a Row) -> (Details, Option<&'a NativeReplicationSample>),
) -> Result<ReplicationReport> {
    let read_complete = read.complete();
    let mut native_rows = 0;
    let mut limited_scope = false;
    let mut sources = Vec::with_capacity(read.sources().len());
    for (source, count) in read.sources() {
        native_rows += source.records;
        limited_scope |= !source.complete_scope;
        sources.push(outcome(source, count, read_complete)?);
    }
    let rows = read.into_rows();
    let observed_rows = rows.len();
    let bound = max_entries.min(MAX_REPLICATION_REPORT_ENTRIES);
    let entries_limited = observed_rows > bound;
    let (state_rows, entries) = select(rows, bound, conditions, describe)?;
    let limitations = limitations(&context, native_limitations, read_complete, limited_scope, entries_limited);
    Ok(ReplicationReport {
        context,
        sources,
        read_complete,
        native_rows,
        observed_rows: observed_rows as u32,
        state_rows,
        presented_rows: entries.len() as u32,
        entries_limited,
        title: REPORT_TITLE.display(),
        summary: t!(
            "view.replication.summary",
            n = observed_rows,
            count = format::digits(observed_rows.to_string()),
            shown = format::digits(entries.len().to_string())
        ),
        limitations,
        entries,
    })
}

/// Membership already orders unique source and observation keys. Keep only
/// the first bounded group from each tier and render the selected rows once.
fn select<'a, Row: 'a>(
    rows: impl Iterator<Item = ((&'a str, String), &'a Row)>,
    bound: usize,
    conditions: impl Fn(&'a Row) -> Vec<ReplicationCondition>,
    describe: impl Fn(&'a Row) -> (Details, Option<&'a NativeReplicationSample>),
) -> Result<(u32, Vec<ReplicationEntry>)> {
    let mut priority = Vec::new();
    let mut other = Vec::new();
    let mut state_rows = 0;
    for ((source, key), row) in rows {
        let states = conditions(row);
        let selected = if states.is_empty() {
            &mut other
        } else {
            state_rows += 1;
            &mut priority
        };
        if selected.len() < bound {
            selected.push((source, key, row, states));
        }
    }
    let entries = priority
        .into_iter()
        .chain(other)
        .take(bound)
        .map(|(source, observation_key, row, states)| {
            let (details, session) = describe(row);
            if details.conditions != states {
                return Err(invalid_read());
            }
            let reference = ReplicationReference { source: source.to_owned(), observation_key };
            Ok(details.into_entry(reference, session))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((state_rows, entries))
}

fn limitations(
    context: &ObservationReadContext,
    native_limitations: Vec<String>,
    read_complete: bool,
    limited_scope: bool,
    entries_limited: bool,
) -> Vec<String> {
    let mut limitations = vec![
        t!("view.replication.limit.point"),
        t!("view.replication.limit.owner"),
        t!("view.replication.limit.timing"),
        t!("view.replication.limit.topology"),
    ];
    limitations.extend(native_limitations);
    if context.native().is_none() {
        limitations.push(t!("view.replication.limit.collector_clock"));
    } else if context.native().is_some_and(|context| !context.has_qualified_local_owner()) {
        limitations.push(t!("view.replication.limit.origin"));
    }
    if !read_complete {
        limitations.push(t!("view.replication.limit.read"));
    }
    if limited_scope {
        limitations.push(t!("view.replication.limit.source"));
    }
    if entries_limited {
        limitations.push(t!("view.replication.limit.presentation"));
    }
    limitations
}

fn outcome(source: &StateSourceCoverage, rows: usize, read_complete: bool) -> Result<SourceOutcome> {
    let readable = matches!(source.state, SourceState::Collected | SourceState::Partial | SourceState::Empty);
    let incomplete = readable && (!read_complete || rows != source.records as usize);
    let reason = if incomplete {
        Some(culprit_model::message!("view.replication.limit.read"))
    } else if source.error_code.is_some() {
        Some(culprit_model::message!("view.replication.source_error"))
    } else {
        None
    };
    Ok(SourceOutcome {
        source: source.source_id()?,
        state: if incomplete { SourceState::Partial } else { source.state },
        reason: reason.map(culprit_model::LocalizedText::new),
    })
}

#[cfg(test)]
mod tests {
    use super::{MeasurementScope, ReplicationCondition, select, unknown};
    use std::cell::Cell;

    #[test]
    fn only_selected_details_are_rendered_and_must_match_their_classified_state() {
        let classified = Cell::new(0);
        let rendered = Cell::new(0);
        let rows = [false, true, true];
        let ordered = || rows.iter().enumerate().map(|(i, row)| (("source", i.to_string()), row));
        let conditions = |alert: &bool| {
            classified.set(classified.get() + 1);
            alert.then_some(ReplicationCondition::Disconnected).into_iter().collect()
        };
        let (state_rows, entries) = select(ordered(), 1, conditions, |alert| {
            assert!(*alert);
            rendered.set(rendered.get() + 1);
            let mut details = unknown(MeasurementScope::Server);
            details.conditions.push(ReplicationCondition::Disconnected);
            (details, None)
        })
        .unwrap();
        assert_eq!((classified.get(), rendered.get(), state_rows), (3, 1, 2));
        assert_eq!(entries[0].reference.observation_key, "1");
        assert!(select(ordered(), 1, conditions, |_| (unknown(MeasurementScope::Server), None)).is_err());
    }
}
