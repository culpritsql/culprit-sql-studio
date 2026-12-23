//! Compare cluster-wide SLRU counters using qualified native owners, clocks and reset evidence.
use super::{PostgresSlruCounters, PostgresSlruKind, TransactionMetadataAnswer, invalid};
use culprit_model::{
    CounterTransition, MeasurementContext, MeasurementPeriod, MeasurementScope, MeasurementSource, NativeIdentity,
    ObservationBounds, ResetMarker, Result, SourceState, UtcInstant, time::canonical_time,
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// One cluster-shared counter family, with the exact independent endpoint receipts and native clocks.
/// It does not identify the request or transaction responsible for these operations.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PostgresSlruChange {
    Observed {
        kind: PostgresSlruKind,
        native_name: String,
        scope: MeasurementScope,
        before: Box<DiagnosticEvidenceRef>,
        after: Box<DiagnosticEvidenceRef>,
        before_context: Box<NativeReadContext>,
        after_context: Box<NativeReadContext>,
        observed_from: String,
        observed_until: String,
        stats_reset: String,
        before_state: SourceState,
        after_state: SourceState,
        counters: Vec<PostgresSlruCounterChange>,
    },
    Unavailable {
        kind: PostgresSlruKind,
        reason: PostgresSlruChangeGap,
    },
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PostgresSlruCounterChange {
    /// Documented native pg_stat_slru field, never a query or SAVEPOINT count.
    pub native_name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub before: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after: Option<String>,
    /// None retains missing/decreased fields separately from observed zero changes.
    #[serde(deserialize_with = "Option::deserialize")]
    pub change: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PostgresSlruChangeGap {
    MissingPoint,
    AmbiguousPoint,
    UnreadBody,
    IncompatibleOwner,
    RoleChanged,
    UnorderedClocks,
    UnknownReset,
    ResetChanged,
    ResetClock,
}

/// A recorded endpoint. The host verifies its original capture, row and completeness.
pub struct SlruEndpoint<'a> {
    reference: &'a DiagnosticEvidenceRef,
    context: NativeReadContext,
    rows: &'a [PostgresSlruCounters],
    state: SourceState,
    read_complete: bool,
    from: UtcInstant,
    until: UtcInstant,
}
impl<'a> SlruEndpoint<'a> {
    pub fn new(
        reference: &'a DiagnosticEvidenceRef,
        context: NativeReadContext,
        rows: &'a [PostgresSlruCounters],
        state: SourceState,
        read_complete: bool,
    ) -> Result<Self> {
        let from = UtcInstant::parse(&context.observed_from)?;
        let until = UtcInstant::parse(&context.observed_until)?;
        Ok(Self { reference, context, rows, state, read_complete, from, until })
    }

    pub(super) fn reference(&self) -> &DiagnosticEvidenceRef {
        self.reference
    }

    pub fn collect_bounded<Input>(inputs: &'a [Input], build: impl Fn(&'a Input) -> Result<Self>) -> Result<Vec<Self>> {
        if inputs.len() > culprit_protocol::MAX_SYNTHESIS_CAPTURES {
            return Err(culprit_model::locate_error!(invalid()));
        }
        inputs.iter().map(build).collect()
    }

    pub(super) fn for_answer<'p>(answer: &TransactionMetadataAnswer, points: &'p [Self]) -> Result<Option<&'p Self>> {
        let current =
            answer.observation.as_ref().and_then(|reference| points.iter().find(|point| point.reference == reference));
        if current.is_some_and(|point| point.context != answer.result_context || point.state != answer.source_state) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(current)
    }

    pub(super) fn compare(answer: &TransactionMetadataAnswer, points: &[Self]) -> Result<Vec<PostgresSlruChange>> {
        let mut captures = BTreeSet::new();
        for point in points {
            if !captures.insert(point.reference.capture_ref().key()?) {
                return Err(culprit_model::locate_error!(invalid()));
            }
        }
        let current = Self::for_answer(answer, points)?;
        Ok(PostgresSlruKind::ALL
            .into_iter()
            .map(|kind| {
                comparison(points, current, kind)
                    .unwrap_or_else(|reason| PostgresSlruChange::Unavailable { kind, reason })
            })
            .collect())
    }
}
fn comparison(
    points: &[SlruEndpoint<'_>],
    current: Option<&SlruEndpoint<'_>>,
    kind: PostgresSlruKind,
) -> std::result::Result<PostgresSlruChange, PostgresSlruChangeGap> {
    use PostgresSlruChangeGap as Gap;
    let current = current.ok_or(Gap::MissingPoint)?;
    if !current.read_complete {
        return Err(Gap::UnreadBody);
    }
    let mut candidates =
        points.iter().filter(|point| point.reference.capture != current.reference.capture).collect::<Vec<_>>();
    if candidates.is_empty() {
        return Err(Gap::MissingPoint);
    }
    candidates.retain(|point| point.context.same_local_database_owner(&current.context));
    if candidates.is_empty() {
        return Err(Gap::IncompatibleOwner);
    }
    candidates.retain(|point| {
        point.context.database_writable.is_some()
            && point.context.database_writable == current.context.database_writable
    });
    if candidates.is_empty() {
        return Err(Gap::RoleChanged);
    }
    let (before_point, after_point) = endpoints(&candidates, current)?;
    if !before_point.read_complete || !after_point.read_complete {
        return Err(Gap::UnreadBody);
    }
    let before = before_point.rows.iter().find(|row| row.kind == kind).ok_or(Gap::MissingPoint)?;
    let after = after_point.rows.iter().find(|row| row.kind == kind).ok_or(Gap::MissingPoint)?;
    if before.native_name != after.native_name {
        return Err(Gap::IncompatibleOwner);
    }
    let reset = continued_reset(before, after, before_point, after_point)?;
    Ok(PostgresSlruChange::Observed {
        kind,
        native_name: after.native_name.clone(),
        scope: MeasurementScope::Server,
        before: Box::new(before_point.reference.clone()),
        after: Box::new(after_point.reference.clone()),
        before_context: Box::new(before_point.context.clone()),
        after_context: Box::new(after_point.context.clone()),
        observed_from: before.observed_at.clone(),
        observed_until: after.observed_at.clone(),
        stats_reset: reset,
        before_state: before_point.state,
        after_state: after_point.state,
        counters: counter_changes(before, after),
    })
}

fn continued_reset(
    before: &PostgresSlruCounters,
    after: &PostgresSlruCounters,
    before_point: &SlruEndpoint<'_>,
    after_point: &SlruEndpoint<'_>,
) -> std::result::Result<String, PostgresSlruChangeGap> {
    use PostgresSlruChangeGap as Gap;
    let (Some(first_reset), Some(last_reset)) = (&before.stats_reset, &after.stats_reset) else {
        return Err(Gap::UnknownReset);
    };
    let first_reset = canonical_time(first_reset).map_err(|_| Gap::ResetClock)?;
    let last_reset = canonical_time(last_reset).map_err(|_| Gap::ResetClock)?;
    if !ObservationBounds::new(&before.observed_at, &after.observed_at)
        .is_some_and(|bounds| bounds.has_positive_duration())
    {
        return Err(Gap::UnorderedClocks);
    }
    if ObservationBounds::new(&first_reset, &before.observed_at).is_none()
        || ObservationBounds::new(&last_reset, &after.observed_at).is_none()
    {
        return Err(Gap::ResetClock);
    }
    if first_reset != last_reset {
        return Err(Gap::ResetChanged);
    }
    // Native reset equality is stricter than the shared display-timestamp tolerance.
    // Counter chronology and ownership still use the existing measurement transition owner.
    match measurement(before, &before_point.context)
        .ok_or(Gap::IncompatibleOwner)?
        .counter_transition(&measurement(after, &after_point.context).ok_or(Gap::IncompatibleOwner)?)
    {
        CounterTransition::Continued => Ok(first_reset),
        CounterTransition::Unmarked => Err(Gap::UnknownReset),
        _ => Err(Gap::UnorderedClocks),
    }
}
fn measurement(row: &PostgresSlruCounters, context: &NativeReadContext) -> Option<MeasurementContext> {
    Some(MeasurementContext {
        database: context.target.database()?.clone(),
        source: MeasurementSource::Named("pg_stat_slru".into()),
        population: Some(NativeIdentity::new(&row.native_name)),
        scope: MeasurementScope::Server,
        period: MeasurementPeriod::Cumulative { observed_at: row.observed_at.clone(), hours: None },
        reset: row.stats_reset.clone().map(ResetMarker::At).unwrap_or(ResetMarker::Unknown),
    })
}
fn counter_values(row: &PostgresSlruCounters) -> [(&'static str, Option<String>); 7] {
    [
        ("blks_zeroed", row.blocks_zeroed.clone()),
        ("blks_hit", row.blocks_hit.clone()),
        ("blks_read", row.blocks_read.clone()),
        ("blks_written", row.blocks_written.clone()),
        ("blks_exists", row.blocks_exists.clone()),
        ("flushes", row.flushes.clone()),
        ("truncates", row.truncates.clone()),
    ]
}
fn counter_changes(before: &PostgresSlruCounters, after: &PostgresSlruCounters) -> Vec<PostgresSlruCounterChange> {
    counter_values(before)
        .into_iter()
        .zip(counter_values(after))
        .map(|((name, before), (_, after))| {
            let change = before
                .as_ref()
                .zip(after.as_ref())
                .and_then(|(before, after)| after.parse::<u64>().ok()?.checked_sub(before.parse::<u64>().ok()?))
                .map(|value| value.to_string());
            PostgresSlruCounterChange { native_name: name.into(), before, after, change }
        })
        .collect()
}

fn endpoints<'a, 'p>(
    points: &[&'a SlruEndpoint<'p>],
    current: &'a SlruEndpoint<'p>,
) -> std::result::Result<(&'a SlruEndpoint<'p>, &'a SlruEndpoint<'p>), PostgresSlruChangeGap> {
    use PostgresSlruChangeGap as Gap;
    let earlier = points.iter().copied().filter(|point| point.until <= current.from).collect::<Vec<_>>();
    if let Some(latest) = earlier.iter().map(|point| &point.until).max() {
        let matching = earlier.iter().copied().filter(|point| point.until == *latest).collect::<Vec<_>>();
        return match matching.as_slice() {
            [before] => Ok((*before, current)),
            _ => Err(Gap::AmbiguousPoint),
        };
    }
    let later = points.iter().copied().filter(|point| point.from >= current.until).collect::<Vec<_>>();
    let Some(first) = later.iter().map(|point| &point.from).min() else { return Err(Gap::UnorderedClocks) };
    let matching = later.iter().copied().filter(|point| point.from == *first).collect::<Vec<_>>();
    match matching.as_slice() {
        [after] => Ok((current, *after)),
        _ => Err(Gap::AmbiguousPoint),
    }
}
