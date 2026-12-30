//! A pair of complete originals grants one exact observation window. Gauge identity includes the
//! engine's native qualifiers, and only the owner may describe an unnamed subject.
use super::{ChangeRows, NativeJobIdentity, OriginalProjection, RetainedRecord, invalid};
use crate::original_projection::SelectedOriginals;
use culprit_model::{
    LocalizedText, Result,
    error_detail::DeliveryProblem,
    events::{ChangeEvent, EventKind, EventSource},
    locate_error,
    time::canonical_time,
};
use culprit_protocol::{
    IncidentDatabaseSelector, capture_digest,
    derived_diagnosis::{DerivedChangeEvaluation, JUDGED_INPUT},
    replication_pressure::{
        ReplicationMeasurement, ReplicationReadings, ReplicationSource, qualified_context, replication_history,
        replication_series,
    },
};

type Original<'a, Row> = &'a OriginalProjection<'a, Row>;

pub(super) struct ReplicationComparison<'a, Row: RetainedRecord> {
    before: Original<'a, Row>,
    after: Original<'a, Row>,
    previous_index: u16,
    observed_after: String,
    observed_until: String,
}

/// The replication capture right before the primary one.
pub fn preceding_replication<'a, Row: RetainedRecord>(
    selection: &SelectedOriginals<'a, Row>,
) -> Result<Option<Original<'a, Row>>>
where
    Row::Source: ReplicationSource<Record = Row>,
{
    let originals = selection.all();
    let candidates = selection.others().map(|(index, original)| (index, original.source()));
    let series = replication_series(selection.primary().source(), candidates)?;
    Ok(series.preceding.first().map(|&index| originals[index]))
}

impl<'a, Row: RetainedRecord> ReplicationComparison<'a, Row>
where
    Row::Source: ReplicationSource<Record = Row>,
{
    pub(super) fn select(selection: &SelectedOriginals<'a, Row>) -> Result<Option<Self>> {
        let after = selection.primary();
        let originals = selection.all();
        let candidates = selection.others().map(|(index, original)| (index, original.source()));
        let history = replication_history(after.source(), candidates)?;
        let Some(&index) = history.preceding.first() else { return Ok(None) };
        let before = originals[index];
        if !before.is_read_complete() || !after.is_read_complete() {
            return Ok(None);
        }
        let earlier = qualified_context(before.source()).ok_or_else(|| locate_error!(invalid()))?;
        let later = qualified_context(after.source()).ok_or_else(|| locate_error!(invalid()))?;
        Ok(Some(Self {
            before,
            after,
            previous_index: u16::try_from(index).map_err(|_| DeliveryProblem::Capacity.error())?,
            observed_after: canonical_time(&earlier.observed_from)?,
            observed_until: canonical_time(&later.observed_until)?,
        }))
    }

    pub(super) fn evaluation(&self) -> DerivedChangeEvaluation {
        DerivedChangeEvaluation::Replication {
            previous_input: self.previous_index,
            current_input: JUDGED_INPUT,
            observed_after: self.observed_after.clone(),
            observed_until: self.observed_until.clone(),
        }
    }

    pub(super) fn project<Identity: NativeJobIdentity>(&self, rows: &mut ChangeRows<'_, Identity>) -> Result<()> {
        let before = gauges(self.before)?;
        let after = gauges(self.after)?;
        // These gauges belong to an instance, member or channel. Whoever looks its reader's target up has to find them.
        let header = self.after.source().replication_header().ok_or_else(|| locate_error!(invalid()))?;
        let database = IncidentDatabaseSelector::of(header.target)?;
        for (key, sample) in after.iter() {
            let Some(earlier) = before.get(key) else { continue };
            if !key.gauge.observed_growth(earlier.value, sample.value) {
                continue;
            }
            let previous = self.before.reference(earlier.row)?;
            let current = self.after.reference(sample.row)?;
            let event_key = capture_digest(&(previous.key()?, current.key()?, key.gauge))?;
            let mut event = ChangeEvent::new(
                EventKind::Replication,
                EventSource::Scans,
                &event_key,
                &self.observed_until,
                key.gauge.change(&sample.subject, earlier.value, sample.value),
            );
            event.after = Some(self.observed_after.clone());
            event.detail = Some(LocalizedText::new(key.gauge.verification()));
            rows.admit(database.as_ref(), event, vec![previous, current])?;
        }
        Ok(())
    }
}

fn gauges<Row: RetainedRecord>(
    original: Original<'_, Row>,
) -> Result<ReplicationReadings<<Row::Source as ReplicationSource>::Gauge>>
where
    Row::Source: ReplicationSource<Record = Row>,
{
    ReplicationReadings::from_records(original.source(), original.records().iter().map(|row| &row.row().record))
}
