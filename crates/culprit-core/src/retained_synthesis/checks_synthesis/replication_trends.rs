//! Indexed, authenticated endpoints yield replayable replication changes. No source connection is involved.
use super::{
    ChangeEvent, DerivedChange, EventKind, EventSource, LocalizedText, OriginalProjection, OutputBudget,
    ReplicationHistory, ReplicationReadings, Result, RetainedAccess, capacity, invalid, replication_scope_complete,
    replication_trend_context,
};
use crate::evidence::NativeProjection;
use culprit_model::locate_error;
use culprit_model::t;
use culprit_model::{plan::digest, time::canonical_time};
use culprit_protocol::replication_pressure::ReplicationMeasurement;
use culprit_protocol::{
    NativeReadContext,
    derived_diagnosis::{DerivedChangeEvaluation, DerivedDiagnosisDescription},
};

pub(super) struct ReplicationComparison<'a> {
    before: &'a dyn OriginalProjection<NativeProjection>,
    after: &'a dyn OriginalProjection<NativeProjection>,
    previous_index: u16,
    earlier: NativeReadContext,
    later: NativeReadContext,
}

impl<'a> ReplicationComparison<'a> {
    pub fn select(originals: &[&'a dyn OriginalProjection<NativeProjection>]) -> Result<Option<Self>> {
        let after = *originals.first().ok_or_else(|| locate_error!(invalid()))?;
        let Some(later) = replication_trend_context(after.source()) else { return Ok(None) };
        let history = ReplicationHistory::select(
            after.source(),
            originals.iter().enumerate().skip(1).map(|(index, original)| (index, original.source())),
        )?;
        let Some(&index) = history.preceding.first() else { return Ok(None) };
        let before = originals[index];
        let earlier = replication_trend_context(before.source()).ok_or_else(|| locate_error!(invalid()))?;
        if !complete(before) || !complete(after) {
            return Ok(None);
        }
        Ok(Some(Self { before, after, earlier, later, previous_index: u16::try_from(index).map_err(|_| capacity())? }))
    }
    pub fn evaluation(&self) -> Result<DerivedChangeEvaluation> {
        Ok(DerivedChangeEvaluation::Replication {
            previous_input: self.previous_index,
            current_input: 0,
            observed_after: canonical_time(&self.earlier.observed_from)?,
            observed_until: canonical_time(&self.later.observed_until)?,
        })
    }
    pub fn project(
        &self,
        description: &DerivedDiagnosisDescription,
        engine: RetainedAccess<'_>,
        budget: &mut OutputBudget,
    ) -> Result<Vec<DerivedChange>> {
        let before = gauges(self.before)?;
        let after = gauges(self.after)?;
        let mut output = Vec::new();
        for (key, sample) in after.iter() {
            let Some(earlier) = before.get(key) else { continue };
            if !key.gauge.observed_growth(earlier.value, sample.value) {
                continue;
            }
            let subject =
                if sample.subject.is_empty() { t!("incident.native.channel.default") } else { sample.subject.clone() };
            let refs = vec![self.before.reference(earlier.row)?, self.after.reference(sample.row)?];
            let event_key = digest(
                &serde_json::to_vec(&(refs[0].key()?, refs[1].key()?, key.gauge))
                    .map_err(|_| locate_error!(invalid()))?,
            );
            let mut event = ChangeEvent::new(
                EventKind::Replication,
                EventSource::Scans,
                &event_key,
                &canonical_time(&self.later.observed_until)?,
                key.gauge.change(&subject, earlier.value, sample.value),
            );
            event.after = Some(canonical_time(&self.earlier.observed_from)?);
            event.detail = Some(LocalizedText::new(key.gauge.verification()));
            let mut change = DerivedChange {
                analysis_id: description.analysis_id.clone(),
                display: description.display.clone(),
                // All supported gauges belong to an instance, member or channel, including captures routed via a database.
                database: None,
                change: event,
                inputs: refs,
            };
            change.redact_for_grammar(engine.owner().grammar());
            budget.admit(&change)?;
            output.push(change);
        }
        Ok(output)
    }
}
fn complete(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.is_read_complete() && replication_scope_complete(original.source())
}
fn gauges(original: &dyn OriginalProjection<NativeProjection>) -> Result<ReplicationReadings> {
    ReplicationReadings::from_records(original.source(), original.records().iter().map(|row| &row.row().record))
}
