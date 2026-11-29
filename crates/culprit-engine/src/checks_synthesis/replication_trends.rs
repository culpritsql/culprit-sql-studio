//! Indexed, authenticated endpoints yield replayable replication changes. No source connection is involved.
use super::*;
use std::collections::BTreeMap;

type Gauges = BTreeMap<(String, ReplicationGauge), (usize, ReplicationGaugeSample)>;
pub(super) struct ReplicationComparison<'a> {
    before: &'a dyn OriginalProjection,
    after: &'a dyn OriginalProjection,
    previous_index: u16,
    earlier: NativeReadContext,
    later: NativeReadContext,
}

impl<'a> ReplicationComparison<'a> {
    pub fn select(originals: &[&'a dyn OriginalProjection]) -> Result<Option<Self>> {
        let after = *originals.first().ok_or_else(invalid)?;
        let Some(later) = replication_trend_context(after.source()) else { return Ok(None) };
        let window_end = instant(&later.observed_from)?;
        let mut previous = Vec::new();
        for (index, &candidate) in originals.iter().enumerate().skip(1) {
            if candidate.source().source != after.source().source
                || candidate.source().target != after.source().target
                || candidate.source().partition != after.source().partition
            {
                continue;
            }
            let Some(earlier) = replication_trend_context(candidate.source()) else { continue };
            let end = instant(&earlier.observed_until)?;
            if instant(&earlier.observed_from)? <= window_end && end >= window_end {
                return Ok(None);
            }
            if end < window_end
                && window_end.signed_duration_since(end)
                    <= chrono::Duration::minutes(MAX_REPLICATION_COMPARISON_MINUTES)
            {
                previous.push((end, index, candidate, earlier));
            }
        }
        previous.sort_by_key(|entry| entry.0);
        let Some((time, index, before, earlier)) = previous.pop() else { return Ok(None) };
        if previous.last().is_some_and(|entry| entry.0 == time)
            || earlier.database_writable != later.database_writable
            || !complete(before)
            || !complete(after)
        {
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
        budget: &mut OutputBudget,
    ) -> Result<Vec<DerivedChange>> {
        let before = gauges(self.before)?;
        let after = gauges(self.after)?;
        let mut output = Vec::new();
        for (id, (index, sample)) in after {
            let Some((previous_index, earlier)) = before.get(&id) else { continue };
            if !sample.gauge.observed_growth(earlier.value, sample.value) {
                continue;
            }
            let subject =
                if sample.subject.is_empty() { t!("incident.native.channel.default") } else { sample.subject };
            let refs = vec![self.before.reference(*previous_index)?, self.after.reference(index)?];
            let key =
                digest(&serde_json::to_vec(&(refs[0].key()?, refs[1].key()?, sample.gauge)).map_err(|_| invalid())?);
            let mut event = ChangeEvent::new(
                EventKind::Replication,
                EventSource::Scans,
                &key,
                &canonical_time(&self.later.observed_until)?,
                sample.gauge.change(&subject, earlier.value, sample.value),
            );
            event.after = Some(canonical_time(&self.earlier.observed_from)?);
            event.detail = Some(LocalizedText::new(sample.gauge.verification()));
            let mut change = DerivedChange {
                analysis_id: description.analysis_id.clone(),
                display: description.display.clone(),
                // All supported gauges belong to an instance, member or channel, including captures routed via a database.
                database: None,
                change: event,
                inputs: refs,
            };
            change.redact(self.after.source().target.engine());
            budget.admit(&change)?;
            output.push(change);
        }
        Ok(output)
    }
}
fn instant(value: &str) -> Result<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(value).map_err(|_| invalid())
}
fn complete(original: &dyn OriginalProjection) -> bool {
    original.is_read_complete()
        && original.source().observation.snapshot().is_some_and(|snapshot| {
            snapshot.sources.iter().all(|s| {
                s.complete_scope
                    && s.error_code.is_none()
                    && s.stopped.is_none()
                    && matches!(s.state, SourceState::Collected | SourceState::Empty)
            })
        })
}
fn gauges(original: &dyn OriginalProjection) -> Result<Gauges> {
    let mut map = BTreeMap::new();
    for (index, row) in original.records().iter().enumerate() {
        for sample in ReplicationGaugeSample::from_record(original.source(), &row.row().record) {
            let key = (sample.binding.key()?, sample.gauge);
            if map.insert(key, (index, sample)).is_some() {
                return Err(invalid());
            }
        }
    }
    Ok(map)
}
