//! A pair of event rows must use the exact captures, order and clock of its recorded evaluation.
//! A folded settings event is capture-wide and must not invent a pair of row receipts.
use super::{DerivedChangeEvaluation, DerivedDiagnosisDescription, DerivedInputReference, derived_instant};
use crate::{DiagnosticEvidenceRef, NativeRecordIdentity};
use culprit_model::{derived_diagnosis::DerivedInputRole, events::EventSource};

pub(super) fn valid_settings_window(
    inputs: &[DerivedInputReference],
    previous_input: u16,
    current_input: u16,
    observed_after: &str,
    observed_until: &str,
) -> bool {
    let catalog = |index: u16| {
        inputs
            .get(usize::from(index))
            .filter(|input| input.role == DerivedInputRole::Catalog)
            .and_then(|input| input.catalog.as_ref())
    };
    let (Some(previous), Some(current)) = (catalog(previous_input), catalog(current_input)) else { return false };
    let (Some(after), Some(until)) = (derived_instant(observed_after), derived_instant(observed_until)) else {
        return false;
    };
    let (Some(previous_end), Some(current_start)) =
        (derived_instant(&previous.observed_until), derived_instant(&current.observed_from))
    else {
        return false;
    };
    previous_input != current_input
        && Some(after) == derived_instant(&previous.observed_from)
        && Some(until) == derived_instant(&current.observed_until)
        && after <= previous_end
        && previous_end <= current_start
        && current_start <= until
        && previous_end < until
}

impl DerivedDiagnosisDescription {
    pub fn matches_settings_change(
        &self,
        source: EventSource,
        object: Option<&str>,
        after: Option<&str>,
        at: &str,
        receipts: &[DiagnosticEvidenceRef],
    ) -> bool {
        let mut evaluated = false;
        for evaluation in &self.change_evaluations {
            let DerivedChangeEvaluation::Settings { previous_input, current_input, observed_after, observed_until } =
                evaluation
            else {
                continue;
            };
            evaluated = true;
            if source != EventSource::Scans || after != Some(observed_after.as_str()) || at != observed_until {
                continue;
            }
            match (object, receipts) {
                (None, []) => return true,
                (Some(_), [previous, current])
                    if matches!(previous.native_key, NativeRecordIdentity::Setting { .. })
                        && previous.native_key == current.native_key
                        && self.matches_pair(*previous_input, *current_input, previous, current) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        // A host may supply a capture-level event independently of the built-in comparison.
        !evaluated && receipts.is_empty()
    }

    pub fn matches_replication_change(
        &self,
        after: Option<&str>,
        at: &str,
        receipts: &[DiagnosticEvidenceRef],
    ) -> bool {
        let [previous, current] = receipts else { return false };
        fn source(reference: &DiagnosticEvidenceRef) -> Option<&str> {
            match &reference.native_key {
                NativeRecordIdentity::Replication { source, .. } | NativeRecordIdentity::Operational { source, .. } => {
                    Some(source)
                }
                _ => None,
            }
        }
        source(previous).is_some_and(|name| source(current) == Some(name))
            && previous.stream == current.stream
            && self.change_evaluations.iter().any(|evaluation| {
                let DerivedChangeEvaluation::Replication {
                    previous_input,
                    current_input,
                    observed_after,
                    observed_until,
                } = evaluation
                else {
                    return false;
                };
                after == Some(observed_after.as_str())
                    && at == observed_until
                    && self.matches_pair(*previous_input, *current_input, previous, current)
            })
    }

    fn matches_pair(
        &self,
        previous_input: u16,
        current_input: u16,
        previous: &DiagnosticEvidenceRef,
        current: &DiagnosticEvidenceRef,
    ) -> bool {
        previous.capture != current.capture
            && self.inputs.get(usize::from(previous_input)).is_some_and(|input| input.capture == previous.capture_ref())
            && self.inputs.get(usize::from(current_input)).is_some_and(|input| input.capture == current.capture_ref())
    }
}
