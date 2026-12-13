//! Bind the native source and keep incompatible definitions out of the same workload.
use super::{
    BTreeMap, CollectedQueryWindowAnalysis, CollectedWindowGap, OriginalProjection, Part, Result, TelemetryRecord,
    invalid, validation,
};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::window::NativeInterval;
use culprit_model::locate_error;
use culprit_protocol::SourcePartition;

type DefinitionKey = (u8, String);
type EncodedDefinition = (DefinitionKey, Vec<u8>);

pub(super) fn qualified(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.source().is_partition_qualified()
        && (original.source().target.database().is_some_and(|database| database.incarnation.is_some())
            || matches!(
                &original.source().partition,
                SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }
            ))
}
pub(super) fn native_interval(original: &dyn OriginalProjection<NativeProjection>) -> Result<Option<NativeInterval>> {
    if original.source().query_history().is_none() {
        return Ok(None);
    }
    validation::capture(original)?;
    Ok(Some(NativeInterval { captured: original.source().captured_range()?, qualified: qualified(original) }))
}

/// Contiguous nonoverlapping intervals can share one workload. Overlaps remain their own visible sections;
/// conflicting definitions cannot become a reconstructed stable plan/text merely because their IDs match.
pub(super) fn chains<'a>(
    parts: Vec<Part<'a>>,
    output: &mut CollectedQueryWindowAnalysis,
) -> Result<Vec<Vec<Part<'a>>>> {
    let mut chains = Vec::new();
    let mut current: Vec<Part<'a>> = Vec::new();
    let mut definitions = BTreeMap::new();
    for part in parts {
        let overlap = current
            .iter()
            .any(|previous| validation::time(&previous.input.interval.until).is_ok_and(|until| until > part.from));
        let conflict = definition_conflict(part.original, &definitions)?;
        let adjacent = current
            .last()
            .is_none_or(|previous| validation::time(&previous.input.interval.until).ok() == Some(part.from));
        if overlap || conflict || !adjacent {
            if overlap {
                let mut originals = current.iter().map(|part| part.input.original.clone()).collect::<Vec<_>>();
                originals.push(part.input.original.clone());
                output.gaps.push(CollectedWindowGap::OverlappingIntervals { originals });
            }
            if conflict {
                let mut originals = current.iter().map(|part| part.input.original.clone()).collect::<Vec<_>>();
                originals.push(part.input.original.clone());
                output.gaps.push(CollectedWindowGap::ConflictingDefinition { originals });
            }
            if !current.is_empty() {
                chains.push(std::mem::take(&mut current));
            }
            definitions.clear();
        }
        remember_definitions(part.original, &mut definitions)?;
        current.push(part);
        if overlap {
            chains.push(std::mem::take(&mut current));
            definitions.clear();
        }
    }
    if !current.is_empty() {
        chains.push(current);
    }
    Ok(chains)
}
fn definition_conflict(
    original: &dyn OriginalProjection<NativeProjection>,
    known: &BTreeMap<DefinitionKey, Vec<u8>>,
) -> Result<bool> {
    for (key, value) in definition_values(original)? {
        if known.get(&key).is_some_and(|previous| previous != &value) {
            return Ok(true);
        }
    }
    Ok(false)
}
fn remember_definitions(
    original: &dyn OriginalProjection<NativeProjection>,
    known: &mut BTreeMap<DefinitionKey, Vec<u8>>,
) -> Result<()> {
    known.extend(definition_values(original)?);
    Ok(())
}
fn definition_values(original: &dyn OriginalProjection<NativeProjection>) -> Result<Vec<EncodedDefinition>> {
    original
        .records()
        .iter()
        .filter_map(|row| match &row.row().record {
            TelemetryRecord::QueryDefinition(query) if query.sql.is_available() => {
                Some(((0, query.id.clone()), serde_json::to_vec(query)))
            }
            TelemetryRecord::PlanDefinition(plan) if plan.plan.is_available() => {
                Some(((1, plan.id.clone()), serde_json::to_vec(plan)))
            }
            _ => None,
        })
        .map(|(key, value)| value.map(|value| (key, value)).map_err(|_| locate_error!(invalid())))
        .collect()
}
