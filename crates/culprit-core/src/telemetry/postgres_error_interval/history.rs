use super::*;

/// The header is a discovery key. The authenticated row must still establish the physical owner and statistics reset.
pub fn postgres_error_history_source(source: &CollectionDescription) -> bool {
    matches!(
        diagnostic_original_source_kind(source),
        Some(DiagnosticSourceKind::Provider(ProviderIncidentSource::PostgresDatabase))
    )
}

/// Prefer the latest observed capture. Overlap or out-of-order arrival cannot create another interval over the same activity.
pub fn postgres_error_predecessor<'a>(
    current: &CollectionDescription,
    candidates: impl IntoIterator<Item = (usize, &'a CollectionDescription)>,
) -> Result<Option<usize>> {
    let Some(header) = current.observation.snapshot().filter(|_| postgres_error_history_source(current)) else {
        return Ok(None);
    };
    let start = identity::parse_utc_instant(&header.observed_from)?;
    let mut times = Vec::new();
    for (index, source) in candidates {
        if current.target != source.target
            || current.partition != source.partition
            || current.source != source.source
            || !postgres_error_history_source(source)
        {
            continue;
        }
        let prior = source.observation.snapshot().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        times.push((
            identity::parse_utc_instant(&prior.observed_until)?,
            identity::parse_utc_instant(&prior.observed_from)?,
            index,
        ));
    }
    times.sort_unstable();
    let Some((end, from, index)) = times.pop() else { return Ok(None) };
    Ok((end < start
        && start - end <= chrono::Duration::minutes(MAX_REPLICATION_COMPARISON_MINUTES)
        && times.last().is_none_or(|(older, ..)| *older < from))
    .then_some(index))
}
