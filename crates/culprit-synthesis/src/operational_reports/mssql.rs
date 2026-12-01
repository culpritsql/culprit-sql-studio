use super::*;

pub(super) fn task_space(read: &CapturedOperationalRead) -> Result<LocalSnapshotReport> {
    let (coverage, rows) = single_source(read)?;
    let context = read.context()?;
    let database = context.target.database().ok_or_else(invalid)?;
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid)?;
    let observations = rows
        .iter()
        .map(|row| {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::TaskSpace(point),
            )) = &row.body
            else {
                return Err(invalid());
            };
            if !bounds.contains(&point.observed_at)
                || [&point.before_check, &point.after_check]
                    .into_iter()
                    .flatten()
                    .any(|check| !bounds.contains(&check.observed_at))
                || !point.fits_database_capture(&database.database)
            {
                return Err(invalid());
            }
            Ok(point.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = crate::collected_resources::read_outcome(coverage, observations.len(), read.read_complete)?;
    Ok(LocalSnapshotReport::TaskSpace(Box::new(culprit_checks::task_space::explain(&observations, Some(&source))?)))
}

pub(super) fn request_memory(read: &CapturedOperationalRead) -> Result<LocalSnapshotReport> {
    let context = RequestMemorySnapshot::acquisition_context(&read.description)?;
    let (coverage, rows) = single_source(read)?;
    let observations = rows
        .iter()
        .map(|row| {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::ExecutionGrant(point),
            )) = &row.body
            else {
                return Err(invalid());
            };
            Ok(point.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let source = crate::collected_resources::read_outcome(coverage, observations.len(), read.read_complete)?;
    let report = culprit_checks::request_memory::explain(
        culprit_checks::request_memory::RequestMemoryEvidence { context: &context, observations: &observations },
        Some(&source),
    )?;
    Ok(LocalSnapshotReport::RequestMemory(Box::new(report)))
}

pub(super) fn configured_log_rates(read: &CapturedOperationalRead) -> Result<LocalSnapshotReport> {
    let coverage = required_source(read, CONFIGURED_LOG_RATES_SOURCE)?;
    let point = match rows_for(read, coverage).as_slice() {
        [] => None,
        [row] => match &row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::ConfiguredLogRateLimits(point),
            )) => Some(point.as_ref().clone()),
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    let native = ConfiguredLogRateRead::from_source(&read.description, point)?;
    Ok(LocalSnapshotReport::ConfiguredLogRates(Box::new(culprit_checks::configured_log_rates::explain(
        &native,
        read.read_complete,
    )?)))
}
