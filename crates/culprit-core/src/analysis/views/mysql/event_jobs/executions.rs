use super::{
    JobAcquisitionReference, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionLabel,
    JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionStatus, JobExecutionTime, Result, reference,
};
pub(crate) fn entry(
    row: &crate::Observation,
    acquisition: &JobAcquisitionReference,
    catalog_time_zone: Option<&str>,
) -> Result<Option<JobExecution>> {
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlScheduledEvent(
        point,
    ))) = &row.body
    else {
        return Ok(None);
    };
    let Some(start) = point.last_start() else {
        return Ok(None);
    };
    Ok(Some(JobExecution {
        reference: reference(
            row,
            acquisition,
            JobExecutionIdentity::MysqlLastStart {
                schema: start.schema.to_owned(),
                name: start.name.to_owned(),
                created_without_offset: start.created_without_offset.map(str::to_owned),
                altered_without_offset: start.altered_without_offset.map(str::to_owned),
                started_without_offset: start.started_without_offset.to_owned(),
            },
        ),
        status: JobExecutionStatus::Unknown,
        label: Some(JobExecutionLabel { text: start.label, origin: JobExecutionLabelOrigin::CurrentDefinition }),
        time: JobExecutionTime::EventLocal {
            started_without_offset: start.started_without_offset.to_owned(),
            event_time_zone: start.event_time_zone.map(str::to_owned),
            catalog_time_zone: catalog_time_zone.map(str::to_owned),
        },
        diagnostics: JobExecutionDiagnostics::Unavailable,
        placement: JobExecutionPlacement::NativeLocal,
    }))
}
