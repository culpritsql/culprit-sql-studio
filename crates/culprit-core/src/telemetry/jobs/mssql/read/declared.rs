//! Preserve the stored Agent envelope while binding its four original sources to the typed contract.
use super::*;
use crate::{
    ObservationBody,
    facts::{EngineFact, MssqlFact, mssql::read_contract},
};
use culprit_model::{UtcInstant, ids::SourceId, time::SourceContinuity};
use culprit_mssql::{agent_jobs as lower, declared_read::ReadRoute};
use culprit_protocol::{CapturedRead, CapturedReadFields, CollectionDescriptionFields, ObservationFrame, Sample};

impl MssqlAgentJobsSnapshot {
    /// Construct the witness from the provider's observed authority, independently of the captured rows.
    pub fn bind_declared(
        &self,
        authority: lower::AgentAuthority,
        selected: Option<&CollectionSubject>,
    ) -> Result<lower::AgentWitness> {
        let context = read_contract::context(&self.context)?;
        let route = if selected.is_some() { ReadRoute::Selected } else { ReadRoute::OptInScan };
        let selected = selected.map(read_contract::subject).transpose()?;
        let scope = lower::AgentScope { authority, metadata: jobs_metadata(&self.metadata) };
        let witness = lower::AgentWitness::bind(context.clone(), scope.clone(), route, selected.as_ref())?;
        let read = self.declared(context, scope)?;
        witness.rows(&read)?;
        Ok(witness)
    }

    fn declared(
        &self,
        context: culprit_protocol::NativeReadContext,
        scope: lower::AgentScope,
    ) -> Result<CapturedRead<lower::AgentJobs>> {
        let rows = self.observations.iter().map(sample).collect::<Result<Vec<_>>>()?;
        let records = u32::try_from(rows.len()).map_err(|_| invalid())?;
        Ok(CapturedReadFields {
            description: CollectionDescriptionFields {
                source: SourceId::parse(lower::JOBS)?,
                target: context.target,
                partition: context.partition,
                continuity: SourceContinuity::Unverified,
                scope,
                observation: ObservationFrame::Snapshot {
                    observed_from: UtcInstant::parse(&context.observed_from)?,
                    observed_until: UtcInstant::parse(&context.observed_until)?,
                    records,
                    sources: self.sources.iter().map(read_contract::coverage).collect(),
                },
            },
            read_complete: true,
            rows,
        })
    }
}

fn sample(value: &crate::Observation) -> Result<Sample<lower::AgentRow>> {
    if !value.is_valid() {
        return Err(invalid());
    }
    let (observed_at, row) = match &value.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentJob(point))) => {
            (point.observed_at.as_str(), lower::AgentRow::Job(job(point)?))
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentStep(point))) => {
            (point.observed_at.as_str(), lower::AgentRow::Step(step(point)?))
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentHistory(point))) => {
            (point.observed_at.as_str(), lower::AgentRow::History(history(point)?))
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentContext(point))) => {
            (point.observed_at.as_str(), lower::AgentRow::Context(context(point)?))
        }
        _ => return Err(invalid()),
    };
    Ok(Sample {
        source: SourceId::parse(value.source.as_str())?,
        key: value.key.clone(),
        observed_at: UtcInstant::parse(observed_at)?,
        row,
    })
}

fn object(value: &MssqlAgentObject) -> lower::MssqlAgentObject {
    match value {
        MssqlAgentObject::Jobs => lower::MssqlAgentObject::Jobs,
        MssqlAgentObject::Steps => lower::MssqlAgentObject::Steps,
        MssqlAgentObject::History => lower::MssqlAgentObject::History,
        MssqlAgentObject::Activity => lower::MssqlAgentObject::Activity,
        MssqlAgentObject::Sessions => lower::MssqlAgentObject::Sessions,
        MssqlAgentObject::Services => lower::MssqlAgentObject::Services,
    }
}

fn access(value: &MssqlAgentAccess) -> lower::MssqlAgentAccess {
    match value {
        MssqlAgentAccess::Available => lower::MssqlAgentAccess::Available,
        MssqlAgentAccess::PermissionDenied => lower::MssqlAgentAccess::PermissionDenied,
        MssqlAgentAccess::Unreported => lower::MssqlAgentAccess::Unreported,
        MssqlAgentAccess::UnsupportedColumns => lower::MssqlAgentAccess::UnsupportedColumns,
        MssqlAgentAccess::NotApplicable => lower::MssqlAgentAccess::NotApplicable,
    }
}

fn capability(value: &MssqlAgentCapability) -> lower::MssqlAgentCapability {
    lower::MssqlAgentCapability {
        object: object(&value.object),
        access: access(&value.access),
        columns_sha256: value.columns_sha256.clone(),
        object_id: value.object_id.clone(),
    }
}

fn availability(value: &MssqlAgentAvailability) -> lower::MssqlAgentAvailability {
    match value {
        MssqlAgentAvailability::Supported => lower::MssqlAgentAvailability::Supported,
        MssqlAgentAvailability::NotApplicable => lower::MssqlAgentAvailability::NotApplicable,
    }
}

fn visibility(value: &MssqlAgentVisibility) -> lower::MssqlAgentVisibility {
    match value {
        MssqlAgentVisibility::Sysadmin => lower::MssqlAgentVisibility::Sysadmin,
        MssqlAgentVisibility::ExplicitSelect => lower::MssqlAgentVisibility::ExplicitSelect,
        MssqlAgentVisibility::Unknown => lower::MssqlAgentVisibility::Unknown,
    }
}

fn metadata_recheck(value: &MssqlAgentMetadataRecheck) -> lower::MssqlAgentMetadataRecheck {
    match value {
        MssqlAgentMetadataRecheck::NotRead => lower::MssqlAgentMetadataRecheck::NotRead,
        MssqlAgentMetadataRecheck::Unchanged => lower::MssqlAgentMetadataRecheck::Unchanged,
        MssqlAgentMetadataRecheck::Changed => lower::MssqlAgentMetadataRecheck::Changed,
        MssqlAgentMetadataRecheck::Unavailable { error_code } => {
            lower::MssqlAgentMetadataRecheck::Unavailable { error_code: *error_code }
        }
    }
}

fn jobs_metadata(value: &MssqlAgentJobsMetadata) -> lower::MssqlAgentJobsMetadata {
    lower::MssqlAgentJobsMetadata {
        engine_edition: value.engine_edition,
        major_version: value.major_version,
        availability: availability(&value.availability),
        visibility: visibility(&value.visibility),
        capabilities: value.capabilities.iter().map(capability).collect(),
        history_limit: value.history_limit,
        recheck: metadata_recheck(&value.recheck),
    }
}

fn job_activity(value: &MssqlAgentJobActivity) -> lower::MssqlAgentJobActivity {
    lower::MssqlAgentJobActivity {
        agent_session_id: value.agent_session_id.clone(),
        requested_without_offset: value.requested_without_offset.clone(),
        request_source: value.request_source.clone(),
        queued_without_offset: value.queued_without_offset.clone(),
        started_without_offset: value.started_without_offset.clone(),
        stopped_without_offset: value.stopped_without_offset.clone(),
        last_executed_step_id: value.last_executed_step_id.clone(),
        last_executed_step_without_offset: value.last_executed_step_without_offset.clone(),
        next_scheduled_without_offset: value.next_scheduled_without_offset.clone(),
    }
}

fn job(value: &MssqlAgentJob) -> Result<lower::MssqlAgentJob> {
    Ok(lower::MssqlAgentJob {
        observed_at: UtcInstant::parse(&value.observed_at)?,
        job_id: value.job_id.clone(),
        name: value.name.clone(),
        enabled: value.enabled,
        start_step_id: value.start_step_id.clone(),
        version_number: value.version_number.clone(),
        created_without_offset: value.created_without_offset.clone(),
        modified_without_offset: value.modified_without_offset.clone(),
        activity: value.activity.as_ref().map(job_activity),
    })
}

fn step(value: &MssqlAgentStep) -> Result<lower::MssqlAgentStep> {
    Ok(lower::MssqlAgentStep {
        observed_at: UtcInstant::parse(&value.observed_at)?,
        job_id: value.job_id.clone(),
        step_id: value.step_id.clone(),
        name: value.name.clone(),
        subsystem: value.subsystem.clone(),
        database_name: value.database_name.clone(),
    })
}

fn history(value: &MssqlAgentHistory) -> Result<lower::MssqlAgentHistory> {
    Ok(lower::MssqlAgentHistory {
        observed_at: UtcInstant::parse(&value.observed_at)?,
        job_id: value.job_id.clone(),
        instance_id: value.instance_id.clone(),
        step_id: value.step_id.clone(),
        stored_step_name: value.stored_step_name.clone(),
        run_status: value.run_status,
        run_date: value.run_date.clone(),
        run_time: value.run_time.clone(),
        run_duration: value.run_duration.clone(),
        sql_message_id: value.sql_message_id.clone(),
        sql_severity: value.sql_severity.clone(),
        retries_attempted: value.retries_attempted.clone(),
        reported_server: value.reported_server.clone(),
    })
}

fn context_bound(value: &MssqlAgentContextBound) -> lower::MssqlAgentContextBound {
    match value {
        MssqlAgentContextBound::Before => lower::MssqlAgentContextBound::Before,
        MssqlAgentContextBound::After => lower::MssqlAgentContextBound::After,
    }
}

fn session(value: &MssqlAgentSession) -> lower::MssqlAgentSession {
    lower::MssqlAgentSession {
        session_id: value.session_id.clone(),
        started_without_offset: value.started_without_offset.clone(),
    }
}

fn service(value: &MssqlAgentService) -> lower::MssqlAgentService {
    lower::MssqlAgentService {
        name: value.name.clone(),
        status: value.status,
        started_with_offset: value.started_with_offset.clone(),
    }
}

fn context(value: &MssqlAgentContext) -> Result<lower::MssqlAgentContext> {
    Ok(lower::MssqlAgentContext {
        observed_at: UtcInstant::parse(&value.observed_at)?,
        bound: context_bound(&value.bound),
        session: value.session.as_ref().map(session),
        services: value.services.iter().map(service).collect(),
        services_limited: value.services_limited,
    })
}
