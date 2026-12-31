//! Native capability, body and final checks share the caller's single ReadSession.
use super::*;
use crate::agent_jobs::capture::AgentInventory;
use crate::agent_jobs::{
    AgentAuthority, AgentRow, MAX_SERVICES as MAX_MSSQL_AGENT_SERVICES, MssqlAgentAccess, MssqlAgentCapability,
    MssqlAgentContext, MssqlAgentContextBound, MssqlAgentJobsMetadata, MssqlAgentMetadataRecheck, MssqlAgentObject,
};
use crate::declared_read::ReadRoute;
use crate::read_contract;
use crate::{AzureDatabaseAuthority, SqlServerVersion, agent_jobs, rights};
use culprit_model::{
    Digest, SourceFailure, StateSourceCoverage, UtcInstant,
    coverage::{SourcePart, WhyPartial},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext, Sample, SourcePartition,
    list_parts::places_of_each, slow_source,
};
use std::time::Duration;

#[derive(Clone, Copy)]
pub enum ReadSubject<'a> {
    Selected(&'a CollectionSubject),
    Connected,
}

impl<'a> ReadSubject<'a> {
    fn selected(self) -> Option<&'a CollectionSubject> {
        match self {
            Self::Selected(subject) => Some(subject),
            Self::Connected => None,
        }
    }

    fn route(self) -> ReadRoute {
        match self {
            Self::Selected(_) => ReadRoute::Selected,
            Self::Connected => ReadRoute::OptInScan,
        }
    }
}
pub async fn capture<R: SqlServerSession>(
    io: &mut R,
    subject: ReadSubject<'_>,
    budget: &CollectionBudget,
    host: &str,
    port: u16,
) -> Result<AgentInventory> {
    let platform = crate::instance::observe(io).await?;
    let generation = io.connection_generation();
    let version = SqlServerVersion::from_native(platform.edition, platform.major)?;
    if !agent_jobs::available(version, subject.route()) {
        return Err(unsupported());
    }
    if version.is_azure_database() {
        if matches!(subject, ReadSubject::Selected(CollectionSubject::Shared { .. })) {
            return Err(unsupported());
        }
        let read = azure_not_applicable(io, host, port, platform, subject).await?;
        ensure_generation(io, generation)?;
        return Ok(read);
    }
    if matches!(subject, ReadSubject::Selected(CollectionSubject::Database)) {
        return Err(unsupported());
    }
    let before = platform.context(io).await?.ok_or_else(unsupported)?;
    let from = platform.observed_at;
    let target = CollectionTarget::Shared(before.identity.clone());
    if matches!(subject,ReadSubject::Selected(expected) if !expected.accepts(&target)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let edition = version.edition.get();
    let original_authority = instance_authority(&before)?;
    let partition =
        SourcePartition::InstanceLocal { member: Some(before.identity.clone()), epoch: Some(before.capture_epoch()?) };
    if version.engine_edition().is_express() {
        let (after, until) = crate::instance::read(io).await?;
        ensure_generation(io, generation)?;
        if before != after {
            return Err(CollectionStop::SourceChanged.error());
        }
        let read = not_applicable(target, partition, from, until, version);
        return verify_declared(read, subject, original_authority, instance_authority(&after)?);
    }
    crate::resources::reads::instance_admission::admit_instance_resources(io).await.map_err(ReadError::into_error)?;
    let initial = layout::read(io, edition, before.major).await;
    let (mut metadata, initial_error) = match initial {
        Ok(metadata) => (metadata, None),
        Err(error) if terminal(&error) => return Err(error),
        Err(error) => {
            let access = if error.code == ErrorCode::PermissionDenied {
                MssqlAgentAccess::PermissionDenied
            } else {
                MssqlAgentAccess::Unreported
            };
            (layout::unavailable(edition, before.major, access), Some(error.code))
        }
    };
    crate::resources::reads::instance_admission::admit_instance_resources(io).await.map_err(ReadError::into_error)?;
    let mut rows = Vec::new();
    let mut sources = Vec::new();
    let context_before =
        read_context(io, &metadata, MssqlAgentContextBound::Before, &mut rows, budget.max_snapshot_rows).await?;
    let final_context_rows =
        u32::from(metadata.available(MssqlAgentObject::Sessions) || metadata.available(MssqlAgentObject::Services));
    let room = budget.max_snapshot_rows.saturating_sub(rows.len() as u32).saturating_sub(final_context_rows);
    // The history comes last, because it's the longest. The driver keeps its session after one statement that ran out of
    // time, and none after two, and the questions at the end need it.
    let families = [Family::Jobs, Family::Steps, Family::History];
    let time_limit = Duration::from_millis(budget.statement_timeout_ms.into());
    let mut too_slow = false;
    for (family, places) in families.into_iter().zip(places_of_each(room, families.map(Family::limit))) {
        if too_slow {
            sources.push(slow_source::not_asked(family.source()));
            continue;
        }
        let connection = io.connection_generation();
        let (outcome, values) = match read_family(io, &metadata, family, context_before.point(), places).await {
            Ok(read) => read,
            Err(error) => {
                let reason = crate::session::missing_reason(error.clone());
                let goes_on = io.still_holds(connection);
                too_slow = true;
                (slow_source::gap(family.source(), &reason, time_limit, goes_on).ok_or(error)?, vec![])
            }
        };
        if family == Family::History {
            metadata.history_limit = places.max(1);
        }
        sources.push(outcome);
        rows.extend(values);
    }
    match initial_error {
        Some(error_code) => metadata.recheck = MssqlAgentMetadataRecheck::Unavailable { error_code },
        None => {
            metadata.recheck = match layout::read(io, edition, before.major).await {
                Ok(final_metadata) if same_layout(&final_metadata, &metadata) => MssqlAgentMetadataRecheck::Unchanged,
                Ok(_) => MssqlAgentMetadataRecheck::Changed,
                Err(error) if terminal(&error) => return Err(error),
                Err(error) => MssqlAgentMetadataRecheck::Unavailable { error_code: error.code },
            };
        }
    }
    let context_after = if metadata.recheck == MssqlAgentMetadataRecheck::Unchanged {
        read_context(io, &metadata, MssqlAgentContextBound::After, &mut rows, budget.max_snapshot_rows).await?
    } else {
        ContextRead::NotRead
    };
    let (after, until) = crate::instance::read(io).await?;
    ensure_generation(io, generation)?;
    if before != after {
        return Err(CollectionStop::SourceChanged.error());
    }
    sources.push(context_coverage(&metadata, &context_before, &context_after));
    if metadata.recheck != MssqlAgentMetadataRecheck::Unchanged {
        for source in &mut sources {
            if matches!(source.state, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty) {
                *source = source.clone().with_part(Some(SourcePart::Because(WhyPartial::LeftOut)));
            }
        }
    }
    let read = AgentInventory {
        context: NativeReadContext {
            target,
            partition,
            database_writable: None,
            observed_from: from,
            observed_until: until,
        },
        metadata,
        sources,
        observations: rows,
    };
    verify_declared(read, subject, original_authority, instance_authority(&after)?)
}

fn instance_authority(owner: &crate::instance::Context) -> Result<AgentAuthority> {
    Ok(AgentAuthority::Instance { member: owner.identity.clone(), epoch: Digest::parse(&owner.capture_epoch()?)? })
}

fn azure_authority(database: &culprit_model::DatabaseIdentity, physical_guid: String) -> Result<AgentAuthority> {
    Ok(AgentAuthority::AzureDatabase {
        database: AzureDatabaseAuthority {
            logical_guid: database.incarnation.clone().ok_or_else(invalid_data)?,
            physical_guid,
        },
    })
}

fn verify_declared(
    read: AgentInventory,
    subject: ReadSubject<'_>,
    original: AgentAuthority,
    current: AgentAuthority,
) -> Result<AgentInventory> {
    let (read, witness) = read.bind(original, subject.selected())?;
    witness.recheck(
        &read_contract::context(&read.context)?,
        &current,
        read.metadata.version()?,
        &UtcInstant::parse(&read.context.observed_until)?,
    )?;
    Ok(read)
}

fn same_layout(before: &MssqlAgentJobsMetadata, after: &MssqlAgentJobsMetadata) -> bool {
    before.engine_edition == after.engine_edition
        && before.major_version == after.major_version
        && before.availability == after.availability
        && before.visibility == after.visibility
        && before.capabilities == after.capabilities
}

#[derive(Clone, Copy, PartialEq)]
enum Family {
    Jobs,
    Steps,
    History,
}
impl Family {
    fn object(self) -> MssqlAgentObject {
        match self {
            Self::Jobs => MssqlAgentObject::Jobs,
            Self::Steps => MssqlAgentObject::Steps,
            Self::History => MssqlAgentObject::History,
        }
    }
    fn source(self) -> &'static str {
        match self {
            Self::Jobs => agent_jobs::JOBS,
            Self::Steps => agent_jobs::STEPS,
            Self::History => agent_jobs::HISTORY,
        }
    }
    fn limit(self) -> u32 {
        match self {
            Self::Jobs => MAX_JOB_ROWS,
            Self::Steps => MAX_STEP_ROWS,
            Self::History => MAX_HISTORY_ROWS,
        }
    }
    fn decode(self, row: &NativeRow) -> Result<AgentRow> {
        match self {
            Self::Jobs => decode::job(row),
            Self::Steps => decode::step(row),
            Self::History => decode::history(row),
        }
    }
}
async fn read_family<R: SqlServerSession>(
    io: &mut R,
    metadata: &MssqlAgentJobsMetadata,
    family: Family,
    before: Option<&MssqlAgentContext>,
    limit: u32,
) -> Result<(StateSourceCoverage, Vec<Sample<AgentRow>>)> {
    if !metadata.available(family.object()) {
        return Ok((unavailable_source(family.source(), metadata.capability(family.object()).unwrap()), vec![]));
    }
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let knows_failures = metadata.available(MssqlAgentObject::History);
    let session =
        before.and_then(|point| point.session.as_ref()).filter(|_| metadata.available(MssqlAgentObject::Activity));
    let query = match family {
        Family::Jobs => sql::jobs(session.is_some(), knows_failures),
        Family::Steps => sql::steps(knows_failures),
        Family::History => sql::history(),
    };
    let mut parameters = vec![SqlParameter::Integer(i64::from(limit) + 1)];
    if family == Family::Jobs
        && let Some(session) = session
    {
        parameters.push(SqlParameter::Integer(session.session_id.parse().map_err(|_| invalid_data())?));
    }
    let result =
        io.query(&query, parameters, limit as usize + 1).await.map_err(ReadError::into_error).and_then(|rows| {
            let limited = rows.len() > limit as usize;
            let of = rows.first().map(|row| optional_integer(row, sql::ALL_ROWS)).transpose()?.flatten();
            let part = limited.then(|| SourcePart::FirstRows { of: of.and_then(|of| u64::try_from(of).ok()) });
            let (mut values, mut refused) = (Vec::new(), None);
            for row in rows.into_iter().take(limit as usize) {
                let entry = family.decode(&row).and_then(|entry| entry.into_sample().map_err(|_| invalid_data()));
                let sample = match entry {
                    Ok(sample) => sample,
                    // One entry that nobody understands doesn't cost the others.
                    Err(error) => {
                        refused = Some(error);
                        continue;
                    }
                };
                if let AgentRow::Job(point) = &sample.row {
                    let matches_selected_session = point.activity.as_ref().is_none_or(|actual| {
                        session.is_some_and(|expected| expected.session_id == actual.agent_session_id)
                    });
                    if !matches_selected_session {
                        return Err(CollectionStop::SourceChanged.error());
                    }
                }
                values.push(sample);
            }
            match refused {
                Some(error) if values.is_empty() => Err(error),
                Some(_) => Ok((Some(SourcePart::Because(WhyPartial::NotUnderstood)), values)),
                None => Ok((part, values)),
            }
        });
    match result {
        Ok((part, values)) => {
            // Every job is there, but nobody knows which of them run now.
            let without_activity = (family == Family::Jobs)
                .then(|| denied(metadata, [MssqlAgentObject::Activity, MssqlAgentObject::Sessions]))
                .flatten();
            // Agent and its cleanup jobs remove older records, and no catalog view says up to where.
            let old = (family == Family::History).then_some(SourcePart::Because(WhyPartial::KeptHistory));
            let count = values.len() as u32;
            let coverage = StateSourceCoverage::collected(family.source().into(), count).with_part(part.or(old));
            Ok((coverage.with_failure(without_activity), values))
        }
        Err(error) if terminal(&error) => Err(error),
        Err(error) => Ok((
            StateSourceCoverage::unavailable(
                family.source().into(),
                SourceFailure::of(&error, &needed(family.object())),
                Some(CollectionStop::from_error(&error)),
            ),
            vec![],
        )),
    }
}
enum ContextRead {
    NotRead,
    Failed(SourceFailure),
    Observed(Box<MssqlAgentContext>),
}
impl ContextRead {
    fn point(&self) -> Option<&MssqlAgentContext> {
        if let Self::Observed(point) = self { Some(point) } else { None }
    }
    fn failure(&self) -> Option<SourceFailure> {
        if let Self::Failed(failure) = self { Some(failure.clone()) } else { None }
    }
}
async fn read_context<R: SqlServerSession>(
    io: &mut R,
    metadata: &MssqlAgentJobsMetadata,
    bound: MssqlAgentContextBound,
    rows: &mut Vec<Sample<AgentRow>>,
    limit: u32,
) -> Result<ContextRead> {
    if !metadata.available(MssqlAgentObject::Sessions) && !metadata.available(MssqlAgentObject::Services) {
        return Ok(ContextRead::NotRead);
    }
    if rows.len() >= limit as usize {
        return Err(CollectionStop::RowLimit.error());
    }
    let native =
        io.query(&sql::context(metadata), vec![], MAX_MSSQL_AGENT_SERVICES).await.map_err(ReadError::into_error);
    let point = match native.and_then(|rows| decode::context(&rows, bound)) {
        Ok(point) => point,
        Err(error) if terminal(&error) => return Err(error),
        Err(error) => return Ok(ContextRead::Failed(SourceFailure::of(&error, rights::AGENT_JOBS.named))),
    };
    rows.push(AgentRow::Context(point.clone()).into_sample()?);
    Ok(ContextRead::Observed(Box::new(point)))
}
fn context_coverage(
    metadata: &MssqlAgentJobsMetadata,
    before: &ContextRead,
    after: &ContextRead,
) -> StateSourceCoverage {
    let count = u32::from(before.point().is_some()) + u32::from(after.point().is_some());
    let denied = || denied(metadata, [MssqlAgentObject::Sessions, MssqlAgentObject::Services]);
    let failure = before.failure().or_else(|| after.failure()).or_else(denied);
    if count == 0 {
        let failure = failure.unwrap_or_else(|| ErrorCode::Unsupported.into());
        return StateSourceCoverage::unavailable(agent_jobs::CONTEXT.into(), failure, None);
    }
    let complete = metadata.available(MssqlAgentObject::Sessions)
        && metadata.available(MssqlAgentObject::Services)
        && before.point().zip(after.point()).is_some_and(|(before, after)| {
            !before.services_limited
                && !after.services_limited
                && !before.services.is_empty()
                && !after.services.is_empty()
                && before.session.is_some()
                && before.session == after.session
        })
        && metadata.recheck == MssqlAgentMetadataRecheck::Unchanged;
    let part = (!complete && failure.is_none()).then_some(SourcePart::Because(WhyPartial::LeftOut));
    StateSourceCoverage::collected(agent_jobs::CONTEXT.into(), count).with_part(part).with_failure(failure)
}
/// The right that the login lacks for the first of these that the server refuses.
fn denied(metadata: &MssqlAgentJobsMetadata, objects: [MssqlAgentObject; 2]) -> Option<SourceFailure> {
    let mut asked = objects.into_iter().filter_map(|object| metadata.capability(object));
    let refused = asked.find(|capability| capability.access == MssqlAgentAccess::PermissionDenied)?;
    Some(SourceFailure::missing(&needed(refused.object)))
}
/// What a login needs for this one object.
fn needed(object: MssqlAgentObject) -> Vec<String> {
    match object {
        MssqlAgentObject::Services => rights::SERVER_SERVICES.named.iter().map(ToString::to_string).collect(),
        table => vec![format!("SELECT ON {}", table.native_name())],
    }
}
fn unavailable_source(source: &str, capability: &MssqlAgentCapability) -> StateSourceCoverage {
    let failure = if capability.access == MssqlAgentAccess::PermissionDenied {
        SourceFailure::missing(&needed(capability.object))
    } else {
        ErrorCode::Unsupported.into()
    };
    StateSourceCoverage::unavailable(source.into(), failure, None)
}
fn terminal(error: &Error) -> bool {
    stops_remaining_reads(error) || CollectionStop::from_error(error) == CollectionStop::RowLimit
}
async fn azure_not_applicable<R: SqlServerSession>(
    io: &mut R,
    host: &str,
    port: u16,
    before: crate::instance::Observation,
    subject: ReadSubject<'_>,
) -> Result<AgentInventory> {
    let (database, physical) = crate::database_identity::read_azure(io).await?.history_identity(host, port)?;
    let (after_database, after_physical) =
        crate::database_identity::read_azure(io).await?.history_identity(host, port)?;
    let after = crate::instance::observe(io).await?;
    if before.edition != after.edition
        || before.major != after.major
        || database != after_database
        || physical != after_physical
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let original = azure_authority(&database, physical)?;
    let current = azure_authority(&after_database, after_physical)?;
    let version = SqlServerVersion::from_native(before.edition, before.major)?;
    let read = not_applicable(database.into(), SourcePartition::Target, before.observed_at, after.observed_at, version);
    verify_declared(read, subject, original, current)
}
fn not_applicable(
    target: CollectionTarget,
    partition: SourcePartition,
    from: String,
    until: String,
    version: SqlServerVersion,
) -> AgentInventory {
    AgentInventory {
        context: NativeReadContext {
            target,
            partition,
            database_writable: None,
            observed_from: from,
            observed_until: until,
        },
        metadata: layout::unavailable(version.edition.get(), version.major.get(), MssqlAgentAccess::NotApplicable),
        sources: agent_jobs::SOURCES
            .into_iter()
            .map(|source| StateSourceCoverage::not_applicable(source.into()))
            .collect(),
        observations: vec![],
    }
}

fn ensure_generation<R: SqlServerSession>(io: &R, original: Option<u64>) -> Result<()> {
    if original.is_some() && original != io.connection_generation() {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
