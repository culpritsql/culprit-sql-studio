//! Compiler, memory, task and worker observations retain the evidence needed by their own final check.
use super::super::census_scope::CensusScope;
use super::{ActivityReader, HeldProof, HeldRequest, SqlServerSession};
use crate::request_work::{
    compiler::{CompilerLookup, CompilerRead, MAX_FOCUSED_COMPILER_GATEWAYS},
    memory::capture::{GrantLookup, GrantRead},
    task_space::TaskSpaceRead,
    workers::{MAX_WORKER_TASKS, MAX_WORKER_WAITERS, WorkerReadScope, WorkerStarvationRead},
};
use crate::{local_source::Context, row::invalid_data, source_read::definition, statement_texts};
use culprit_model::{
    ObservationBounds, Result,
    coverage::{SourcePart, WhyPartial},
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    CollectionBudget, CollectionStop, LocalResourceReadScope, NativeReadContext, source_read::SourceReadExecutionScope,
};

pub fn compiler_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_FOCUSED_COMPILER_GATEWAYS as u32 + 1,
        max_snapshot_rows: MAX_FOCUSED_COMPILER_GATEWAYS as u32 + 1,
        max_pages: 4,
        page_bytes: 256 * 1024,
        total_bytes: 1024 * 1024,
        max_sql_bytes: 16 * 1024,
        max_queries: 12,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::default()
    })
}

pub struct CompilerProof(Context);

#[async_trait::async_trait]
impl HeldRequest for CompilerLookup {
    type Frame = CompilerRead;
    type Proof = CompilerProof;
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let (owner, read) = reader.capture_focused_compiler_admission(self).await?;
        Ok((read, CompilerProof(owner)))
    }
}

#[async_trait::async_trait]
impl HeldProof for CompilerProof {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, reader: &mut ActivityReader<S>) -> Result<bool> {
        let proof = proof.ok_or_else(invalid_data)?;
        reader.verify_compiler_admission(&proof.0).await
    }
}
/// One load reading precedes the worker batch. The batch brackets its inventory with participant checks.
const WORKER_QUERIES: u32 = super::super::database_context::CHECKED_SOURCE_QUERIES + 1 + 1;
/// Text is optional and last. Nothing follows it if the deadline expires.
pub const MAX_WORKER_QUERIES: u32 = WORKER_QUERIES + statement_texts::MOST_QUERIES;

pub fn worker_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: (MAX_WORKER_TASKS + MAX_WORKER_WAITERS) as u32,
        max_pages: 1,
        page_bytes: 1024 * 1024,
        total_bytes: 4 * 1024 * 1024,
        max_sql_bytes: 4096,
        max_queries: MAX_WORKER_QUERIES,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
        ..CollectionBudget::default()
    })
}

#[async_trait::async_trait]
impl HeldRequest for WorkerReadScope {
    type Frame = WorkerStarvationRead;
    type Proof = ();
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let (point, hidden) = reader.capture_worker_starvation(self).await?;
        let (unread_counts, unfit_rows) = (reader.unread_of_record(), reader.unfit.clone());
        Ok((WorkerStarvationRead { point, hidden, unread_counts, unfit_rows }, ()))
    }
}
pub struct TaskSpaceRequest(pub Option<LocalResourceReadScope>);
pub struct TaskProof {
    owner: Context,
    until: String,
}

#[async_trait::async_trait]
impl HeldRequest for TaskSpaceRequest {
    type Frame = TaskSpaceRead;
    type Proof = TaskProof;
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let captured = match &self.0 {
            Some(scope) => reader.capture_task_space_question(scope).await?,
            None => reader.capture_task_space_telemetry().await?,
        };
        let snapshot = captured.snapshot;
        let context = NativeReadContext {
            target: captured.context.activity.database.clone().into(),
            partition: captured.partition,
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: captured.context.activity.writable,
        };
        if let Some(asked) = &self.0 {
            asked.check_answer(&context, captured.hidden.start())?;
        }
        let proof = TaskProof { owner: captured.context, until: snapshot.observed_until.clone() };
        Ok((
            TaskSpaceRead {
                context,
                snapshot,
                hidden: captured.hidden,
                unread_counts: captured.unread_counts,
                unfit_rows: captured.unfit_rows,
                part: if captured.limited {
                    Some(SourcePart::FirstRows { of: None })
                } else {
                    (!captured.context_complete).then_some(SourcePart::Because(WhyPartial::RequestsGone))
                },
                failure: captured.failure,
            },
            proof,
        ))
    }
}

#[async_trait::async_trait]
impl HeldProof for TaskProof {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, reader: &mut ActivityReader<S>) -> Result<bool> {
        let proof = proof.ok_or_else(invalid_data)?;
        reader.verify_task_space_context(&proof.owner, &proof.until).await
    }
}
pub enum GrantRequest {
    /// Whoever has or awaits memory for a query there.
    Everybody(CensusScope),
    /// One request, and everybody who waits for the same memory.
    About(Box<GrantLookup>),
}
pub struct GrantProof {
    owner: Context,
    scope: CensusScope,
    output_context: Option<NativeReadContext>,
}

#[async_trait::async_trait]
impl HeldRequest for GrantRequest {
    type Frame = GrantRead;
    type Proof = GrantProof;
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let (captured, participants, texts) = match self {
            Self::About(lookup) => {
                let (capture, selected, texts) = Box::pin(reader.capture_grant_participants(lookup)).await?;
                (capture, Some(selected), texts)
            }
            Self::Everybody(scope) => (reader.capture_memory(scope.clone()).await?, None, None),
        };
        let observed_from =
            if participants.is_some() { captured.owner.activity.at.clone() } else { captured.context.at.clone() };
        let context = NativeReadContext {
            observed_from,
            observed_until: captured.context.at,
            ..captured.scope.native_context(&captured.owner, &captured.owner)?
        };
        let hidden = captured.owner.hides(&captured.owner, &[], &context.partition)?;
        let output_context = matches!(self, Self::About(lookup) if lookup.execution.is_some()).then(|| context.clone());
        let proof = GrantProof { owner: captured.owner, scope: captured.scope, output_context };
        Ok((
            GrantRead {
                context,
                complete_scope: captured.complete_scope,
                hidden,
                participants,
                choice: captured.choice,
                grants: captured.observations,
                unread_counts: captured.unread_counts,
                unfit_rows: captured.unfit_rows,
                texts,
            },
            proof,
        ))
    }
}

#[async_trait::async_trait]
impl HeldProof for GrantProof {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, reader: &mut ActivityReader<S>) -> Result<bool> {
        let proof = proof.ok_or_else(invalid_data)?;
        match reader.verify_memory_context(&proof.owner, &proof.scope).await {
            Ok(current) => match &proof.output_context {
                Some(original) => Ok(SourceReadExecutionScope::under(
                    definition(MssqlQuestion::OutputGrantRetention).policy,
                    original,
                )?
                .is_place_of(&current)
                    && ObservationBounds::new(&original.observed_until, &current.observed_until).is_some()),
                None => Ok(true),
            },
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => Ok(false),
            Err(error) => Err(error),
        }
    }
}
