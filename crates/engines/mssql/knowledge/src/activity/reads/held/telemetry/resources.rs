//! Compiler, memory, task and worker observations retain the evidence needed by their own final check.
use super::{ActivityReader, HeldProof, HeldRequest, SqlServerSession, participants::AFTER_A_STOP_QUERIES};
use crate::request_work::{
    compiler::{CompilerLookup, CompilerRead, MAX_FOCUSED_COMPILER_GATEWAYS},
    memory::capture::{GrantLookup, GrantRead},
    task_space::TaskSpaceRead,
    workers::{MAX_WORKER_TASKS, MAX_WORKER_WAITERS, WorkerReadScope, WorkerStarvationRead},
};
use crate::{local_source::Context, row::invalid_data, statement_texts};
use culprit_model::{ObservationBounds, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, LocalResourceReadScope, NativeReadContext};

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
/// Which server it is, asked three times with three queries each, who has its workers, and twice whether they still do.
const WORKER_QUERIES: u32 = 12;
/// What a question about the workers sends at most: 15.
pub const MAX_WORKER_QUERIES: u32 = WORKER_QUERIES + statement_texts::MOST_QUERIES + AFTER_A_STOP_QUERIES;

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

pub struct WorkerProof {
    owner: Context,
    until: String,
}

#[async_trait::async_trait]
impl HeldRequest for WorkerReadScope {
    type Frame = WorkerStarvationRead;
    type Proof = WorkerProof;
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let captured = reader.capture_worker_starvation(self).await?;
        let proof = WorkerProof { owner: captured.owner, until: captured.point.context.observed_until.clone() };
        Ok((WorkerStarvationRead { point: captured.point, unread_counts: reader.unread_of_record() }, proof))
    }
}

#[async_trait::async_trait]
impl HeldProof for WorkerProof {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, reader: &mut ActivityReader<S>) -> Result<bool> {
        let proof = proof.ok_or_else(invalid_data)?;
        reader.verify_worker_starvation(&proof.owner, &proof.until).await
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
            partition: captured.context.source_partition()?,
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: captured.context.activity.writable,
        };
        if self.0.as_ref().is_some_and(|scope| !scope.matches_context(&context)) {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        }
        let proof = TaskProof { owner: captured.context, until: snapshot.observed_until.clone() };
        Ok((
            TaskSpaceRead {
                context,
                snapshot,
                unread_counts: captured.unread_counts,
                complete_scope: !captured.limited && !captured.partly_visible && captured.context_complete,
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
pub struct GrantRequest(pub Option<GrantLookup>);
pub struct GrantProof {
    owner: Context,
    output_context: Option<NativeReadContext>,
}

#[async_trait::async_trait]
impl HeldRequest for GrantRequest {
    type Frame = GrantRead;
    type Proof = GrantProof;
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let (captured, participants, texts) = match &self.0 {
            Some(lookup) => {
                let (capture, selected, texts) = Box::pin(reader.capture_grant_participants(lookup)).await?;
                (capture, Some(selected), texts)
            }
            None => (reader.capture_memory().await?, None, None),
        };
        let observed_from =
            if participants.is_some() { captured.owner.activity.at.clone() } else { captured.context.at.clone() };
        let context = NativeReadContext {
            target: captured.owner.activity.database.clone().into(),
            partition: captured.owner.source_partition()?,
            database_writable: captured.owner.activity.writable,
            observed_from,
            observed_until: captured.context.at,
        };
        let output_context = self.0.as_ref().is_some_and(|lookup| lookup.execution.is_some()).then(|| context.clone());
        let proof = GrantProof { owner: captured.owner, output_context };
        Ok((
            GrantRead {
                context,
                complete_scope: captured.complete_scope,
                participants,
                choice: captured.choice,
                grants: captured.observations,
                unread_counts: captured.unread_counts,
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
        match reader.verify_memory_context(&proof.owner).await {
            Ok(current) => match &proof.output_context {
                Some(original) => Ok(LocalResourceReadScope::from_context(original)?.matches_context(&current)
                    && ObservationBounds::new(&original.observed_until, &current.observed_until).is_some()),
                None => Ok(true),
            },
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => Ok(false),
            Err(error) => Err(error),
        }
    }
}
