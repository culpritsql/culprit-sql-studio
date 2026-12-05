//! Field projections between the authenticated Core envelope and the lower read contracts.
use crate::Result;
use crate::telemetry::NativeIdentityExt;
use crate::telemetry::{
    CollectionStop, CollectionSubject, CollectionTarget, NativeIdentity, NativeReadContext, SourcePartition,
};
use culprit_protocol as protocol;

pub fn target(target: &CollectionTarget) -> Result<protocol::CollectionTarget> {
    match target {
        CollectionTarget::Database(_) | CollectionTarget::Shared(_) => Ok(target.clone()),
        CollectionTarget::ConfiguredConnection(_) => Err(CollectionStop::InvalidPage.error()),
    }
}

pub fn subject(subject: &CollectionSubject) -> Result<protocol::CollectionSubject> {
    match subject {
        CollectionSubject::Database | CollectionSubject::Shared { .. } => Ok(subject.clone()),
        CollectionSubject::ConfiguredConnection { .. } => Err(CollectionStop::InvalidPage.error()),
    }
}

pub fn partition(partition: &SourcePartition) -> protocol::SourcePartition {
    match partition {
        SourcePartition::Target => protocol::SourcePartition::Target,
        SourcePartition::InstanceLocal { member, epoch } => {
            protocol::SourcePartition::InstanceLocal { member: member.clone(), epoch: epoch.clone() }
        }
    }
}

pub fn context(context: &NativeReadContext) -> Result<protocol::NativeReadContext> {
    Ok(protocol::NativeReadContext {
        target: target(&context.target)?,
        partition: partition(&context.partition),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        database_writable: context.database_writable,
    })
}

pub fn local_database(identity: &NativeIdentity) -> Result<culprit_mssql::LocalDatabaseAuthority> {
    Ok(culprit_mssql::LocalDatabaseAuthority {
        recovery_epoch: culprit_model::Digest::parse(&identity.key()?)?,
        identity: identity.clone(),
    })
}
