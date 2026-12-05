//! Field projections between the authenticated Core envelope and the lower read contracts.
use crate::telemetry::NativeIdentityExt;
use culprit_model::identity as model;
use culprit_protocol as protocol;

use crate::telemetry::{
    CollectionSubject, CollectionTarget, NativeIdentity, NativeReadContext, SharedResourceIdentity, SharedResourceKind,
    SourcePartition, StateSourceCoverage,
};
use crate::{DatabaseIdentity, DatabaseLocation, Result, SourceState};

pub fn native_identity(identity: &NativeIdentity) -> model::NativeIdentity {
    model::NativeIdentity { id: identity.id.clone(), qualifiers: identity.qualifiers.clone() }
}

pub fn database(identity: &DatabaseIdentity) -> model::DatabaseIdentity {
    let location = match &identity.location {
        DatabaseLocation::Server { host, port, instance } => {
            model::DatabaseLocation::Server { host: host.clone(), port: *port, instance: instance.clone() }
        }
        DatabaseLocation::Socket { directory, port } => {
            model::DatabaseLocation::Socket { directory: directory.clone(), port: *port }
        }
        DatabaseLocation::File { path } => model::DatabaseLocation::File { path: path.clone() },
        DatabaseLocation::Unknown => model::DatabaseLocation::Unknown,
    };
    model::DatabaseIdentity {
        engine: identity.engine.clone(),
        database: identity.database.clone(),
        location,
        incarnation: identity.incarnation.clone(),
    }
}

pub fn shared(identity: &SharedResourceIdentity) -> model::SharedResourceIdentity {
    let kind = match identity.kind {
        SharedResourceKind::Instance => model::SharedResourceKind::Instance,
        SharedResourceKind::Pool => model::SharedResourceKind::Pool,
        SharedResourceKind::Cluster => model::SharedResourceKind::Cluster,
        SharedResourceKind::Node => model::SharedResourceKind::Node,
    };
    model::SharedResourceIdentity {
        engine: identity.engine.clone(),
        kind,
        namespace: native_identity(&identity.namespace),
        native: native_identity(&identity.native),
    }
}

pub fn target(target: &CollectionTarget) -> Result<protocol::CollectionTarget> {
    Ok(match target {
        CollectionTarget::Database(identity) => protocol::CollectionTarget::Database(database(identity)),
        CollectionTarget::Shared(identity) => protocol::CollectionTarget::Shared(shared(identity)),
        CollectionTarget::ConfiguredConnection(_) => return Err(crate::telemetry::CollectionStop::InvalidPage.error()),
    })
}

pub fn subject(subject: &CollectionSubject) -> Result<protocol::CollectionSubject> {
    Ok(match subject {
        CollectionSubject::Database => protocol::CollectionSubject::Database,
        CollectionSubject::Shared { resource } => protocol::CollectionSubject::Shared { resource: shared(resource) },
        CollectionSubject::ConfiguredConnection { .. } => {
            return Err(crate::telemetry::CollectionStop::InvalidPage.error());
        }
    })
}

pub fn partition(partition: &SourcePartition) -> protocol::SourcePartition {
    match partition {
        SourcePartition::Target => protocol::SourcePartition::Target,
        SourcePartition::InstanceLocal { member, epoch } => {
            protocol::SourcePartition::InstanceLocal { member: member.as_ref().map(shared), epoch: epoch.clone() }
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

pub fn state(state: SourceState) -> culprit_model::SourceState {
    match state {
        SourceState::Collected => culprit_model::SourceState::Collected,
        SourceState::Empty => culprit_model::SourceState::Empty,
        SourceState::Partial => culprit_model::SourceState::Partial,
        SourceState::Unavailable => culprit_model::SourceState::Unavailable,
        SourceState::NotApplicable => culprit_model::SourceState::NotApplicable,
    }
}

pub fn coverage(source: &StateSourceCoverage) -> culprit_model::StateSourceCoverage {
    culprit_model::StateSourceCoverage {
        source: source.source.clone(),
        state: state(source.state),
        records: source.records,
        complete_scope: source.complete_scope,
        error_code: source.error_code,
        stopped: source.stopped,
    }
}

pub fn local_database(identity: &NativeIdentity) -> Result<culprit_mssql::LocalDatabaseAuthority> {
    Ok(culprit_mssql::LocalDatabaseAuthority {
        recovery_epoch: culprit_model::Digest::parse(&identity.key()?)?,
        identity: native_identity(identity),
    })
}
