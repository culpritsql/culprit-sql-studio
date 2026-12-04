//! Translate concrete adapter scope to Protocol without passing a typed source body through JSON.

use culprit_protocol as protocol;

use crate::{
    Result,
    telemetry::{
        CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext, ObservationReadContext,
        SharedResourceIdentity, SharedResourceKind, SourcePartition,
    },
};

use culprit_model::identity::{SharedResourceIdentity as PortableResource, SharedResourceKind as ResourceKind};

impl From<SharedResourceIdentity> for PortableResource {
    fn from(value: SharedResourceIdentity) -> Self {
        Self {
            engine: value.engine,
            kind: match value.kind {
                SharedResourceKind::Instance => ResourceKind::Instance,
                SharedResourceKind::Pool => ResourceKind::Pool,
                SharedResourceKind::Cluster => ResourceKind::Cluster,
                SharedResourceKind::Node => ResourceKind::Node,
            },
            namespace: value.namespace,
            native: value.native,
        }
    }
}

impl From<CollectionSubject> for protocol::CollectionSubject {
    fn from(value: CollectionSubject) -> Self {
        match value {
            CollectionSubject::Database => Self::Database,
            CollectionSubject::Shared { resource } => Self::Shared { resource: resource.into() },
            CollectionSubject::ConfiguredConnection { connection } => Self::ConfiguredConnection { connection },
        }
    }
}

impl From<CollectionTarget> for protocol::CollectionTarget {
    fn from(value: CollectionTarget) -> Self {
        match value {
            CollectionTarget::Database(database) => Self::Database(database),
            CollectionTarget::Shared(resource) => Self::Shared(resource.into()),
            CollectionTarget::ConfiguredConnection(connection) => Self::ConfiguredConnection(connection),
        }
    }
}

impl From<SourcePartition> for protocol::SourcePartition {
    fn from(value: SourcePartition) -> Self {
        match value {
            SourcePartition::Target => Self::Target,
            SourcePartition::InstanceLocal { member, epoch } => {
                Self::InstanceLocal { member: member.map(Into::into), epoch }
            }
        }
    }
}

impl TryFrom<NativeReadContext> for protocol::NativeReadContext {
    type Error = crate::Error;

    fn try_from(value: NativeReadContext) -> Result<Self> {
        if !value.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let context = Self {
            target: value.target.into(),
            partition: value.partition.into(),
            observed_from: value.observed_from,
            observed_until: value.observed_until,
            database_writable: value.database_writable,
        };
        context.is_valid().then_some(context).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

impl TryFrom<ObservationReadContext> for protocol::ObservationReadContext {
    type Error = crate::Error;

    fn try_from(value: ObservationReadContext) -> Result<Self> {
        if !value.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let context = match value {
            ObservationReadContext::Native { context } => Self::Native { context: Box::new((*context).try_into()?) },
            ObservationReadContext::Collector { observed_from, observed_until } => {
                Self::Collector { observed_from, observed_until }
            }
        };
        context.is_valid().then_some(context).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}
