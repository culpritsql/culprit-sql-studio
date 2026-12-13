//! SQL Server source authority requires an observed database or shared resource.
use culprit_model::{NativeIdentity, Result};
use culprit_protocol::{CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext};
pub mod population;

pub fn target(target: &CollectionTarget) -> Result<CollectionTarget> {
    match target {
        CollectionTarget::Database(_) | CollectionTarget::Shared(_) => Ok(target.clone()),
        CollectionTarget::ConfiguredConnection(_) => Err(CollectionStop::InvalidPage.error()),
    }
}

pub fn subject(subject: &CollectionSubject) -> Result<CollectionSubject> {
    match subject {
        CollectionSubject::Database | CollectionSubject::Shared { .. } => Ok(subject.clone()),
        CollectionSubject::ConfiguredConnection { .. } => Err(CollectionStop::InvalidPage.error()),
    }
}

pub fn context(context: &NativeReadContext) -> Result<NativeReadContext> {
    if matches!(context.target, CollectionTarget::ConfiguredConnection(_)) {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(context.clone())
}

pub fn local_database(identity: &NativeIdentity) -> Result<crate::LocalDatabaseAuthority> {
    crate::LocalDatabaseAuthority::from_identity(identity)
}
