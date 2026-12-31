//! One selected census population shares the native query, row decoder and before/final authority.
use super::ActivityContext;
use crate::local_source::Context;
use culprit_model::{ActivityScopeBasis, Error, ErrorCode, Result, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{
    CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext, SourcePartition,
    request_work::RequestOrigin,
};

#[derive(Clone, PartialEq, Eq)]
pub enum CensusScope {
    Database,
    Instance(Box<SharedResourceIdentity>),
}
impl CensusScope {
    pub fn from_subject(subject: &CollectionSubject) -> Result<Self> {
        subject.validate()?;
        match subject {
            CollectionSubject::Database => Ok(Self::Database),
            CollectionSubject::Shared { resource }
                if resource.engine == crate::ID && resource.kind == SharedResourceKind::Instance =>
            {
                Ok(Self::Instance(Box::new(resource.clone())))
            }
            _ => Err(unsupported()),
        }
    }
    /// What a question about a request looks at: the same as the poll that saw the request.
    pub fn of_request(origin: &RequestOrigin<'_>) -> Result<Self> {
        match origin.target {
            CollectionTarget::Database(database) if database.engine == crate::ID => Ok(Self::Database),
            CollectionTarget::Shared(resource) => {
                Self::from_subject(&CollectionSubject::Shared { resource: resource.clone() })
            }
            _ => Err(unsupported()),
        }
    }
    pub fn is_database(&self) -> bool {
        matches!(self, Self::Database)
    }
    /// What a row says of a request that works where the question looks.
    pub fn of_a_request(&self) -> ActivityScopeBasis {
        if self.is_database() { ActivityScopeBasis::RequestDatabase } else { ActivityScopeBasis::InstanceMember }
    }
    /// The database that has to have run what a question names. A server runs the statements of all its databases.
    pub fn only_database(&self, connected: u32) -> Option<u32> {
        self.is_database().then_some(connected)
    }
    pub fn native_parameter(&self) -> i64 {
        if self.is_database() { super::CURRENT_DATABASE_SCOPE } else { 0 }
    }
    pub fn validate_authority(&self, context: Option<&Context>, generation: Option<u64>) -> Result<()> {
        let Self::Instance(expected) = self else { return Ok(()) };
        let context = context.ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        if !crate::instance::supports_profile(context.activity.edition, context.activity.major) {
            return Err(unsupported());
        }
        context.require_run()?;
        if context.connection_generation().is_none_or(|generation| generation == 0) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if context.connection_generation() != generation
            || context.instance.as_ref().is_none_or(|observed| observed.identity != **expected)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    pub fn validate_rows<'a>(&self, rows: impl IntoIterator<Item = &'a ActivityScopeBasis>) -> Result<()> {
        let instance_population = !self.is_database();
        if rows.into_iter().any(|scope| (*scope == ActivityScopeBasis::InstanceMember) != instance_population) {
            return Err(crate::row::invalid_data());
        }
        Ok(())
    }
    pub fn validate_initial_frame(&self, context: Option<&Context>, frame: &ActivityContext) -> Result<()> {
        if self.is_database() {
            return Ok(());
        }
        let context = context.ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        if !context.matches_frame(frame) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    pub fn native_context(&self, before: &Context, after: &Context) -> Result<NativeReadContext> {
        let mut context = before.completed(after)?;
        let Self::Instance(expected) = self else { return Ok(context) };
        self.validate_authority(Some(before), before.connection_generation())?;
        self.validate_authority(Some(after), after.connection_generation())?;
        let original = before.instance.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        let completed = after.instance.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        if original != completed {
            return Err(CollectionStop::SourceChanged.error());
        }
        context.target = CollectionTarget::Shared((**expected).clone());
        context.partition = SourcePartition::InstanceLocal {
            member: Some((**expected).clone()),
            epoch: Some(original.capture_epoch()?),
        };
        context.database_writable = None;
        if !context.has_qualified_local_owner() {
            return Err(crate::row::invalid_data());
        }
        Ok(context)
    }
}
fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        activity::reads::held::database_context::fixture::row,
        instance::fixture::{epoch, metadata},
        session::{SqlServerSession, scripted::FakeRead},
    };
    use culprit_model::NativeIdentity;

    /// The sessions of a whole server are only right if they come from the server that was asked for, over the connection
    /// that proved it.
    #[tokio::test]
    async fn a_list_of_all_sessions_is_from_the_server_and_the_connection_that_were_asked() {
        let replies = || vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![row(3)])];
        let mut io = FakeRead::new(replies()).with_generation(7);
        let context = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        let resource = context.instance.as_ref().unwrap().identity.clone();
        let of = |resource| CensusScope::from_subject(&CollectionSubject::Shared { resource }).unwrap();
        assert!(of(resource.clone()).validate_authority(Some(&context), Some(7)).is_ok());

        let refused = |scope: &CensusScope, context: Option<&Context>, generation| {
            CollectionStop::from_error(&scope.validate_authority(context, generation).unwrap_err())
        };
        let another = SharedResourceIdentity { native: NativeIdentity::new("another-server"), ..resource.clone() };
        assert_eq!(refused(&of(another), Some(&context), Some(7)), CollectionStop::SourceChanged);
        let asked = of(resource);
        assert_eq!(refused(&asked, Some(&context), Some(8)), CollectionStop::SourceChanged);
        assert_eq!(refused(&asked, None, Some(7)), CollectionStop::SourceUnavailable);
        for unknown in [FakeRead::new(replies()).with_generation(0), FakeRead::new(replies()).without_generation()] {
            let mut io = unknown;
            let context = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
            let generation = io.connection_generation();
            assert_eq!(
                refused(&asked, Some(&context), generation),
                CollectionStop::SourceUnavailable,
                "{generation:?}"
            );
        }
    }
}
