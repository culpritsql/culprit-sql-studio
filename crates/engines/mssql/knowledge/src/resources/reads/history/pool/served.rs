//! The memory failures that a pool reports live in its process and go with it. A read of them belongs to the pool and
//! the start of that process. A login that can't see the start still gets the rows. Each of them says itself when it
//! happened, so an incident is tied to the pool then.
use super::*;
use crate::local_source::process;
use crate::resources::pool::partition_of;
use culprit_model::UnplacedAnswer;
use culprit_protocol::{CollectionTarget, SourcePartition};

#[derive(Clone, PartialEq, Eq)]
pub struct ServedPool {
    pub pool: Context,
    writable: bool,
    process: ServedBy,
    generation: u64,
}

/// The process behind the pool, as far as the read asked for it.
#[derive(Clone, PartialEq, Eq)]
enum ServedBy {
    /// The rows don't go with it.
    Any,
    OneThatHidesItsStart,
    Started(String),
}

impl ServedPool {
    pub async fn read(reader: &mut impl SqlServerSession) -> Result<Self> {
        let mut served = Self::read_kept(reader).await?;
        if served.writable {
            served.process = match process::read_start(reader).await? {
                Some(process) => ServedBy::Started(process.key()?),
                None => ServedBy::OneThatHidesItsStart,
            };
            served.check_transport(reader)?;
        }
        Ok(served)
    }

    /// For rows that don't go with the process. Only a readable copy has to say then which one it is.
    pub async fn read_kept(reader: &mut impl SqlServerSession) -> Result<Self> {
        let generation = reader
            .connection_generation()
            .filter(|generation| *generation > 0)
            .ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        let (pool, writable) = member_pool(reader).await?;
        let process = if writable { ServedBy::Any } else { ServedBy::Started(process::start_of_copy(reader).await?) };
        let served = Self { pool, writable, process, generation };
        served.check_transport(reader)?;
        Ok(served)
    }

    /// The process is asked once. A connection doesn't outlive the process that serves it.
    pub fn check_transport(&self, reader: &impl SqlServerSession) -> Result<()> {
        if reader.connection_generation() != Some(self.generation) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    pub async fn recheck(&self, reader: &mut impl SqlServerSession) -> Result<Self> {
        self.check_transport(reader)?;
        let (pool, writable) = member_pool(reader).await?;
        self.check_transport(reader)?;
        Ok(Self { pool, writable, ..self.clone() })
    }

    pub fn target(&self) -> CollectionTarget {
        CollectionTarget::Shared(self.pool.identity.clone())
    }

    pub fn partition(&self) -> SourcePartition {
        match &self.process {
            ServedBy::Any => partition_of(&self.pool.identity, None),
            ServedBy::Started(start) => partition_of(&self.pool.identity, Some(start)),
            ServedBy::OneThatHidesItsStart => {
                SourcePartition::InstanceLocal { member: Some(self.pool.identity.clone()), epoch: None }
            }
        }
    }

    pub fn unplaced(&self) -> Option<UnplacedAnswer> {
        (self.process == ServedBy::OneThatHidesItsStart).then(process::hidden_in_a_pool)
    }
}

async fn member_pool(reader: &mut impl SqlServerSession) -> Result<(Context, bool)> {
    let membership = identity(reader).await?.0;
    Ok((membership.pool.ok_or_else(|| CollectionStop::SourceChanged.error())?, membership.writable))
}

#[cfg(test)]
mod tests {
    use super::super::fixture::process_start;
    use super::*;
    use crate::resources::pool::fixture::identity_row;
    use crate::row::{Val, replace};
    use crate::session::scripted::FakeRead;
    use culprit_model::error::SourceRefusal;

    fn reader(start: NativeRow, after: NativeRow) -> FakeRead {
        FakeRead::new(vec![Ok(vec![identity_row()]), Ok(vec![start]), Ok(vec![after])])
    }

    #[tokio::test]
    async fn a_pool_is_tied_to_the_start_of_its_process_when_the_login_sees_it() {
        let mut io = reader(process_start(true), identity_row());
        let pool = ServedPool::read(&mut io).await.unwrap();
        let CollectionTarget::Shared(owner) = pool.target() else { panic!("a pool") };
        assert_eq!((owner.kind, owner.native.id.as_str()), (SharedResourceKind::Pool, "fixture-pool"));
        let start = pool.partition().epoch_for_member(&owner).unwrap().to_owned();
        assert!(pool.partition().is_qualified_for(&pool.target()) && pool.unplaced().is_none());
        assert!(pool.recheck(&mut io).await.unwrap() == pool);

        let restarted = replace(&process_start(true), &[("local_started_ticks", Val::Int(200))]);
        let later = ServedPool::read(&mut reader(restarted, identity_row())).await.unwrap();
        assert_ne!(later.partition().native_epoch().unwrap(), start);

        // Any login of the database asks, and SQL Server decides. A pool usually shows its start only to a server role.
        let asked = &io.calls[1].sql;
        assert!(asked.contains("/* culprit */") && asked.contains("sys.dm_os_sys_info"), "{asked}");
        assert!(asked.contains("'VIEW DATABASE STATE'"), "{asked}");
    }

    #[tokio::test]
    async fn a_pool_that_hides_its_start_is_still_the_pool_and_names_the_role() {
        let mut io = reader(process_start(false), identity_row());
        let pool = ServedPool::read(&mut io).await.unwrap();
        let CollectionTarget::Shared(owner) = pool.target() else { panic!("a pool") };
        assert_eq!(owner.native.id, "fixture-pool");
        assert_eq!(pool.partition(), SourcePartition::InstanceLocal { member: Some(owner), epoch: None });
        assert_eq!(pool.unplaced().and_then(|hidden| hidden.right).as_deref(), Some("##MS_ServerStateReader##"));
        assert!(pool.recheck(&mut io).await.unwrap() == pool);
    }

    #[tokio::test]
    async fn a_readable_copy_has_to_say_when_it_started() {
        let copy = || replace(&identity_row(), &[("updateability", Val::Text("READ_ONLY".into()))]);
        for kept in [false, true] {
            let read = async |io: &mut FakeRead| {
                if kept { ServedPool::read_kept(io).await } else { ServedPool::read(io).await }
            };
            let asked = |start| FakeRead::new(vec![Ok(vec![copy()]), Ok(vec![start]), Ok(vec![copy()])]);
            let mut io = asked(process_start(true));
            let pool = read(&mut io).await.unwrap();
            assert_eq!(io.calls.len(), 2, "the start is asked once");
            let CollectionTarget::Shared(owner) = pool.target() else { panic!("a pool") };
            assert!(pool.partition().epoch_for_member(&owner).is_some());
            assert!(pool.recheck(&mut io).await.unwrap() == pool);

            let error = read(&mut asked(process_start(false))).await.err().expect("it could be the primary");
            let right =
                SourceRefusal::MissingRight { rights: vec!["##MS_ServerStateReader##".into()], every_read_asks: None };
            assert_eq!(error.diagnostic().and_then(|found| found.refusal.as_ref()), Some(&right));

            let mut io = FakeRead::new(vec![Ok(vec![copy()]), Ok(vec![process_start(true)]), Ok(vec![identity_row()])]);
            let pool = read(&mut io).await.unwrap();
            assert!(pool.recheck(&mut io).await.unwrap() != pool, "the copy has become the primary");
        }
        let mut io = FakeRead::new(vec![Ok(vec![identity_row()])]);
        assert_eq!(ServedPool::read_kept(&mut io).await.unwrap().partition(), SourcePartition::Target);
        assert_eq!(io.calls.len(), 1, "the primary is the pool itself");
    }

    #[tokio::test]
    async fn another_pool_or_another_connection_is_not_the_pool_that_was_read() {
        for changed in [
            ("pool_name", Val::Text("another-pool".into())),
            ("physical_incarnation", Val::Text("another-member".into())),
        ] {
            let mut io = reader(process_start(true), replace(&identity_row(), &[changed]));
            let pool = ServedPool::read(&mut io).await.unwrap();
            assert!(pool.recheck(&mut io).await.unwrap() != pool);
        }
        let mut io = reader(process_start(true), replace(&identity_row(), &[("pool_name", Val::Null)]));
        let pool = ServedPool::read(&mut io).await.unwrap();
        assert!(pool.recheck(&mut io).await.is_err(), "the database has left the pool");

        for query in [1, 2] {
            let mut io = reader(process_start(true), identity_row()).change_generation_at(query);
            assert!(ServedPool::read(&mut io).await.is_err(), "a new connection after question {query}");
        }
        let mut io = reader(process_start(true), identity_row()).change_generation_at(3);
        let pool = ServedPool::read(&mut io).await.unwrap();
        pool.check_transport(&io).unwrap();
        assert!(pool.recheck(&mut io).await.is_err());
        assert!(pool.check_transport(&io).is_err());
        let mut io = reader(process_start(true), identity_row()).without_generation();
        assert!(ServedPool::read(&mut io).await.is_err());
        assert!(io.calls.is_empty(), "nothing is asked on a connection that can't be told from the next one");
    }
}
