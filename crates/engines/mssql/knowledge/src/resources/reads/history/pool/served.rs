//! The memory failures that a pool reports live in its process and go with it. A read of them belongs to the pool and
//! the start of that process. The rows stay readable for a login that can't see the start, but then they have no owner
//! that an incident could be tied to.
use super::*;
use crate::local_source::process;
use culprit_protocol::{CollectionTarget, SourcePartition};

#[derive(Clone, PartialEq, Eq)]
pub struct ServedPool {
    pool: Context,
    process: Option<String>,
    generation: u64,
}

impl ServedPool {
    pub async fn read(reader: &mut impl SqlServerSession) -> Result<Self> {
        let generation = reader
            .connection_generation()
            .filter(|generation| *generation > 0)
            .ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        let pool = member_pool(reader).await?;
        let process = process::read_start(reader).await?.map(|process| process.key()).transpose()?;
        let served = Self { pool, process, generation };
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
        let pool = member_pool(reader).await?;
        self.check_transport(reader)?;
        Ok(Self { pool, ..self.clone() })
    }

    pub fn target(&self) -> CollectionTarget {
        CollectionTarget::Shared(self.pool.identity.clone())
    }

    pub fn partition(&self) -> SourcePartition {
        match &self.process {
            Some(start) => {
                SourcePartition::InstanceLocal { member: Some(self.pool.identity.clone()), epoch: Some(start.clone()) }
            }
            None => SourcePartition::Target,
        }
    }
}

async fn member_pool(reader: &mut impl SqlServerSession) -> Result<Context> {
    identity(reader).await?.0.pool.ok_or_else(|| CollectionStop::SourceChanged.error())
}

#[cfg(test)]
mod tests {
    use super::super::fixture::process_start;
    use super::*;
    use crate::resources::pool::fixture::identity_row;
    use crate::row::{Val, replace};
    use crate::session::scripted::FakeRead;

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
        assert!(pool.partition().is_qualified_for(&pool.target()));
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
    async fn a_hidden_start_costs_the_owner_of_an_incident_and_not_the_read() {
        let mut io = reader(process_start(false), identity_row());
        let pool = ServedPool::read(&mut io).await.unwrap();
        assert_eq!(pool.partition(), SourcePartition::Target);
        assert!(matches!(pool.target(), CollectionTarget::Shared(owner) if owner.native.id == "fixture-pool"));
        assert!(pool.recheck(&mut io).await.unwrap() == pool);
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
