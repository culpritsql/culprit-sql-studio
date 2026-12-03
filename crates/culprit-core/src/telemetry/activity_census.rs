//! Original Activity headers and rows retained for informational session census and offline reanalysis.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub struct ActivityCensusRead {
    pub source: CollectionDescription,
    pub observations: Vec<ActivityObservation>,
    pub read_complete: bool,
}

impl ActivityCensusRead {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        Some(self.source.target.engine())
    }

    pub fn new(
        source: CollectionDescription,
        observations: Vec<ActivityObservation>,
        read_complete: bool,
    ) -> Result<Self> {
        let read = Self { source, observations, read_complete };
        read.frame()?;
        Ok(read)
    }
    pub fn frame(&self) -> Result<ActivityFrameEvidence<'_>> {
        self.frame_with_context_error(|| CollectionStop::InvalidPage.error())
    }

    /// Check the entire frame shape before binding the rows to their native source.
    pub fn live_frame(&self) -> Result<ActivityFrameEvidence<'_>> {
        self.frame_with_context_error(|| crate::EngineRefusal::InvalidSource.into())
    }

    fn frame_with_context_error(&self, context_error: fn() -> Error) -> Result<ActivityFrameEvidence<'_>> {
        if self.observations.len() > MAX_ACTIVITY_FRAME_OBSERVATIONS {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let rows = self
            .observations
            .iter()
            .map(|observation| ActivityFrameRow { observation, reference: None })
            .collect::<Vec<_>>();
        ActivityFrameEvidence::with_context_error(&self.source, &rows, self.read_complete, context_error)
    }
    pub fn is_valid(&self) -> bool {
        self.frame().is_ok()
    }
}

#[cfg(test)]
mod reply_admission_tests {
    use super::*;
    use crate::engines::{Roster, ValueAdmissionError};

    fn census(name: &str) -> ActivityCensusRead {
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/session-census.sample.json")).unwrap();
        serde_json::from_value(fixtures[name]["read"].clone()).unwrap()
    }

    #[test]
    fn activity_census_binds_native_context_to_its_source() {
        let mut postgres = census("postgres-worker");
        let mssql = census("mars");
        let roster = Roster::new([crate::Engine::Mssql, crate::Engine::Postgres]).unwrap();

        assert_eq!(roster.admit_value(&postgres), Ok(()));
        assert_eq!(roster.admit_value(&mssql), Ok(()));
        let mssql_native = mssql.observations[0].session_context.as_ref().unwrap().native.clone().unwrap();
        postgres.observations[0].session_context.as_mut().unwrap().native = Some(mssql_native);
        assert_eq!(roster.admit_value(&postgres), Err(ValueAdmissionError::InvalidValue));
    }

    #[test]
    fn yugabyte_activity_supplies_the_owner_of_its_postgres_format() {
        let mut read = census("postgres-worker");
        let CollectionTarget::Database(target) = &mut read.source.target else {
            panic!("expected a database-scoped fixture");
        };
        target.engine = crate::Engine::Yugabyte;
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut read.source.partition else {
            panic!("expected an instance-owned fixture");
        };
        member.engine = target.engine;
        let roster = Roster::new([crate::Engine::Yugabyte]).unwrap();
        assert_eq!(roster.admit_value(&read), Ok(()));
    }

    #[test]
    fn detached_native_session_records_are_checked_without_the_enum() {
        fn native(read: &ActivityCensusRead) -> &SessionNativeContext {
            read.observations[0].session_context.as_ref().unwrap().native.as_ref().unwrap()
        }
        let mssql = census("mars");
        let mysql = census("mysql-worker");
        let pg = census("postgres-worker");
        let SessionNativeContext::Mssql(mssql) = native(&mssql) else { panic!("expected SQL Server data") };
        let SessionNativeContext::Mysql(mysql) = native(&mysql) else { panic!("expected MySQL data") };
        let SessionNativeContext::Postgres(pg) = native(&pg) else { panic!("expected PostgreSQL data") };
        let empty = Roster::new([]).unwrap();

        assert_eq!(empty.admit_value(pg), Err(ValueAdmissionError::InvalidValue));
        for (engine, result) in
            [(crate::Engine::Mssql, empty.admit_value(mssql)), (crate::Engine::Mysql, empty.admit_value(mysql))]
        {
            assert_eq!(result, Err(ValueAdmissionError::Refused(empty.resolve(&engine).unwrap_err())));
        }
        assert_eq!(Roster::new([crate::Engine::Mssql]).unwrap().admit_value(mssql), Ok(()));
        assert_eq!(Roster::new([crate::Engine::Mysql]).unwrap().admit_value(mysql), Ok(()));
    }

    #[test]
    fn progress_admission_reaches_the_independent_session_context() {
        let postgres = census("postgres-worker");
        let roster = Roster::new([crate::Engine::Mssql]).unwrap();
        let mut progress = crate::QueryProgress::unobserved("51", crate::Engine::Mssql, String::new());
        assert_eq!(roster.admit_value(&progress), Ok(()));

        let context = NativeReadContext::from_activity(&postgres.source).unwrap();
        progress.session_context = Some(Box::new(crate::actual::SessionProgressContext {
            source: "fixture".into(),
            observed_at: context.observed_until.clone(),
            context,
            session: "51".into(),
            database: "db".into(),
        }));
        assert_eq!(
            roster.admit_value(&progress),
            Err(ValueAdmissionError::Refused(roster.resolve(&crate::Engine::Postgres).unwrap_err()))
        );
    }
}
