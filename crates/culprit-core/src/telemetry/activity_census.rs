//! Original Activity headers and rows retained for informational session census and offline reanalysis.
#[cfg(test)]
export_bindings!(ActivityCensusRead,);

use super::{
    ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, CollectionDescription, Deserialize, Error, Result,
    Serialize, TS,
};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::activity::MAX_ACTIVITY_FRAME_OBSERVATIONS;
#[cfg(test)]
use {
    super::SessionNativeContext,
    culprit_protocol::{CollectionTarget, SourcePartition},
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub struct ActivityCensusRead {
    pub source: CollectionDescription,
    pub observations: Vec<ActivityObservation>,
    pub read_complete: bool,
}

impl ActivityCensusRead {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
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
        self.frame_with_context_error(|| culprit_model::EngineRefusal::InvalidSource.into())
    }

    fn frame_with_context_error(&self, context_error: fn() -> Error) -> Result<ActivityFrameEvidence<'_>> {
        if self.observations.len() > MAX_ACTIVITY_FRAME_OBSERVATIONS {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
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
    use super::{ActivityCensusRead, CollectionTarget, SessionNativeContext, SourcePartition};
    use culprit_model::ValueAdmissionError;

    fn census(name: &str) -> ActivityCensusRead {
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/session-census.sample.json")).unwrap();
        serde_json::from_value(fixtures[name]["read"].clone()).unwrap()
    }

    #[test]
    fn activity_census_binds_native_context_to_its_source() {
        let mut postgres = census("postgres-worker");
        let mssql = census("mars");
        let roster = culprit_portable_roster::builtin_subset(&[
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_portable_roster::engine_ids::POSTGRES,
        ])
        .unwrap();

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
        target.engine = culprit_portable_roster::engine_ids::YUGABYTE;
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut read.source.partition else {
            panic!("expected an instance-owned fixture");
        };
        member.engine = target.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::YUGABYTE]).unwrap();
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
        let empty = culprit_portable_roster::builtin_subset(&[]).unwrap();

        assert_eq!(empty.admit_value(pg), Err(ValueAdmissionError::InvalidValue));
        let family = culprit_portable_roster::builtin_subset(&[
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::YUGABYTE,
        ])
        .unwrap();
        assert_eq!(family.admit_value(pg), Err(ValueAdmissionError::InvalidValue));
        for (engine, result) in [
            (culprit_portable_roster::engine_ids::MSSQL, empty.admit_value(mssql)),
            (culprit_portable_roster::engine_ids::MYSQL, empty.admit_value(mysql)),
        ] {
            assert_eq!(result, Err(ValueAdmissionError::Refused(empty.resolve(&engine).unwrap_err())));
        }
        assert_eq!(
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL])
                .unwrap()
                .admit_value(mssql),
            Ok(())
        );
        assert_eq!(
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL])
                .unwrap()
                .admit_value(mysql),
            Ok(())
        );
    }

    #[test]
    fn progress_admission_reaches_the_independent_session_context() {
        let postgres = census("postgres-worker");
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let mut progress =
            crate::QueryProgress::unobserved("51", culprit_portable_roster::engine_ids::MSSQL, String::new());
        assert_eq!(roster.admit_value(&progress), Ok(()));

        let context = postgres.source.activity_read_context().unwrap();
        progress.session_context = Some(Box::new(culprit_protocol::activity::SessionProgressContext {
            source: "fixture".into(),
            observed_at: context.observed_until.clone(),
            context,
            session: "51".into(),
            database: "db".into(),
        }));
        assert_eq!(
            roster.admit_value(&progress),
            Err(ValueAdmissionError::Refused(
                roster.resolve(&culprit_portable_roster::engine_ids::POSTGRES).unwrap_err()
            ))
        );
    }
}
