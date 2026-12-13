use crate::query_store::{
    catalog_sql as sql,
    decode::{integer, malformed},
};
use crate::read::{NativeRead, ReadError};
use culprit_model::{Error, ErrorCode, Result, t};
use culprit_mssql_knowledge::database_identity::acquisition::DatabaseAcquisition;
use culprit_mssql_knowledge::query_store::history::{HistoryMetadata, HistorySettings};

pub(super) struct Description {
    pub history: HistoryMetadata,
    pub acquisition: DatabaseAcquisition,
    pub plan_upper_bound: i64,
}
impl Description {
    pub(super) fn range_population(&self) -> super::cursor::PopulationRange {
        if !self.history.settings.layout.partitioned {
            super::cursor::PopulationRange::Unpartitioned
        } else if self.history.replica_group_ids.is_empty() {
            super::cursor::PopulationRange::AllGroups
        } else {
            super::cursor::PopulationRange::Catalog
        }
    }
}

pub(super) async fn read<R: NativeRead>(
    session: &mut R,
    bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
    acquisition: DatabaseAcquisition,
) -> Result<Description> {
    let settings = settings(session).await?;
    if settings.layout.edition != acquisition.edition() {
        return Err(culprit_protocol::CollectionStop::SourceChanged.error());
    }
    let interval = crate::query_store::intervals::exact(session, bounds).await?;
    let replicas = if settings.layout.partitioned {
        crate::query_store::replicas::read(session).await?
    } else {
        if settings.layout.mode == crate::query_store::mode::ReadMode::ReadCaptureSecondary {
            return Err(Error::new(ErrorCode::Unsupported, t!("provider.mssql.query_store.population_unavailable")));
        }
        None
    };
    let replica_group_ids = replicas.as_ref().map_or_else(Vec::new, |catalog| catalog.ids());
    let population_catalog = match replicas {
        Some(replicas) => Some(replicas.native_population_catalog()?),
        None if !settings.layout.partitioned => {
            Some(crate::query_store::replicas::native_catalog(&crate::query_store::replicas::unpartitioned_catalog())?)
        }
        None => None,
    };
    let plan_upper_bound = plan_upper_bound(session).await?;
    Ok(Description {
        history: HistoryMetadata {
            interval,
            owner: acquisition.owner()?,
            settings,
            population_catalog,
            replica_group_ids,
        },
        acquisition,
        plan_upper_bound,
    })
}

pub(super) async fn settings<R: NativeRead>(session: &mut R) -> Result<HistorySettings> {
    let rows = session.query(&sql::options(), vec![], 1).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(malformed()) };
    HistorySettings::decode(row)
}

async fn plan_upper_bound<R: NativeRead>(session: &mut R) -> Result<i64> {
    let rows = session.query(sql::MAX_PLAN, vec![], 1).await.map_err(ReadError::into_error)?;
    rows.first().map(|row| integer(row, "plan_id")).transpose()?.unwrap_or(0).checked_add(1).ok_or_else(malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        resources::test_support::FakeRead,
        value::{Rec, Val},
    };
    use culprit_mssql_knowledge::database_identity::profile::identity;
    use culprit_protocol::wait_semantics::WaitCaptureState;

    fn options(state: &str) -> Rec {
        crate::resources::test_support::replace(
            &super::super::history_tests::options(5, true),
            &[("actual_state_desc", Val::Text(state.into()))],
        )
    }

    #[tokio::test]
    async fn native_capture_mode_is_qualified_independently_from_historical_readability() {
        for (state, capture) in [("READ_CAPTURE_SECONDARY", true), ("READ_WRITE", true), ("READ_ONLY", false)] {
            let mut reader = FakeRead::new(vec![Ok(vec![options(state)])]);
            let settings = settings(&mut reader).await.unwrap();
            assert_eq!(settings.actual_state, state);
            assert_eq!(settings.layout.mode.accepts_local_capture(), capture);
            assert_eq!(settings.wait_capture, WaitCaptureState::Enabled);
            assert_eq!(reader.calls.len(), 1);
        }
    }

    #[tokio::test]
    async fn unknown_native_mode_is_unavailable_without_followup_or_configuration_changes() {
        let mut reader = FakeRead::new(vec![Ok(vec![options("FUTURE_MODE")])]);
        let error = settings(&mut reader).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(reader.calls.len(), 1);
        assert!(!reader.calls[0].sql.contains("ALTER"));
    }

    #[tokio::test]
    async fn logical_history_on_a_readable_replica_does_not_authorize_local_primary_only_sources() {
        let row = Rec::of(&[
            ("database_name", Val::Text("fixture".into())),
            ("incarnation", Val::Text("logical".into())),
            ("physical_incarnation", Val::Text("physical".into())),
            ("updateability", Val::Text("READ_ONLY".into())),
        ]);
        let mut history = FakeRead::new(vec![Ok(vec![row.clone()])]);
        let (database, physical) = crate::database_identity::read_azure(&mut history)
            .await
            .unwrap()
            .history_identity("fixture.invalid", 1433)
            .unwrap();
        assert_eq!(database.incarnation.as_deref(), Some("logical"));
        assert_eq!(physical, "physical");
        assert_eq!(history.calls.len(), 1);

        let mut operational = FakeRead::new(vec![Ok(vec![row])]);
        let error = identity(&mut operational, "fixture.invalid", 1433).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(operational.calls.len(), 1);
        assert_eq!(history.calls[0].sql, operational.calls[0].sql, "one native identity projection/decoder");
    }
}
