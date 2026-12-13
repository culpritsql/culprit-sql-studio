use super::super::catalog_sql as sql;
use crate::database_identity::acquisition::DatabaseAcquisition;
use crate::query_store::history::{HistoryMetadata, HistorySettings};
use crate::row::{integer, invalid_data as malformed};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{Error, ErrorCode, Result, t};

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

pub(super) async fn read<R: SqlServerSession>(
    session: &mut R,
    bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
    acquisition: DatabaseAcquisition,
) -> Result<Description> {
    let settings = settings(session).await?;
    if settings.layout.edition != acquisition.edition() {
        return Err(culprit_protocol::CollectionStop::SourceChanged.error());
    }
    let interval = crate::query_store::reads::intervals::exact(session, bounds).await?;
    let replicas = if settings.layout.partitioned {
        crate::query_store::reads::replicas::read(session).await?
    } else {
        if settings.layout.mode == crate::query_store::QueryStoreReadMode::ReadCaptureSecondary {
            return Err(Error::new(ErrorCode::Unsupported, t!("provider.mssql.query_store.population_unavailable")));
        }
        None
    };
    let replica_group_ids = replicas.as_ref().map_or_else(Vec::new, |catalog| catalog.ids());
    let population_catalog = match replicas {
        Some(replicas) => Some(replicas.native_population_catalog()?),
        None if !settings.layout.partitioned => Some(crate::query_store::reads::replicas::native_catalog(
            &crate::query_store::reads::replicas::unpartitioned_catalog(),
        )?),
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

pub async fn settings<R: SqlServerSession>(session: &mut R) -> Result<HistorySettings> {
    let rows = session.query(&sql::options(), vec![], 1).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(malformed()) };
    HistorySettings::decode(row)
}

async fn plan_upper_bound<R: SqlServerSession>(session: &mut R) -> Result<i64> {
    let rows = session.query(sql::MAX_PLAN, vec![], 1).await.map_err(ReadError::into_error)?;
    rows.first().map(|row| integer(row, "plan_id")).transpose()?.unwrap_or(0).checked_add(1).ok_or_else(malformed)
}
