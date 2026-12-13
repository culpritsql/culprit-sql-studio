//! Manufacture and clean up suspect-page history on the same nonce-owned native session.
use super::OwnedSourceFixture;
use crate::SourceReadMetrics;
use crate::{
    read::{NativeRead, Parameter, ReadError, ReadSession, SqlServerSession, invalid_data, text},
    test_support::owned_case::{require_active, until_cancelled},
    value::Rec,
};
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::cancellation::CollectionCancellation;
use futures_util::future::LocalBoxFuture;
use std::collections::BTreeMap;

pub const SUSPECT_HISTORY_CONTROL_QUERIES: u32 = 2;
const CONTROL_ROWS: usize = 7;
const CONTROL_BYTES: u32 = 8192;
const CONTROL_STATEMENT_MS: u32 = 1000;
const CONTROL_TOTAL_MS: u32 = 20_000;
const FIXTURE_FILE_ID: u32 = 2_147_483_647;
const SEED: &str = r#"SET /* culprit fixture */ NOCOUNT ON;
DECLARE @owned int=DB_ID(),@foreign int=DB_ID(N'master');
IF @owned<=4 OR DB_NAME()<>@P1 OR @foreign IS NULL OR @foreign=@owned THROW 50000,'Owned history target unavailable',1;
IF EXISTS(SELECT 1 FROM msdb.dbo.suspect_pages WHERE database_id=@owned)
 OR EXISTS(SELECT 1 FROM msdb.dbo.suspect_pages WHERE database_id=@foreign AND file_id=2147483647 AND page_id=7)
 THROW 50000,'Owned history fixture already populated',1;
INSERT /* culprit fixture */ msdb.dbo.suspect_pages(database_id,file_id,page_id,event_type,error_count,last_update_date)
OUTPUT inserted.database_id,inserted.file_id,inserted.page_id,inserted.event_type,inserted.error_count,
 CONVERT(varchar(30),inserted.last_update_date,126) AS native_local_update
VALUES
 (@owned,2147483647,1,4,101,CONVERT(datetime,N'2099-12-31T23:59:59.997',126)),
 (@owned,2147483647,2,5,103,CONVERT(datetime,N'2099-12-31T23:59:59.997',126)),
 (@owned,2147483647,3,7,107,CONVERT(datetime,N'2099-12-31T23:59:59.997',126)),
 (@owned,2147483647,4,1,11,CONVERT(datetime,N'2000-01-02T03:04:01.000',126)),
 (@owned,2147483647,5,2,13,CONVERT(datetime,N'2000-01-02T03:04:02.003',126)),
 (@owned,2147483647,6,3,17,CONVERT(datetime,N'2000-01-02T03:04:05.120',126)),
 (@foreign,2147483647,7,2,701,CONVERT(datetime,N'2199-12-31T23:59:59.997',126));"#;
const CLEANUP: &str = r#"SET /* culprit fixture */ NOCOUNT ON;
IF DB_ID()<>@P1 OR DB_NAME()<>@P3 THROW 50000,'Owned history target changed',1;
DELETE /* culprit fixture */ FROM msdb.dbo.suspect_pages
OUTPUT deleted.database_id,deleted.file_id,deleted.page_id,deleted.event_type,deleted.error_count,
 CONVERT(varchar(30),deleted.last_update_date,126) AS native_local_update
WHERE (database_id=@P1 AND file_id=2147483647 AND page_id BETWEEN 1 AND 6)
 OR (database_id=@P2 AND file_id=2147483647 AND page_id=7);"#;

#[derive(Clone, Debug, PartialEq, Eq)]
struct HistoryRow {
    database_id: u32,
    file_id: u32,
    page_id: u32,
    event_type: u32,
    error_count: u32,
    native_local_update: String,
}
struct Seeded {
    rows: BTreeMap<u32, HistoryRow>,
    generation: u64,
    database_id: u32,
    foreign_database_id: u32,
    active_max: String,
}
fn rows(records: &[Rec]) -> Result<BTreeMap<u32, HistoryRow>> {
    if records.len() != CONTROL_ROWS {
        return Err(invalid_data());
    }
    let number = |row: &Rec, name| u32::try_from(crate::read::integer(row, name)?).map_err(|_| invalid_data());
    let mut result = BTreeMap::new();
    for row in records {
        let value = HistoryRow {
            database_id: number(row, "database_id")?,
            file_id: number(row, "file_id")?,
            page_id: number(row, "page_id")?,
            event_type: number(row, "event_type")?,
            error_count: number(row, "error_count")?,
            native_local_update: text(row, "native_local_update")?,
        };
        if value.file_id != FIXTURE_FILE_ID || result.insert(value.page_id, value).is_some() {
            return Err(invalid_data());
        }
    }
    Ok(result)
}
fn seeded(records: &[Rec], generation: Option<u64>) -> Result<Seeded> {
    let rows = rows(records)?;
    let database_id = rows.get(&1).ok_or_else(invalid_data)?.database_id;
    let foreign_database_id = rows.get(&7).ok_or_else(invalid_data)?.database_id;
    if database_id <= 4 || foreign_database_id == 0 || foreign_database_id == database_id {
        return Err(invalid_data());
    }
    for (page_id, event_type, error_count) in
        [(1, 4, 101), (2, 5, 103), (3, 7, 107), (4, 1, 11), (5, 2, 13), (6, 3, 17), (7, 2, 701)]
    {
        let row = rows.get(&page_id).ok_or_else(invalid_data)?;
        if row.database_id != if page_id == 7 { foreign_database_id } else { database_id }
            || row.event_type != event_type
            || row.error_count != error_count
        {
            return Err(invalid_data());
        }
    }
    let active_max = rows[&6].native_local_update.clone();
    if ![1, 2, 3, 7].into_iter().all(|page| rows[&page].native_local_update > active_max)
        || ![4, 5].into_iter().all(|page| rows[&page].native_local_update < active_max)
    {
        return Err(invalid_data());
    }
    Ok(Seeded { rows, generation: generation.ok_or_else(invalid_data)?, database_id, foreign_database_id, active_max })
}
fn query<'a>(
    reader: &'a mut ReadSession,
    cancellation: &'a CollectionCancellation,
    sql: &'a str,
    parameters: Vec<Parameter>,
) -> LocalBoxFuture<'a, Result<Vec<Rec>>> {
    Box::pin(async move {
        until_cancelled(cancellation, async move {
            Box::pin(reader.query(sql, parameters, CONTROL_ROWS)).await.map_err(ReadError::into_error)
        })
        .await
    })
}

async fn cleanup(
    reader: &mut ReadSession,
    cancellation: &CollectionCancellation,
    seed: &Seeded,
    database: &str,
) -> Result<()> {
    // Uncertain/replaced work cannot be repaired by SQL on another session. The supervisor destroys the owned server.
    require_active(cancellation)?;
    if reader.connection_generation() != Some(seed.generation) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let deleted = query(
        reader,
        cancellation,
        CLEANUP,
        vec![
            Parameter::Integer(seed.database_id.into()),
            Parameter::Integer(seed.foreign_database_id.into()),
            Parameter::Text(database.into()),
        ],
    )
    .await?;
    if rows(&deleted)? != seed.rows {
        return Err(invalid_data());
    }
    Ok(())
}

pub struct SuspectHistoryControl<'a> {
    reader: Box<ReadSession>,
    database: &'a str,
    seed: Option<Seeded>,
}

pub struct SuspectHistorySettlement {
    pub cleanup: Result<()>,
    pub seeded: bool,
    pub shutdown: SourceShutdown,
    pub queries: u32,
    pub metrics: Option<SourceReadMetrics>,
}

impl OwnedSourceFixture {
    pub fn suspect_history_control(&self) -> Result<SuspectHistoryControl<'_>> {
        // This intervention is supported only by the already admitted disposable single member fixture.
        if std::env::var_os("CULPRIT_MSSQL_REPLICATION_EXPECT_ROLE").is_some()
            || std::env::var_os("CULPRIT_MSSQL_REPLICATION_EXPECT_GROUP").is_some()
        {
            return Err(invalid_data());
        }
        let budget = CollectionBudget {
            max_queries: SUSPECT_HISTORY_CONTROL_QUERIES,
            max_snapshot_rows: 14,
            page_rows: 7,
            max_pages: 2,
            page_bytes: CONTROL_BYTES,
            total_bytes: CONTROL_BYTES * 2,
            statement_timeout_ms: CONTROL_STATEMENT_MS,
            total_timeout_ms: CONTROL_TOTAL_MS,
            ..Default::default()
        };
        budget.validate()?;
        Ok(SuspectHistoryControl {
            reader: Box::new(ReadSession::new(self.pool.clone(), budget)),
            database: &self.database,
            seed: None,
        })
    }
}

impl SuspectHistoryControl<'_> {
    pub async fn prepare(&mut self, cancellation: &CollectionCancellation) -> Result<()> {
        let inserted = query(&mut self.reader, cancellation, SEED, vec![Parameter::Text(self.database.into())]).await?;
        self.seed = Some(seeded(&inserted, self.reader.connection_generation())?);
        Ok(())
    }

    pub fn expected_active_point(&self) -> Result<(u32, &str)> {
        let seed = self.seed.as_ref().ok_or_else(invalid_data)?;
        Ok((seed.database_id, &seed.active_max))
    }

    pub async fn finish(mut self, cancellation: &CollectionCancellation) -> SuspectHistorySettlement {
        let cleanup = match &self.seed {
            Some(seed) => Box::pin(cleanup(&mut self.reader, cancellation, seed, self.database)).await,
            None => Ok(()),
        };
        let shutdown = Box::pin(self.reader.close()).await;
        SuspectHistorySettlement {
            cleanup,
            seeded: self.seed.is_some(),
            shutdown,
            queries: self.reader.queries(),
            metrics: self.reader.source_metrics(),
        }
    }
}

#[cfg(test)]
mod stack_tests {
    use super::*;
    use std::{future::Future, mem::size_of};

    fn assert_future<A, F: Future>(phase: &str, _create: impl FnOnce(A) -> F) {
        let frame = size_of::<F>();
        let output = size_of::<F::Output>();
        eprintln!("suspect manufactured {phase}: future={frame},output={output}");
        assert!(frame <= 4096 && output <= 4096, "{phase} must fit the native fixture's poll stack");
    }

    #[test]
    fn actual_manufactured_history_native_query_and_cleanup_fit_the_poll_stack() {
        assert_future(
            "native query",
            |(reader, cancellation): (&'static mut ReadSession, &'static CollectionCancellation)| {
                query(reader, cancellation, SEED, vec![])
            },
        );
        assert_future(
            "exact native cleanup",
            |(reader, cancellation, seed): (
                &'static mut ReadSession,
                &'static CollectionCancellation,
                &'static Seeded,
            )| { cleanup(reader, cancellation, seed, "unpolled-type-only") },
        );
    }
}
