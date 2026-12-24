//! Rebuild refusal only: granted PAGE locks locate the original index; no wait or holder is invented.
use super::*;
use crate::activity::page_targets::rows::HeaderRecord;
#[cfg(feature = "native-test-support")]
use culprit_protocol::NativeReadContext;
#[cfg(feature = "native-test-support")]
use std::collections::BTreeSet;

// Two identical native observation flows: authority3 + exact PAGE locator1 + headers2 + final authority3.
// The common collection constructor reserves the same client's one SET from this total19 allowance.
#[cfg(feature = "native-test-support")]
pub const REBUILD_READER_QUERIES: u32 = 18;
#[cfg(feature = "native-test-support")]
pub const REBUILD_TOTAL_QUERIES: u32 = REBUILD_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
// Existing fixture: admin/setup/two gates' SET batches4, ownership1, database1, seed4,
// topology setup/rebuild2, gate begin/rollback4 and positively owned database teardown1.
#[cfg(feature = "native-test-support")]
pub const REBUILD_FIXTURE_DISPATCH_CAP: u32 = 17;

#[cfg(feature = "native-test-support")]
struct IndexPage {
    context: context::LookupContext,
    address: PageAddress,
    index: LocatedPage,
    first: HeaderRecord,
    last: HeaderRecord,
}

#[cfg(feature = "native-test-support")]
async fn observe(reader: &mut ActivityReader, address: Option<PageAddress>) -> Result<Box<IndexPage>> {
    let initial = Box::pin(context::initial(reader)).await?;
    if initial.unavailable().is_some() || initial.authority.database_id <= 4 {
        return Err(invalid("native rebuild control has no qualified original database"));
    }
    let rows = reader
        .fixture_session_mut()
        .query(LOCATORS, vec![Parameter::Integer((LOCKED_TARGETS + 1) as i64)], LOCKED_TARGETS + 1)
        .await
        .map_err(ReadError::into_error)?;
    let locators = pages(initial.authority.database_id, &rows)?;
    // Reuse the existing complete locked-tree generation guard; no independent locator interpretation.
    branch::tree(&locators)?;
    let (located_address, index) = locators
        .into_iter()
        .find(|(_, point)| point.table == TREE)
        .ok_or_else(|| invalid("owned original tree locator absent"))?;
    let address = address.unwrap_or(located_address);
    if address.database != initial.authority.database_id {
        return Err(invalid("original page address left its native database"));
    }
    let selected = BTreeSet::from([address]);
    let mut first = reader.page_headers(&selected, &initial).await?;
    let mut last = reader.page_headers(&selected, &initial).await?;
    let checked = Box::pin(context::read(reader, &initial)).await?;
    if first.len() != 1 || last.len() != 1 {
        return Err(invalid("original page endpoints do not retain the exact selected native roster"));
    }
    let first = first.remove(&address).ok_or_else(|| invalid("first original page response missing"))?;
    let last = last.remove(&address).ok_or_else(|| invalid("last original page response missing"))?;
    if !initial.same_source(&checked)
        || !chronological(&[
            &initial.authority.activity.at,
            &index.observed_at,
            &first.observed_at,
            &last.observed_at,
            &checked.authority.activity.at,
        ])
    {
        return Err(invalid("original page/index source or native clock changed"));
    }
    Ok(Box::new(IndexPage { context: checked, address, index, first, last }))
}

#[cfg(feature = "native-test-support")]
fn require_original(point: &IndexPage) -> Result<MappedPageTarget> {
    if !point.address.matches(&point.first.header)?
        || !point.address.matches(&point.last.header)?
        || !point.first.same_mapping(&point.last)
        || point.last.catalog.object_id != Some(point.index.object)
        || point.last.catalog.index_id != Some(point.index.index)
        || point.last.catalog.partition_id.as_ref() != Some(&point.index.partition)
        || point.last.catalog.hobt_id.as_ref() != Some(&point.index.hobt)
    {
        return Err(invalid("original mapped leaf lacks its exact native locked index generation"));
    }
    let target = mapped_target(&point.context, &point.last)?;
    if !target.is_valid() || target.kind != PageWaitTargetKind::IndexLeaf || target.object.is_none() {
        return Err(invalid("native rebuild control needs an actual original mapped index leaf"));
    }
    Ok(target)
}

fn require_rebuilt_index(before: &LocatedPage, after: &LocatedPage) -> Result<()> {
    if before.object != after.object
        || before.index != after.index
        || before.table != TREE
        || after.table != TREE
        || (before.partition == after.partition && before.hobt == after.hobt)
    {
        return Err(invalid("require an observed replacement generation of the same owned index"));
    }
    Ok(())
}

#[cfg(feature = "native-test-support")]
fn require_refused_original(before: &IndexPage, after: &IndexPage) -> Result<()> {
    require_rebuilt_index(&before.index, &after.index)?;
    if before.address != after.address
        || !before.context.same_source(&after.context)
        || !chronological(&[&before.context.authority.activity.at, &after.first.observed_at])
        || before.last.same_mapping(&after.first)
        || before.last.same_mapping(&after.last)
    {
        return Err(invalid("rebuilt native endpoints did not withdraw the original page mapping"));
    }
    Ok(())
}

#[cfg(feature = "native-test-support")]
pub struct RebuildReader {
    reader: Box<ActivityReader>,
    original: Option<Box<IndexPage>>,
}

#[cfg(feature = "native-test-support")]
pub struct OriginalPageMapping {
    pub target: MappedPageTarget,
    pub context: NativeReadContext,
}

#[cfg(feature = "native-test-support")]
pub struct RebuiltPageMapping {
    pub original_partition: String,
    pub original_hobt: String,
    pub current_partition: String,
    pub current_hobt: String,
    pub observed_at: String,
}

#[cfg(feature = "native-test-support")]
pub struct RebuildSettlement {
    pub queries: u32,
    pub shutdown: SourceShutdown,
    pub metrics: Option<crate::SourceReadMetrics>,
}

#[cfg(feature = "native-test-support")]
impl RebuildReader {
    pub async fn original(&mut self) -> Result<OriginalPageMapping> {
        if self.original.is_some() {
            return Err(invalid("owned page mapping already captured"));
        }
        let before = Box::pin(observe(&mut self.reader, None)).await?;
        let target = require_original(&before)?;
        let authority = &before.context.authority;
        let context = NativeReadContext {
            target: authority.activity.database.clone().into(),
            partition: authority.source_partition()?,
            database_writable: authority.activity.writable,
            observed_from: authority.activity.at.clone(),
            observed_until: authority.activity.at.clone(),
        };
        self.original = Some(before);
        Ok(OriginalPageMapping { target, context })
    }

    pub async fn replacement(&mut self) -> Result<RebuiltPageMapping> {
        let before = self.original.take().ok_or_else(|| invalid("owned original page mapping absent"))?;
        let after = Box::pin(observe(&mut self.reader, Some(before.address))).await?;
        require_refused_original(&before, &after)?;
        Ok(RebuiltPageMapping {
            original_partition: before.index.partition,
            original_hobt: before.index.hobt,
            current_partition: after.index.partition,
            current_hobt: after.index.hobt,
            observed_at: after.first.observed_at,
        })
    }

    pub async fn close(mut self) -> RebuildSettlement {
        let queries = self.reader.query_count();
        let shutdown = Box::pin(self.reader.close()).await;
        RebuildSettlement { queries, shutdown, metrics: self.reader.session().source_metrics() }
    }
}

#[cfg(feature = "native-test-support")]
impl super::super::owned_page::PageFixture<'_> {
    pub async fn prepare_rebuild(&mut self) -> Result<RebuildReader> {
        let fixture = &mut *self.0;
        let setup = format!("USE [{}];{SETUP} USE master;", fixture.database_name());
        tokio::time::timeout(SETUP_TIMEOUT, Box::pin(fixture.execute(&setup)))
            .await
            .map_err(|_| CollectionStop::CancellationUnconfirmed.error())??;
        Box::pin(fixture.start_holder_gate_with_statement(LOCK_PAGES)).await?;
        let pool = fixture.pool.as_ref().ok_or_else(|| invalid("native fixture pool missing"))?.clone();
        let reader = crate::activity::open_collection(
            pool,
            ReadOptions {
                identity: IdentityDetail::Endpoint,
                budget: CollectionBudget {
                    max_queries: REBUILD_TOTAL_QUERIES,
                    max_snapshot_rows: 4,
                    page_rows: 4,
                    page_bytes: 64 * 1024,
                    total_bytes: 128 * 1024,
                    statement_timeout_ms: 1_000,
                    total_timeout_ms: 5_000,
                    ..Default::default()
                },
            },
            "127.0.0.1".into(),
            fixture.port,
        )?;
        Ok(RebuildReader { reader: Box::new(reader), original: None })
    }

    pub async fn rebuild_index(&mut self) -> Result<()> {
        self.release_holder_gate().await?;
        let fixture = &mut *self.0;
        let rebuild = format!(
            "USE [{}];ALTER INDEX PK_page_fixture_topology_tree ON dbo.{TREE} REBUILD WITH(MAXDOP=1);USE master;",
            fixture.database_name(),
        );
        tokio::time::timeout(SETUP_TIMEOUT, Box::pin(fixture.execute(&rebuild)))
            .await
            .map_err(|_| CollectionStop::CancellationUnconfirmed.error())??;
        Box::pin(fixture.start_holder_gate_with_statement(LOCK_PAGES)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> LocatedPage {
        pages(9, &super::super::tests::rows()).unwrap().into_values().find(|point| point.table == TREE).unwrap()
    }
    #[test]
    fn rebuild_requires_a_changed_native_generation_of_the_same_owned_index() {
        let before = index();
        let mut after = index();
        after.partition = "72003".into();
        after.hobt = "72003".into();
        assert!(require_rebuilt_index(&before, &after).is_ok());
        for change in ["unchanged", "time", "object", "index", "heap"] {
            let mut after = index();
            match change {
                "time" => after.observed_at = "2026-11-21T01:00:00Z".into(),
                "object" => {
                    after.object += 1;
                    after.hobt = "72003".into();
                }
                "index" => {
                    after.index += 1;
                    after.hobt = "72003".into();
                }
                "heap" => {
                    after.table = HEAP;
                    after.hobt = "72003".into();
                }
                _ => {}
            }
            assert!(require_rebuilt_index(&before, &after).is_err(), "{change}");
        }
    }
    #[test]
    fn unchanged_mapping_or_only_content_changes_do_not_prove_native_mapping_reuse() {
        let original =
            HeaderRecord::decode(&culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::header(0, 42))
                .unwrap();
        let mut changed = original.clone();
        changed.observed_at = "2026-11-21T01:00:00Z".into();
        changed.header.lsn = Some("different-page-contents".into());
        assert!(original.same_mapping(&changed));
        changed.catalog.hobt_id = Some("72003".into());
        assert!(!original.same_mapping(&changed));
    }
}
