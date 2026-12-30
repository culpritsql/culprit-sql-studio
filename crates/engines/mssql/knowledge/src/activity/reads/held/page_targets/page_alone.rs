//! One look at a page whose waiter can't be followed to it: mostly because the wait was over before the question came.
use super::{context::LookupContext, *};
use crate::request_work::page_waits::{PageReadOnce, capture::PageAlone, space_page};

impl<R: SqlServerSession> ActivityReader<R> {
    /// One statement at most. `checked_at` is when the request was looked for. `None` if the answer would come too late
    /// to say anything about the wait.
    pub(super) async fn read_page_alone(
        &mut self,
        address: PageAddress,
        context: &LookupContext,
        wait_seen_at: &str,
        checked_at: &str,
    ) -> Result<Option<PageAlone>> {
        let page = PageWaitAddress { database_id: address.database, file_id: address.file, page_id: address.page };
        let answer =
            |resolution, read| Some(PageAlone { checked_at: checked_at.into(), address: page, resolution, read });
        if space_page(address.page).is_some() {
            return Ok(answer(PageWaitResolution::ReadOnce, None));
        }
        if !PageReadOnce::counts(page, wait_seen_at, checked_at) {
            return Ok(None);
        }
        let sql = match statement(address, context) {
            Ok(sql) => sql,
            Err(unavailable) => return Ok(answer(unavailable, None)),
        };
        self.admit_page_headers(context).await?;
        let selected = format!(
            "<pages><page ordinal=\"0\" database=\"{}\" file=\"{}\" page=\"{}\"/></pages>",
            address.database, address.file, address.page
        );
        let rows = match self.io.query(&sql, vec![SqlParameter::Text(selected)], 1).await.map_err(ReadError::into_error)
        {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(error) => return Ok(answer(error_resolution(error.code), None)),
        };
        let Some(row) = rows.first() else { return Ok(answer(PageWaitResolution::Unavailable, None)) };
        let header = HeaderRecord::decode(row)?;
        if header.address != address || !chronological(&[checked_at, &header.observed_at]) {
            return Err(invalid_data());
        }
        let is_this_page = address.matches(&header.header)?;
        let owner = object(&header).filter(|_| is_this_page);
        let lookup = object_lookup(&header).filter(|_| is_this_page);
        let read = PageReadOnce::new(page, wait_seen_at.into(), header.observed_at, owner).or_lookup(lookup);
        Ok(answer(PageWaitResolution::ReadOnce, Some(read)))
    }
}

/// How to read this page, or why nobody can. A login that sees only its own database can often still see the system
/// tables of tempdb, so SQL Server decides that itself.
fn statement(address: PageAddress, context: &LookupContext) -> std::result::Result<String, PageWaitResolution> {
    let in_tempdb = shared_tempdb::Context::accepts(address);
    let unavailable = if in_tempdb && !context.accepts(address) {
        context.unavailable.filter(|reason| *reason == PageWaitResolution::Unsupported)
    } else if context.accepts(address) {
        context.unavailable_for(address)
    } else {
        Some(PageWaitResolution::OutsideDatabase)
    };
    match unavailable {
        Some(reason) => Err(reason),
        None if in_tempdb => Ok(sql::shared_tempdb_headers()),
        None => Ok(sql::headers()),
    }
}
