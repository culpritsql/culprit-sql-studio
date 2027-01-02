//! One look at a page whose waiter can't be followed to it: mostly because the wait was over before the question came.
use super::{context::LookupContext, *};
use crate::request_work::page_waits::{capture::PageAlone, space_page};
use crate::row::{code, optional_text};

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
        let of = match pages_of(address, context, &self.census_scope) {
            Ok(of) => of,
            Err(unavailable) => return Ok(answer(unavailable, None)),
        };
        self.admit_page_headers(context).await?;
        let page_alone = vec![sql::pages(&[address])?];
        let read = self.io.query(&sql::headers(of), page_alone, 1).await;
        let rows = match read.map_err(ReadError::into_error) {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(error) => return Ok(answer(error_resolution(error.code), None)),
        };
        let Some(row) = rows.first() else { return Ok(answer(PageWaitResolution::Unavailable, None)) };
        let mut header = HeaderRecord::decode(row)?;
        if header.address != address || !chronological(&[checked_at, &header.observed_at]) {
            return Err(invalid_data());
        }
        if of == PagesOf::AnyDatabase {
            self.name_tables_elsewhere(std::slice::from_mut(&mut header)).await?;
        }
        Ok(answer(PageWaitResolution::ReadOnce, Some(read_once(&header, wait_seen_at)?)))
    }

    /// What the tables of these pages are called. Without a name, the report says how to find it.
    async fn name_tables_elsewhere(&mut self, headers: &mut [HeaderRecord]) -> Result<()> {
        let tables: BTreeSet<_> = headers.iter().filter_map(table_elsewhere).collect();
        if tables.is_empty() {
            return Ok(());
        }
        let read = self.io.query(&sql::names_elsewhere(), sql::tables(&tables)?, tables.len()).await;
        let rows = match read.map_err(ReadError::into_error) {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            // The same as for a login that may not see the table: `object_lookup` says what to ask, and with which right.
            Err(_) => return Ok(()),
        };
        for row in &rows {
            let table = (code::<u32>(row, "database_id")?, code::<i32>(row, "object_id")?);
            if !tables.contains(&table) {
                return Err(invalid_data());
            }
            let [schema, name] = ["schema_name", "object_name"].map(|column| optional_text(row, column));
            let (schema, name) = (schema?, name?);
            for header in headers.iter_mut().filter(|header| table_elsewhere(header) == Some(table)) {
                (header.catalog.schema_name, header.catalog.object_name) = (schema.clone(), name.clone());
            }
        }
        Ok(())
    }

    /// The pages that aren't in the database of the question, and all of those of a server except the ones in its tempdb. If
    /// one database refuses its pages, only what they belong to is missing.
    pub(super) async fn read_pages_elsewhere(
        &mut self,
        candidates: &mut [Candidate],
        listed_at: &str,
        context: &LookupContext,
    ) -> Result<()> {
        let elsewhere = candidates.iter().filter(|candidate| candidate.is_elsewhere());
        let addresses = elsewhere.filter_map(|candidate| candidate.address).collect::<BTreeSet<_>>();
        // The number of any other page says already what it is.
        let to_read = addresses.into_iter().filter(|address| space_page(address.page).is_none());
        let (connected, others): (Vec<_>, Vec<_>) = to_read.partition(|address| context.is_connected_to(*address));
        let (in_tempdb, others): (Vec<_>, Vec<_>) =
            others.into_iter().partition(|address| shared_tempdb::Context::accepts(*address));
        let mut pages = BTreeMap::new();
        let asked =
            [(PagesOf::RequestDatabase, connected), (PagesOf::SharedTempdb, in_tempdb), (PagesOf::AnyDatabase, others)];
        for (of, asked) in asked {
            if asked.is_empty() {
                continue;
            }
            let read = self.io.query(&sql::headers(of), vec![sql::pages(&asked)?], asked.len()).await;
            match read.map_err(ReadError::into_error) {
                Ok(rows) if rows.len() == asked.len() => {
                    let mut headers = rows.iter().map(HeaderRecord::decode).collect::<Result<Vec<_>>>()?;
                    if of == PagesOf::AnyDatabase {
                        self.name_tables_elsewhere(&mut headers).await?;
                    }
                    for header in headers {
                        if asked.get(header.ordinal) != Some(&header.address)
                            || pages.insert(header.address, Ok(header)).is_some()
                        {
                            return Err(invalid_data());
                        }
                    }
                }
                Ok(_) => return Err(invalid_data()),
                Err(error) if stops_remaining_reads(&error) => return Err(error),
                Err(error) => pages.extend(asked.into_iter().map(|page| (page, Err(error_resolution(error.code))))),
            }
        }
        for candidate in candidates.iter_mut().filter(|candidate| candidate.is_elsewhere()) {
            let seen_at = candidate.task_wait.as_ref().map_or(listed_at, |task| &task.observed_at);
            candidate.state = match candidate.address.and_then(|address| pages.get(&address)) {
                None => LookupState::Once(None),
                Some(Ok(header)) => LookupState::Once(Some(Box::new(read_once(header, seen_at)?))),
                Some(Err(reason)) => LookupState::Unresolved(*reason),
            };
        }
        Ok(())
    }
}

/// What the page belonged to when it was read. A file can have become shorter since the wait, and then nothing is known.
fn read_once(header: &HeaderRecord, wait_seen_at: &str) -> Result<PageReadOnce> {
    let PageAddress { database, file, page } = header.address;
    let address = PageWaitAddress { database_id: database, file_id: file, page_id: page };
    let is_this_page = header.address.matches(&header.header)?;
    let owner = object(header).or_else(|| object_elsewhere(header)).filter(|_| is_this_page);
    let lookup = object_lookup(header).filter(|_| is_this_page);
    Ok(PageReadOnce::new(address, wait_seen_at.into(), header.observed_at.clone(), owner).or_lookup(lookup))
}

/// The database and the number of the table that a page belongs to, if no catalog said its name.
fn table_elsewhere(header: &HeaderRecord) -> Option<(u32, i32)> {
    Some((header.address.database, nameless_object(header)?))
}

/// SQL Server tells only the name of a table in another database, not when somebody made it or what its index is called.
fn object_elsewhere(header: &HeaderRecord) -> Option<PageWaitObject> {
    let (database, object) = table_elsewhere(header)?;
    let (schema, name) = (header.catalog.schema_name.clone()?, header.catalog.object_name.clone()?);
    let native = NativeIdentity::new(object.to_string()).qualified("database_id", database.to_string());
    Some(PageWaitObject { native, schema, name, index_name: None })
}

/// How to read this page, or why nobody can. A login that sees only its own database can often still see the system
/// tables of tempdb, so SQL Server decides that itself. For a question about a server, it decides it for every database.
fn pages_of(
    address: PageAddress,
    context: &LookupContext,
    asked_about: &CensusScope,
) -> std::result::Result<PagesOf, PageWaitResolution> {
    let in_tempdb = shared_tempdb::Context::accepts(address);
    let unavailable = if context.accepts(address) {
        context.unavailable_for(address)
    } else if in_tempdb || !asked_about.is_database() {
        context.unavailable_elsewhere()
    } else {
        Some(PageWaitResolution::OutsideDatabase)
    };
    match unavailable {
        Some(reason) => Err(reason),
        None if in_tempdb => Ok(PagesOf::SharedTempdb),
        None if context.is_connected_to(address) => Ok(PagesOf::RequestDatabase),
        None => Ok(PagesOf::AnyDatabase),
    }
}
