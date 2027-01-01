pub mod payloads;

use super::{
    ActivityFrame, ActivityReader, ActivityRecord, NativeStatement, RequestLocator, census_scope::CensusScope,
};
use crate::activity::FRAME_CLOCK_AGAIN;
use crate::activity::reads::sql::NO_SPOOLS;
use crate::numbers_in_a_text::NumbersInAText;
use crate::request_work::original::REQUEST_PLAN;
use crate::row::NativeRow;
use crate::row::{invalid_data, optional_counter, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::time::canonical_time;
use culprit_model::{ActivityKey, NativeActivityIdentity, NativeIdentity, ObservationBounds, Result};
use culprit_mssql_portable::Handle;
use culprit_protocol::{CollectionStop, activity::RequestWork};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestState {
    /// The request still runs the recorded statement, or still has none if none was recorded. If only its text was
    /// recorded, it may have reached a statement of it by now.
    SameStatement,
    Missing,
    Changed,
    Unverified,
}

#[derive(Clone)]
pub struct Check {
    pub ordinal: usize,
    pub at: String,
    session: Option<String>,
    login: Option<String>,
    request: Option<String>,
    started: Option<String>,
    sql_handle: Option<String>,
    begin: Option<i32>,
    end: Option<i32>,
    database: Option<i32>,
    pub wait_type: Option<String>,
    pub resource: Option<String>,
    plan_handle: Option<String>,
    query_hash: Option<String>,
    plan_hash: Option<String>,
}
impl Check {
    pub fn from_record(record: &ActivityRecord, at: &str) -> Self {
        let request = record.facts.key.request.as_ref();
        let locator = record.current_locator.as_ref();
        let wait = record.facts.wait.as_ref();
        Self {
            ordinal: 0,
            at: at.into(),
            session: Some(record.facts.key.session.id.clone()),
            login: Some(record.facts.key.session.generation.clone()),
            request: request.map(|request| request.id.clone()),
            started: request.map(|request| request.generation.clone()),
            sql_handle: locator.map(|locator| locator.handle.clone()),
            begin: locator.map(|locator| locator.start),
            end: locator.map(|locator| locator.end),
            database: locator.map(|locator| locator.database),
            wait_type: wait.and_then(|wait| wait.native_type.clone()),
            resource: wait.and_then(|wait| wait.identified_resources.first()?.native.for_the_server()).map(Into::into),
            plan_handle: None,
            query_hash: record.facts.query_hash.clone(),
            plan_hash: None,
        }
    }

    pub fn decode(row: &NativeRow) -> Result<Self> {
        Self::at(crate::row::code::<usize>(row, "ordinal")?, row)
    }

    fn at(ordinal: usize, row: &NativeRow) -> Result<Self> {
        Ok(Self {
            ordinal,
            at: canonical_time(&text(row, "observed_at")?)?,
            session: optional_counter(row, "checked_session_id")?,
            login: native_time(row, "checked_session_generation")?,
            request: optional_counter(row, "checked_request_id")?,
            started: native_time(row, "checked_request_generation")?,
            sql_handle: handle(row, "checked_sql_handle", 128)?,
            begin: signed_integer(row, "checked_begin")?,
            end: signed_integer(row, "checked_end")?,
            database: signed_integer(row, "checked_database_id")?,
            wait_type: optional_text(row, "checked_wait_type")?,
            resource: optional_text(row, "checked_wait_resource")?,
            plan_handle: handle(row, "checked_plan_handle", 128)?,
            query_hash: handle(row, "checked_query_hash", 16)?,
            plan_hash: handle(row, "checked_plan_hash", 16)?,
        })
    }

    pub fn request_state(&self, record: &ActivityRecord) -> RequestState {
        self.matches_selector(&record.facts.key, record.current_locator.as_ref(), record.facts.query_hash.as_deref())
    }

    /// A native current-row selector preserves the same generations and locator as Activity enrichment.
    pub fn selector(&self) -> Option<(ActivityKey, NativeIdentity)> {
        let key = ActivityKey {
            session: NativeActivityIdentity { id: self.session.clone()?, generation: self.login.clone()? },
            request: Some(NativeActivityIdentity { id: self.request.clone()?, generation: self.started.clone()? }),
            transaction: None,
        };
        let statement = self.locator()?.statement()?;
        (key.is_valid() && statement.is_valid()).then_some((key, statement))
    }

    pub fn matches_check(&self, original: &Self) -> bool {
        let Some((key, _)) = original.selector() else { return false };
        self.matches_selector(&key, original.locator().as_ref(), original.query_hash.as_deref())
            == RequestState::SameStatement
            && self.same_plan(original)
    }

    pub fn query_hash(&self) -> Option<&str> {
        self.query_hash.as_deref()
    }

    /// Compact original selectors use the same native generations and SQL locator as full activity rows.
    pub fn selector_state(&self, key: &ActivityKey, statement: &NativeIdentity) -> RequestState {
        self.matches_selector(key, RequestLocator::from_identity(statement).as_ref(), None)
    }

    fn matches_selector(
        &self,
        key: &ActivityKey,
        locator: Option<&RequestLocator>,
        hash: Option<&str>,
    ) -> RequestState {
        if self.session.is_none() || self.request.is_none() {
            return RequestState::Missing;
        }
        let Some(request) = &key.request else { return RequestState::Missing };
        let Some(locator) = locator else { return RequestState::Unverified };
        let expected_hash = recorded_hash(hash);
        let Some(current) = self.locator() else { return RequestState::Unverified };
        if self.login.is_none() || self.started.is_none() || expected_hash.is_some() && self.query_hash.is_none() {
            return RequestState::Unverified;
        }
        if !self.names(key, request) || !current.continues(locator) || self.ran_another_query(expected_hash) {
            RequestState::Changed
        } else {
            RequestState::SameStatement
        }
    }

    fn names(&self, key: &ActivityKey, request: &NativeActivityIdentity) -> bool {
        self.session.as_deref() == Some(key.session.id.as_str())
            && self.login.as_deref() == Some(key.session.generation.as_str())
            && self.request.as_deref() == Some(request.id.as_str())
            && self.started.as_deref() == Some(request.generation.as_str())
    }

    fn ran_another_query(&self, expected_hash: Option<&str>) -> bool {
        expected_hash
            .is_some_and(|hash| !self.query_hash.as_ref().is_some_and(|current| current.eq_ignore_ascii_case(hash)))
    }

    /// SQL Server named no text at all. It is the same request only while that stays so: a text that appears is new work,
    /// even in the same request.
    fn state_without_text(&self, key: &ActivityKey, query_hash: Option<&str>) -> RequestState {
        if self.session.is_none() || self.request.is_none() {
            return RequestState::Missing;
        }
        let Some(request) = &key.request else { return RequestState::Missing };
        if self.login.is_none() || self.started.is_none() {
            return RequestState::Unverified;
        }
        let another_query = self.query_hash.is_some() && self.ran_another_query(recorded_hash(query_hash));
        if self.names(key, request) && self.locator().is_none() && !another_query {
            RequestState::SameStatement
        } else {
            RequestState::Changed
        }
    }

    /// Compare the request with everything the original row recorded, including that it had no active statement.
    pub fn verified_state(
        &self,
        key: &ActivityKey,
        recorded: RequestWork<'_>,
        query_hash: Option<&str>,
    ) -> RequestState {
        if recorded == RequestWork::Unnamed {
            return self.state_without_text(key, query_hash);
        }
        let Some(locator) = RequestLocator::of(recorded) else { return RequestState::Unverified };
        self.matches_selector(key, Some(&locator), query_hash)
    }

    fn same_plan(&self, other: &Self) -> bool {
        self.plan_handle == other.plan_handle
            && self.plan_hash == other.plan_hash
            && self.query_hash == other.query_hash
    }

    fn locator(&self) -> Option<RequestLocator> {
        RequestLocator::from_native(self.sql_handle.clone()?, self.begin?, self.end?, self.database?)
    }

    pub fn identities(&self, other: &Self) -> Option<(NativeIdentity, Option<NativeIdentity>)> {
        let statement = self.locator()?.statement()?;
        let plan = self.plan_handle.as_ref().filter(|_| self.same_plan(other)).map(|handle| {
            let mut identity = Handle::from(handle.as_str()).identity(REQUEST_PLAN);
            if let Some(hash) = &self.plan_hash {
                identity = identity.qualified("query_plan_hash", hash);
            }
            identity
        });
        Some((statement, plan))
    }
}

/// For a list that names a request once for each of its tasks. A request can go on to another statement between two rows.
/// Then nobody knows which one its tasks ran, so it names none. The tasks themselves are still true. The answer says which
/// requests went on.
pub fn withhold_conflicting_locators<'a>(
    records: impl IntoIterator<Item = &'a mut ActivityRecord>,
) -> BTreeSet<ActivityKey> {
    let mut records: Vec<_> = records.into_iter().collect();
    let mut locators = BTreeMap::new();
    let mut conflicting = BTreeSet::new();
    for record in &records {
        let locator = record.current_locator.as_ref().map(|locator| (locator.statement(), locator.code()));
        if let Some(previous) = locators.insert(record.facts.key.clone(), locator.clone())
            && previous != locator
        {
            conflicting.insert(record.facts.key.clone());
        }
    }
    for record in &mut records {
        if conflicting.contains(&record.facts.key) {
            record.current_locator = None;
            record.facts.statement_identity = None;
            record.facts.code = None;
            record.current_sql = NativeStatement::Unavailable(PayloadUnavailable::Missing);
        }
    }
    conflicting
}

/// SQL Server reports zeros for a request that has no query hash.
fn recorded_hash(hash: Option<&str>) -> Option<&str> {
    hash.filter(|value| !value.bytes().all(|value| value == b'0'))
}

pub fn selectors(frame: &ActivityFrame, indices: &[usize]) -> Result<String> {
    let selected = indices
        .iter()
        .map(|&index| frame.records.get(index).map(|record| (index, &record.facts.key)).ok_or_else(invalid_data))
        .collect::<Result<Vec<_>>>()?;
    selector_keys(&selected)
}

pub fn selector_keys(selected: &[(usize, &ActivityKey)]) -> Result<String> {
    let mut xml = String::from("<activity>");
    for &(index, key) in selected {
        let session = key.session.id.parse::<i32>().map_err(|_| invalid_data())?;
        let request = key.request.as_ref().ok_or_else(invalid_data)?.id.parse::<i32>().map_err(|_| invalid_data())?;
        xml.push_str(&format!("<row ordinal=\"{index}\" session=\"{session}\" request=\"{request}\"/>"));
    }
    xml.push_str("</activity>");
    Ok(xml)
}
fn native_time(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_text(row, name)?.map(|value| crate::sql_time::native_time(&value)).transpose()
}
fn handle(row: &NativeRow, name: &str, max: usize) -> Result<Option<String>> {
    let Some(value) = optional_text(row, name)? else { return Ok(None) };
    if value.len() > max || !value.len().is_multiple_of(2) || !value.bytes().all(|value| value.is_ascii_hexdigit()) {
        return Err(invalid_data());
    }
    Ok((!value.is_empty() && !value.bytes().all(|value| value == b'0')).then_some(value))
}

fn signed_integer(row: &NativeRow, name: &str) -> Result<Option<i32>> {
    Ok(crate::row::optional_code::<i32>(row, name)?)
}

macro_rules! checked_columns {
    ($clock:literal) => {
        concat!("CONVERT(varchar(40),", $clock, r#",126)+'Z' AS observed_at,
 r.session_id AS checked_session_id,CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS checked_session_generation,
 r.request_id AS checked_request_id,CONVERT(varchar(40),CAST(r.start_time AS datetime2),126) AS checked_request_generation,
 CONVERT(varchar(128),r.sql_handle,2) AS checked_sql_handle,r.statement_start_offset AS checked_begin,r.statement_end_offset AS checked_end,
 r.database_id AS checked_database_id,r.wait_type AS checked_wait_type,r.wait_resource AS checked_wait_resource,
 CONVERT(varchar(128),r.plan_handle,2) AS checked_plan_handle,CONVERT(varchar(16),r.query_hash,2) AS checked_query_hash,
 CONVERT(varchar(16),r.query_plan_hash,2) AS checked_plan_hash"#)
    };
}
pub const CHECK_COLUMNS: &str = concat!("a.ordinal,", checked_columns!("@at"));

/// The columns of a check for a row that has none.
pub(crate) fn no_check() -> String {
    let columns = CHECK_COLUMNS.matches(" AS checked_").count() + ["ordinal", "observed_at"].len();
    vec!["NULL"; columns].join(",")
}

/// The lock snapshot can share a batch with a subsequent, independently timed source proof.
pub(crate) const LOCK_CHECK_COLUMNS: &str = concat!("a.ordinal,", checked_columns!("@lock_at"));

/// Finds the session and the request that `a` names, if they are still there.
const CHECKED: &str = "LEFT JOIN sys.dm_exec_sessions s ON s.session_id=a.session_id
LEFT JOIN sys.dm_exec_requests r ON r.session_id=a.session_id AND r.request_id=a.request_id";

/// The same check as a part of a batch that began with the clock of a frame. `requests` is a query for the `session_id` and the
/// `request_id` of those that the batch has chosen itself. [`checks_in_a_batch`] reads the answer.
pub fn check_in_a_batch(requests: &str) -> String {
    format!(
        "{FRAME_CLOCK_AGAIN}SELECT /* culprit */ a.session_id AS asked_session_id,a.request_id AS asked_request_id,{columns}
FROM({requests}) a
{CHECKED}
OPTION(MAXDOP 1,LOOP JOIN);
",
        columns = checked_columns!("@at"),
    )
}

/// One check for each request of the frame, by its place there. The batch can have checked more than that.
pub fn checks_in_a_batch(frame: &ActivityFrame, rows: &[NativeRow]) -> Result<BTreeMap<usize, Check>> {
    let mut answered = BTreeMap::new();
    for row in rows {
        let request = (text_id(row, "asked_session_id")?, text_id(row, "asked_request_id")?);
        if answered.insert(request, row).is_some() {
            return Err(invalid_data());
        }
    }
    let check = |(index, record): (usize, &ActivityRecord)| {
        let ActivityKey { session, request, .. } = &record.facts.key;
        let request = request.as_ref().ok_or_else(invalid_data)?;
        let row = answered.get(&(session.id.clone(), request.id.clone())).ok_or_else(invalid_data)?;
        Ok((index, Check::at(index, row)?))
    };
    frame.records.iter().enumerate().map(check).collect()
}

fn text_id(row: &NativeRow, name: &str) -> Result<String> {
    optional_counter(row, name)?.ok_or_else(invalid_data)
}

pub(crate) fn participants_sql() -> String {
    participant_query("", "")
}

pub fn participant_query(extra_columns: &str, extra_joins: &str) -> String {
    participant_query_with_declarations(extra_columns, extra_joins, "")
}
pub fn participant_query_with_declarations(extra_columns: &str, extra_joins: &str, declarations: &str) -> String {
    format!(
        r#"
DECLARE /* culprit */ @targets xml=CAST(@P1 AS xml),@at datetime2=SYSUTCDATETIME();{declarations}
SELECT /* culprit */ {CHECK_COLUMNS}{extra_columns}
FROM @targets.nodes('/activity/row') t(n)
CROSS APPLY(SELECT t.n.value('@ordinal[1]','int') AS ordinal,t.n.value('@session[1]','int') AS session_id,
 t.n.value('@request[1]','int') AS request_id) a
{CHECKED}
{extra_joins}
OPTION(MAXDOP 1,LOOP JOIN)"#
    )
}

/// The requests of one check in a text parameter, for a server whose tempdb has no page to give.
const REQUESTS: NumbersInAText<2> = NumbersInAText::new(MOST_REQUESTS, [("session_id", 5), ("request_id", 11)]);
const MOST_REQUESTS: usize = 200;

/// The same check without xml. The caller adds the hints.
pub(crate) fn listed_checks(more_columns: &str) -> String {
    format!("SELECT /* culprit */ {CHECK_COLUMNS}{more_columns}\nFROM {} a\n{CHECKED}", REQUESTS.relation("@P1"))
}

pub(crate) fn listed_checks_sql() -> String {
    format!("DECLARE /* culprit */ @at datetime2=SYSUTCDATETIME();\n{}\n{NO_SPOOLS}", listed_checks(""))
}

/// The parameter with these requests. The statement gives each one its place in it.
pub(crate) fn listed_requests(frame: &ActivityFrame, indices: &[usize]) -> Result<SqlParameter> {
    let request = |&index: &usize| {
        let key = &frame.records.get(index).ok_or_else(invalid_data)?.facts.key;
        let request = &key.request.as_ref().ok_or_else(invalid_data)?.id;
        let number = |id: &str| id.parse::<i64>().map_err(|_| invalid_data());
        Ok([number(&key.session.id)?, number(request)?])
    };
    REQUESTS.parameter(indices.iter().map(request).collect::<Result<Vec<_>>>()?)
}

impl<R: SqlServerSession> ActivityReader<R> {
    /// The same as [`Self::request_participants`] for a read that has to answer while tempdb has no page to give.
    pub(super) async fn listed_participants(
        &mut self,
        frame: &ActivityFrame,
        indices: &[usize],
    ) -> Result<BTreeMap<usize, Check>> {
        if indices.is_empty() {
            return Ok(BTreeMap::new());
        }
        let sql = listed_checks_sql();
        let requests = vec![listed_requests(frame, indices)?];
        let rows = self.io.query(&sql, requests, indices.len()).await.map_err(ReadError::into_error)?;
        let checks = rows.iter().map(Check::decode).collect::<Result<Vec<_>>>()?;
        by_index(indices, checks.into_iter().map(|check| (check.ordinal, check)))
    }

    pub async fn request_participants(
        &mut self,
        frame: &ActivityFrame,
        indices: &[usize],
    ) -> Result<BTreeMap<usize, Check>> {
        if indices.is_empty() {
            return Ok(BTreeMap::new());
        }
        let selected: BTreeSet<_> = indices.iter().copied().collect();
        let rows = self
            .io
            .query(&participants_sql(), vec![SqlParameter::Text(selectors(frame, indices)?)], indices.len())
            .await
            .map_err(ReadError::into_error)?;
        if rows.len() != indices.len() {
            return Err(invalid_data());
        }
        let mut checked = BTreeMap::new();
        for row in &rows {
            let proof = Check::decode(row)?;
            if !selected.contains(&proof.ordinal) || checked.insert(proof.ordinal, proof).is_some() {
                return Err(invalid_data());
            }
        }
        Ok(checked)
    }
}

/// One answer for each index that was asked about. The server counts the places in the list.
pub(super) fn by_index<T>(
    indices: &[usize],
    answers: impl IntoIterator<Item = (usize, T)>,
) -> Result<BTreeMap<usize, T>> {
    let mut checked = BTreeMap::new();
    for (place, answer) in answers {
        let index = *indices.get(place).ok_or_else(invalid_data)?;
        if checked.insert(index, answer).is_some() {
            return Err(invalid_data());
        }
    }
    if checked.len() == indices.len() { Ok(checked) } else { Err(invalid_data()) }
}

pub fn matches_owner(
    focus: culprit_protocol::request_work::RequestOrigin<'_>,
    epoch: Option<&str>,
    owner: &crate::local_source::Context,
) -> Result<()> {
    owner.require_session_of(focus.partition)?;
    let scope = CensusScope::of_request(&focus)?;
    if focus.database_writable.is_some() != scope.is_database() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let here = scope.native_context(owner, owner)?;
    if *focus.target != here.target
        || *focus.partition != here.partition
        || here.partition.native_epoch() != epoch
        || focus.database_writable != here.database_writable
        || ObservationBounds::new(focus.observed_at, &owner.activity.at).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}

pub(crate) fn selected_sql() -> String {
    participant_query(",CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability')) AS updateability", "")
}

/// Selected request check uses the same parameterization, native key decoder and role guard as enrichment.
pub async fn selected_check<R: SqlServerSession>(
    reader: &mut R,
    key: &ActivityKey,
    role: Option<bool>,
) -> Result<Check> {
    let sql = selected_sql();
    let rows = reader
        .query(&sql, vec![SqlParameter::Text(selector_keys(&[(0, key)])?)], 2)
        .await
        .map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    crate::plan_cache::reads::cached_statements::acquisition_frame::require_role(row, role)?;
    let check = Check::decode(row)?;
    if check.ordinal != 0 {
        return Err(invalid_data());
    }
    Ok(check)
}
