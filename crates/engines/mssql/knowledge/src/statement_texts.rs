//! The texts of statements and batches that an earlier read named by their handles.
//!
//! A handle stands for the same text as long as SQL Server keeps it. So the text belongs to the statement that the
//! earlier read saw, also when the session has moved on since.
//!
//! Only an idle session has no handle in an earlier read. Its last batch is asked for by the times of its last request.
use crate::activity::reads::visibility::MISSING_RIGHT_ERRORS;
use crate::changing_modules;
use crate::reads::{Hidden, Lacking, PartWithRights};
use crate::request_work::{decode_statement_identity, mssql_module_of_handle, mssql_text_identity};
use crate::rights;
use crate::row::{NativeRow, integer, invalid_data, optional_boolean, optional_integer, optional_text};
use crate::session::{LOCK_WAIT_AFTER_A_GUARD_MS, ReadError, SqlServerSession, is_lock_timeout, missing_reason};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::native_time;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{NativeActivityIdentity, NativeIdentity, Result};
use culprit_protocol::activity::{CodeIdentity, MissingReason};
use std::collections::{BTreeMap, BTreeSet};

mod by_handle;
#[cfg(any(test, feature = "native-test-support"))]
pub use by_handle::BEFORE_THE_HANDLE;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use by_handle::question as question_by_handle;
mod participants;
pub(crate) use by_handle::{query as query_by_handle, query_without_names, text_without_names, texts_by_handle};
pub(crate) use participants::{client_query, client_texts, participant_texts};

/// A scripted server can distinguish the preliminary read from the one that also resolves module names.
#[cfg(feature = "native-test-support")]
pub fn asks_for_client_text(sql: &str) -> bool {
    sql == client_query()
}

#[cfg(test)]
mod tests;

/// The names of procedures in an answer with texts. Each code without its name says which right shows it.
pub(crate) const MODULE_NAMES: PartWithRights = PartWithRights {
    rights: rights::DEFINITION,
    hides: &[Hidden::Column("module_name")],
    lacks: &[Lacking::Field("code")],
};

/// One read asks for this many different texts.
pub const MAX_TEXTS: usize = 128;

/// A text lookup can retry a changing module or ask for client SQL and module details separately.
/// Both paths share this ceiling.
pub const MOST_QUERIES: u32 = 2;

/// How long the read waits for the lock of a module that somebody began to change after the read had asked about it. The
/// second try then leaves that module out. Together they end early enough for a poll of a busy server.
const SHORT_LOCK_WAIT_MS: u32 = 100;

/// A text, and the most bytes of it that the caller takes. SQL Server counts two bytes for most characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WantedText {
    source: Source,
    start: u32,
    end: i32,
    largest: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    Handle(String),
    LastBatch { session: i16, login: String, began: String, ended: String },
}

impl WantedText {
    pub(crate) fn limit_bytes(&mut self, maximum: u32) {
        self.largest = self.largest.min(maximum);
    }

    pub fn statement(statement: &NativeIdentity, largest: u32) -> Option<Self> {
        let locator = decode_statement_identity(statement)?;
        let source = Source::Handle(locator.handle.for_the_server()?.to_owned());
        Some(Self { source, start: locator.start, end: locator.end, largest })
    }

    /// The whole text that the client sent, or the whole procedure.
    pub fn batch(code: &CodeIdentity, largest: u32) -> Option<Self> {
        Some(Self { source: Source::Handle(code.for_the_server()?.to_owned()), start: 0, end: -1, largest })
    }

    /// The last batch of an idle session, or the procedure that it called. The two times are those of its last request.
    /// If it has begun another one since, the text is missing.
    pub fn last_batch(session: &NativeActivityIdentity, began: &str, ended: &str, largest: u32) -> Option<Self> {
        let source = Source::LastBatch {
            session: session.id.parse().ok()?,
            login: native_time(&session.generation).ok()?,
            began: native_time(began).ok()?,
            ended: native_time(ended).ok()?,
        };
        Some(Self { source, start: 0, end: -1, largest })
    }

    /// The name of the procedure that runs, and whether somebody changes it. SQL Server named no statement in it.
    pub fn name(code: &CodeIdentity) -> Option<Self> {
        Self::batch(code, 0)
    }

    /// Whether the answer to this one is also the answer to the other.
    pub(crate) fn covers(&self, other: &Self) -> bool {
        let Self { source, start, end, largest } = self;
        (source, start, end) == (&other.source, &other.start, &other.end) && *largest >= other.largest
    }

    fn selector(&self, ordinal: usize) -> String {
        let Self { source, start, end, largest } = self;
        let source = match source {
            Source::Handle(handle) => {
                let module = mssql_module_of_handle(handle)
                    .map(|(database, object)| format!(" module_database=\"{database}\" module=\"{object}\""));
                format!("handle=\"{handle}\"{}", module.unwrap_or_default())
            }
            Source::LastBatch { session, login, began, ended } => {
                format!("session=\"{session}\" login=\"{login}\" began=\"{began}\" ended=\"{ended}\"")
            }
        };
        format!("<text ordinal=\"{ordinal}\" {source} begin=\"{start}\" end=\"{end}\" largest=\"{largest}\"/>")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementText {
    pub text: std::result::Result<String, PayloadUnavailable>,
    /// Schema and name of the procedure, function or trigger that the text belongs to, if it is in the database that
    /// the session reads. While somebody changes it, this can be a name that isn't committed yet.
    pub module: Option<String>,
    /// Which batch or procedure it was, if the caller asked for the last one of a session.
    pub code: Option<CodeIdentity>,
}

impl StatementText {
    pub(crate) fn missing(reason: PayloadUnavailable) -> Self {
        Self { text: Err(reason), module: None, code: None }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatementTexts {
    /// One for each wanted text, in the same order.
    pub texts: Vec<StatementText>,
    /// Why there is no answer for any of them.
    pub failed: Option<MissingReason>,
}

/// A session that is still idle after the same request. `t` is a row of `@text`.
const STILL_IDLE: &str = "s.session_id=t.session_id AND CONVERT(datetime2(7),s.login_time)=t.login_time
 AND CONVERT(datetime2(7),s.last_request_start_time)=t.began AND CONVERT(datetime2(7),s.last_request_end_time)=t.ended
 AND NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests r WHERE r.session_id=s.session_id)";

// The handle of a last batch is read first, and at the end the session must still be idle after the same request. So it
// can't be the handle of a later batch. SQL Server answers a kind of handle that it doesn't know with error 569, which
// ends the read, so only the kinds that stand for a text get through. Bytes 2 to 7 of a module's handle hold its
// database and its object, each with the lowest byte first, and two characters stand for a byte here.
const WANTED: &str = r#"
DECLARE /* culprit */ @wanted xml=CONVERT(xml,@P1),@refused bit=0;
DECLARE @text table(ordinal int PRIMARY KEY,handle varchar(130),begins int,ends int,largest int,module_database int,
 module int,session_id smallint,login_time datetime2(7),began datetime2(7),ended datetime2(7),database_id int);
INSERT @text SELECT n.value('@ordinal[1]','int'),n.value('@handle[1]','varchar(130)'),n.value('@begin[1]','int'),
 n.value('@end[1]','int'),n.value('@largest[1]','int'),n.value('@module_database[1]','int'),n.value('@module[1]','int'),
 n.value('@session[1]','smallint'),CONVERT(datetime2(7),n.value('@login[1]','varchar(40)'),126),
 CONVERT(datetime2(7),n.value('@began[1]','varchar(40)'),126),
 CONVERT(datetime2(7),n.value('@ended[1]','varchar(40)'),126),NULL FROM @wanted.nodes('/texts/text') w(n);
IF EXISTS(SELECT 1 FROM @text WHERE session_id IS NOT NULL)
"#;

/// The handles of the last batches, for the sessions that are still idle. Inside a BEGIN that the caller ends.
fn last_batches() -> String {
    format!(
        r#"BEGIN
 BEGIN TRY
  UPDATE t SET handle=CONVERT(varchar(130),last.handle,2),database_id=last.database_id FROM @text t
   CROSS APPLY(SELECT TOP (1) c.most_recent_sql_handle AS handle,s.database_id FROM sys.dm_exec_sessions s
   JOIN sys.dm_exec_connections c ON c.session_id=s.session_id AND c.most_recent_session_id=s.session_id
   AND c.parent_connection_id IS NULL AND c.most_recent_sql_handle>=0x01 AND c.most_recent_sql_handle<0x04
   WHERE {STILL_IDLE}) last OPTION(MAXDOP 1,LOOP JOIN);
 END TRY
 BEGIN CATCH
  IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;
  SET @refused=1;
 END CATCH;
"#
    )
}

/// What of [`query`] runs for these texts. The rest is for sessions whose last batch somebody asks for.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn that_runs(sql: &str, wanted: &str) -> String {
    if wanted.contains("session=\"") { sql.to_owned() } else { sql.replace(&last_batches(), "BEGIN") }
}

/// Which part of the text a row wants, and how long that is. `x` is the text.
const PART: &str = "OUTER APPLY(SELECT CASE WHEN t.begins<=DATALENGTH(x.text) THEN
 CASE WHEN t.ends=-1 OR CONVERT(bigint,t.ends)+2>DATALENGTH(x.text) THEN DATALENGTH(x.text)-t.begins
 ELSE CONVERT(bigint,t.ends)-t.begins+2 END END AS bytes) part";
const PAYLOAD: &str = "CASE WHEN part.bytes<=t.largest THEN
 SUBSTRING(x.text COLLATE Latin1_General_100_BIN2,t.begins/2+1,part.bytes/2) END AS payload";

pub fn query() -> String {
    format!(
        r#"{WANTED}{last_batches} UPDATE @text SET module_database=CONVERT(int,CONVERT(binary(2),SUBSTRING(handle,7,2)+SUBSTRING(handle,5,2),2)),
  module=CONVERT(int,CONVERT(binary(4),SUBSTRING(handle,15,2)+SUBSTRING(handle,13,2)+SUBSTRING(handle,11,2)
  +SUBSTRING(handle,9,2),2)) WHERE session_id IS NOT NULL AND handle LIKE '03%';
END;
{probe}SET LOCK_TIMEOUT {SHORT_LOCK_WAIT_MS};
SELECT /* culprit */ t.ordinal,CASE WHEN t.session_id IS NULL OR idle.still=1 THEN
 ISNULL({why_not},CASE WHEN t.largest=0 THEN 'not-collected' END)
 WHEN @refused=1 THEN 'restricted' ELSE 'missing' END AS missing,
 x.encrypted,part.bytes,
 CASE WHEN idle.still=1 THEN t.handle END AS last_handle,t.database_id AS last_database,
 CASE WHEN t.module_database=DB_ID() THEN {name} END AS module_name,
 {PAYLOAD}
FROM @text t
OUTER APPLY(SELECT 1 AS still FROM sys.dm_exec_sessions s WHERE t.handle IS NOT NULL AND {STILL_IDLE}) idle
OUTER APPLY sys.dm_exec_sql_text(CASE WHEN t.largest>0 AND {readable} THEN CONVERT(varbinary(64),t.handle,2) END) x
{PART}
OPTION(MAXDOP 1,LOOP JOIN);
SET LOCK_TIMEOUT {LOCK_WAIT_AFTER_A_GUARD_MS}"#,
        last_batches = last_batches(),
        name = changing_modules::name_in_this_database!("t.module"),
        probe = changing_modules::probe("SELECT handle FROM @text"),
        why_not = changing_modules::why_not("t.handle"),
        readable = changing_modules::readable("t.handle"),
    )
}

/// One query for all of them, and one answer for each, in the same order. An error ends the whole question.
/// The texts can hold customer data. The caller masks them before anything keeps them.
pub async fn statement_texts<R: SqlServerSession>(reader: &mut R, wanted: &[WantedText]) -> Result<StatementTexts> {
    let asked = distinct(wanted);
    let mut remaining = MOST_QUERIES;
    let read = ask(reader, &asked, &query(), all_in_one(&asked), &mut remaining).await?;
    Ok(restore_order(wanted, &asked, read))
}

type Order<'a> = BTreeMap<&'a WantedText, usize>;

fn distinct(wanted: &[WantedText]) -> Order<'_> {
    let mut asked = BTreeMap::new();
    for text in wanted {
        let next = asked.len();
        if next < MAX_TEXTS {
            asked.entry(text).or_insert(next);
        }
    }
    asked
}

fn restore_order(wanted: &[WantedText], asked: &Order<'_>, read: StatementTexts) -> StatementTexts {
    let StatementTexts { texts, failed } = read;
    let not_asked = StatementText::missing(PayloadUnavailable::NotCollected);
    let texts = wanted.iter().map(|text| asked.get(text).map_or(not_asked.clone(), |at| texts[*at].clone())).collect();
    StatementTexts { texts, failed }
}

fn all_in_one(asked: &Order<'_>) -> Vec<SqlParameter> {
    let selectors = asked.iter().map(|(text, ordinal)| text.selector(*ordinal)).collect::<String>();
    vec![SqlParameter::Text(format!("<texts>{selectors}</texts>"))]
}

async fn ask<R: SqlServerSession>(
    reader: &mut R,
    asked: &Order<'_>,
    sql: &str,
    parameters: Vec<SqlParameter>,
    remaining: &mut u32,
) -> Result<StatementTexts> {
    if asked.is_empty() {
        return Ok(StatementTexts::default());
    }
    let connection = reader.connection_generation();
    let result = loop {
        if *remaining == 0 {
            break Err(culprit_protocol::CollectionStop::QueryLimit.error());
        }
        *remaining -= 1;
        let result = reader.query(sql, parameters.clone(), asked.len()).await.map_err(ReadError::into_error);
        // A handle belongs to the source that the caller verified on its held connection.
        if connection.is_some() && reader.connection_generation() != connection {
            match result {
                Err(error) => break Err(error),
                Ok(_) => return Err(culprit_protocol::CollectionStop::SourceChanged.error()),
            }
        }
        // A module may have begun changing between its lock check and SQL lookup.
        if *remaining == 0 || !result.as_ref().is_err_and(is_lock_timeout) {
            break result;
        }
    };
    let rows = match result {
        Ok(rows) => rows,
        Err(error) => {
            let failed = missing_reason(error)?;
            let reason = match failed {
                MissingReason::NotInTime => PayloadUnavailable::NotInTime,
                _ if failed.lacks_a_right() => PayloadUnavailable::Restricted,
                MissingReason::LimitReached => PayloadUnavailable::NotCollected,
                MissingReason::Refused { .. }
                | MissingReason::UnclearLock
                | MissingReason::UnlistedHolder
                | MissingReason::CutList { .. }
                | MissingReason::LongQueue { .. } => PayloadUnavailable::SourceUnavailable,
            };
            return Ok(StatementTexts {
                texts: vec![StatementText::missing(reason); asked.len()],
                failed: Some(failed),
            });
        }
    };
    let mut answers = vec![StatementText::missing(PayloadUnavailable::SourceUnavailable); asked.len()];
    for row in &rows {
        // One row that can't be read leaves the other texts as they are.
        if let Ok((ordinal, answer)) = answer(row)
            && let Some(slot) = answers.get_mut(ordinal)
        {
            *slot = answer;
        }
    }
    Ok(StatementTexts { texts: answers, failed: None })
}

fn answer(row: &NativeRow) -> Result<(usize, StatementText)> {
    let ordinal = usize::try_from(integer(row, "ordinal")?).map_err(|_| invalid_data())?;
    let bytes = optional_integer(row, "bytes")?;
    let text = match (optional_text(row, "missing")?.as_deref(), optional_text(row, "payload")?) {
        (Some("being-changed"), _) => Err(PayloadUnavailable::BeingChanged),
        (Some("not-collected"), _) => Err(PayloadUnavailable::NotCollected),
        (Some("restricted"), _) => Err(PayloadUnavailable::Restricted),
        (Some("missing"), _) => Err(PayloadUnavailable::Missing),
        (Some(_), _) => return Err(invalid_data()),
        _ if optional_boolean(row, "encrypted")? == Some(true) => Err(PayloadUnavailable::Encrypted),
        (None, Some(text)) if bytes == i64::try_from(text.encode_utf16().count() * 2).ok() => Ok(text),
        (None, Some(_)) => return Err(invalid_data()),
        (None, None) if bytes.is_some() => Err(PayloadUnavailable::Oversized),
        (None, None) => Err(PayloadUnavailable::Missing),
    };
    let code = match (optional_text(row, "last_handle")?, optional_integer(row, "last_database")?) {
        (Some(handle), Some(database)) => {
            mssql_text_identity(&handle, u32::try_from(database).map_err(|_| invalid_data())?)
        }
        _ => None,
    };
    Ok((ordinal, StatementText { text, module: optional_text(row, "module_name")?, code }))
}
