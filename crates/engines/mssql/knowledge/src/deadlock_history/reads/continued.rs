//! Read the deadlocks in the files of `system_health`, each time from where the last read ended.
//!
//! SQL Server writes an event into the file up to two minutes after it happened, and later events can come first. So the
//! end of a read is a position in a file and not a time: whatever comes after it is new, however old it is. If the server
//! has started again or the file is gone, the read goes back to the time that it is asked for. What it delivered shortly
//! before is part of the position, so no deadlock counts twice then.
use super::native::{self, Covered, Event};
use crate::event_files::{self, EVENT_AS_TEXT, FILES};
use crate::row::{NativeRow, integer, invalid_data, optional_integer, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::{TICK, UtcPredicate};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{Result, parse_utc_instant, time::canonical_time};
use serde::{Deserialize, Serialize};

/// More than this many deadlocks in the last minutes are only told apart by the position in the file.
const REMEMBERED: usize = 512;

/// Where the next read goes on. The collector keeps it and hands it back without looking into it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Position {
    /// The start of the server and the configuration of its files. Under another one, the offset means nothing.
    epoch: String,
    /// Absent when SQL Server didn't list its files.
    file: Option<String>,
    /// The last block of the file that was read. Absent at the beginning of the file.
    after: Option<i64>,
    /// How many deadlocks behind that block are done, because an answer can end within a block.
    done: i64,
    /// When each deadlock happened that the next read could find again, and its short name.
    delivered: Vec<(String, String)>,
}

pub(super) struct Request<'a> {
    pub pattern: &'a str,
    pub epoch: &'a str,
    pub after: Option<&'a str>,
    pub window: (DateTime<Utc>, DateTime<Utc>),
    pub limits: Limits,
}

/// What one answer may hold.
#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub deadlocks: usize,
    /// All texts together.
    pub bytes: u32,
    /// What the driver takes in one answer.
    pub answer_bytes: u32,
}

/// What a position keeps of a deadlock's ID. 64 bits tell a few hundred of them apart.
fn short(id: &str) -> &str {
    &id[..id.len().min(16)]
}

/// The newest file, and the one before it if the newest begins too late. More are never opened: a file has up to 100 MB on
/// a new server, and reading it takes about 50 ms of CPU.
///
/// The walk to the end of a file touches 16 blocks of 100 MB and comes first. So an event that is written meanwhile is
/// found by the next read. It ends by the clock, and then the part before it counts as unread.
///
/// Names are in the order of time, unless somebody set the clock back. Then only the file that was written last is read.
///
/// Each event takes its share of the answer from what is left of it, so the first one has all of the answer. The first
/// that finds no room comes without its text and says where the next read begins. None behind it is sent.
pub fn events_sql() -> String {
    let shared_out = format!(
        "SELECT *,SUM(share) OVER(ORDER BY n ROWS UNBOUNDED PRECEDING) AS until FROM (
 SELECT *,{EVENT_AS_TEXT}+CASE WHEN DATALENGTH(event_xml)<=@P8 THEN DATALENGTH(event_xml) ELSE 0 END AS share FROM @found) sized"
    );
    format!(
        r"DECLARE /* culprit */ @started datetime2=SYSUTCDATETIME(),{FILES}
DECLARE @from datetime2(7)=CONVERT(datetime2(7),@P4,127),@newest nvarchar(260)=(SELECT MAX(path) FROM @files),@older nvarchar(260);
DECLARE @path nvarchar(260),@start bigint,@first datetime2(7),@missing datetime2(7),@at datetime2(7),@done bit,@skip bigint=0,@waiting datetime2(7),@end bigint,@before bigint,@next bigint;
DECLARE @found TABLE(n int IDENTITY PRIMARY KEY,path nvarchar(260),start bigint,number bigint,file_name nvarchar(260),file_offset bigint,at datetime2(7),event_xml nvarchar(max));
IF TRY_CONVERT(bigint,SUBSTRING(@newest,LEN(@newest)-21,18))>DATEDIFF_BIG(ms,'2020-01-01',@started)*10000+132223104000000000
 OR EXISTS(SELECT * FROM @files n JOIN @files w ON n.path=@newest AND w.written>DATEADD(minute,5,n.written))
 SELECT TOP(1) @newest=path FROM @files ORDER BY written DESC,path DESC;
ELSE SET @older=(SELECT MAX(path) FROM @files WHERE path<@newest);
SELECT @path=path,@start=NULLIF(@P6,-1),@skip=@P9 FROM @files WHERE path=@folder+@P5 AND path IN(@newest,@older);
IF @start IS NOT NULL
BEGIN
 BEGIN TRY SELECT TOP(1) @next=file_offset FROM sys.fn_xe_file_target_read_file(@path,NULL,@path,@start) OPTION(MAXDOP 1); END TRY
 BEGIN CATCH SELECT @path=NULL,@start=NULL,@skip=0; END CATCH;
END;
IF @path IS NULL
BEGIN
 SET @path=@newest;
 SELECT TOP(1) @first=timestamp_utc FROM sys.fn_xe_file_target_read_file(@path,NULL,NULL,NULL) OPTION(MAXDOP 1);
 IF @older IS NOT NULL AND ISNULL(@first,@started)>@from
 BEGIN
  SELECT @path=@older,@first=NULL;
  SELECT TOP(1) @first=timestamp_utc FROM sys.fn_xe_file_target_read_file(@path,NULL,NULL,NULL) OPTION(MAXDOP 1);
 END;
 IF ISNULL(@first,@started)>@from AND (@P7=1 OR @first IS NULL AND CHARINDEX(N'*',@path)>0
  OR EXISTS(SELECT * FROM @files WHERE path NOT IN(@path,@newest))) SET @missing=ISNULL(@first,@started);
END;
WHILE 1=1
BEGIN
 SELECT @end=@start,@before=@start,@done=CASE WHEN CHARINDEX(N'*',@path)>0 THEN 1 ELSE 0 END;
 WHILE @done=0 AND SYSUTCDATETIME()<DATEADD(ms,700,@started)
 BEGIN
  SET @next=NULL;
  SELECT TOP(1) @next=file_offset,@at=timestamp_utc
   FROM sys.fn_xe_file_target_read_file(@path,NULL,CASE WHEN @end IS NOT NULL THEN @path END,@end) OPTION(MAXDOP 1);
  IF @next IS NULL SET @done=1; ELSE SELECT @before=@end,@end=@next;
 END;
 IF @done=0
 BEGIN
  SELECT @end=@before,@missing=CASE WHEN ISNULL(@at,@started)>@from THEN ISNULL(@at,@started) ELSE @missing END;
  BREAK;
 END;
 INSERT @found(path,start,number,file_name,file_offset,at,event_xml)
  SELECT TOP(@P1) @path,@start,number,file_name,file_offset,at,CAST(event_data AS nvarchar(max)) FROM (
   SELECT ROW_NUMBER() OVER(ORDER BY (SELECT NULL)) AS number,file_name,file_offset,CAST(timestamp_utc AS datetime2(7)) AS at,event_data
   FROM sys.fn_xe_file_target_read_file(@path,NULL,CASE WHEN @start IS NOT NULL THEN @path END,@start)
   WHERE object_name=N'xml_deadlock_report') listed
  WHERE number>@skip AND at>=@from OPTION(MAXDOP 1);
 IF @@ROWCOUNT=@P1 OR @path=@newest BREAK;
 SELECT @path=@newest,@start=NULL,@skip=0;
END;
SELECT @waiting=MIN(at) FROM ({shared_out}) f WHERE until>@P10 OPTION(MAXDOP 1);
SELECT s.*,f.path AS event_path,f.start AS event_start,f.number AS event_number,f.file_name,f.file_offset,CONVERT(varchar(40),f.at,127)+'Z' AS at,
 DATALENGTH(f.event_xml) AS event_bytes,CASE WHEN DATALENGTH(f.event_xml)<=@P8 AND f.until<=@P10 THEN f.event_xml END AS event_xml
FROM (SELECT @path AS end_path,@end AS end_offset,CONVERT(varchar(40),@missing,127)+'Z' AS missing_until,
 CONVERT(varchar(40),@waiting,127)+'Z' AS waiting_from) s
LEFT JOIN ({shared_out}) f ON f.until-f.share<=@P10 ORDER BY f.n OPTION(MAXDOP 1);"
    )
}

pub(super) async fn read<R: SqlServerSession>(io: &mut R, request: &Request<'_>) -> Result<Covered> {
    let (from, until) = request.window;
    let before = request.after.and_then(|position| serde_json::from_str::<Position>(position).ok());
    let (folder, name) = event_files::folder_and_name(request.pattern);
    let (file, offset, done) = match &before {
        Some(Position { epoch, file: Some(file), after, done, .. }) if epoch == request.epoch => {
            (file.as_str(), after.unwrap_or(-1), *done)
        }
        _ => ("", -1, 0),
    };
    let delivered = before.as_ref().map(|position| position.delivered.as_slice()).unwrap_or_default();
    let rows = request.limits.deadlocks + delivered.len() + 1;
    // The older file ends the read when it is full, so the newest one adds at most as many rows again.
    let most = 2 * rows;
    // The first event without room still says where it is.
    let all = event_files::text_bytes(request.limits.answer_bytes, 0).min(request.limits.bytes);
    let room = all.saturating_sub(EVENT_AS_TEXT);
    let largest = room.saturating_sub(EVENT_AS_TEXT);
    let parameters = vec![
        SqlParameter::Integer(crate::row::narrow(rows)?),
        SqlParameter::Text(folder.into()),
        SqlParameter::Text(name.into()),
        UtcPredicate::AtOrAfter.text_parameter(&from.to_rfc3339())?,
        SqlParameter::Text(file.into()),
        SqlParameter::Integer(offset),
        SqlParameter::Integer(request.after.is_some().into()),
        SqlParameter::Integer(largest.into()),
        SqlParameter::Integer(done),
        SqlParameter::Integer(room.into()),
    ];
    let answer = io.query(&events_sql(), parameters, most).await.map_err(ReadError::into_error)?;
    let end = answer.first().ok_or_else(invalid_data)?;
    let mut found = Vec::new();
    for row in &answer {
        if let Some(path) = optional_text(row, "event_path")? {
            found.push(Found::decode(row, path, largest)?);
        }
    }

    let mut missing = optional_text(end, "missing_until")?.map(|at| instant(&at)).transpose()?;
    let mut events = Vec::new();
    let mut deadlocks = 0;
    // The first event that waits for the next read, and the earliest time of those that found no room.
    let mut waiting = None;
    let no_room_from = optional_text(end, "waiting_from")?.map(|at| instant(&at)).transpose()?;
    let mut stopped = no_room_from.filter(|at| *at < until);
    for (index, row) in found.iter_mut().enumerate() {
        if row.at >= until {
            waiting.get_or_insert((index, row.number));
            continue;
        }
        match std::mem::replace(&mut row.content, Content::NoRoom) {
            Content::Read(event) if event.ids().all(|id| delivered.iter().any(|(_, name)| name == short(id))) => {}
            Content::Read(event) if deadlocks + event.graphs.len() <= request.limits.deadlocks => {
                deadlocks += event.graphs.len();
                events.push(event);
            }
            // It would stop every read from now on. So it counts as unread, and the read goes on behind it.
            Content::Read(event) if event.graphs.len() > request.limits.deadlocks => {
                missing = missing.max(Some(row.at + TICK));
            }
            Content::TooLarge => missing = missing.max(Some(row.at + TICK)),
            Content::Read(_) | Content::NoRoom => {
                waiting.get_or_insert((index, row.number));
                stopped = Some(stopped.map_or(row.at, |before| before.min(row.at)));
            }
        }
    }

    // A file that filled its rows can hold more, and an event that is too large can be the last that an answer names. The
    // next read begins behind it.
    let full = |row: &Found| found.iter().filter(|other| other.path == row.path).count() == rows;
    if waiting.is_none()
        && let Some(last) = found.last().filter(|row| no_room_from.is_some() || full(row))
    {
        waiting = Some((found.len() - 1, last.number + 1));
        stopped = Some(stopped.map_or(last.at, |before| before.min(last.at)));
    }

    let (path, after, done) = match waiting {
        Some((index, next)) => {
            let path = &found[index].path;
            let of_the_file: Vec<_> = found[..=index].iter().filter(|row| row.path == *path).collect();
            let (after, done) = in_front_of(next, &of_the_file);
            (path.clone(), after, done)
        }
        None => (text(end, "end_path")?, optional_integer(end, "end_offset")?, 0),
    };
    // Without a list of files, the path is a pattern, and an offset doesn't say in which file.
    let file = (!path.contains('*')).then(|| event_files::folder_and_name(&path).1.to_owned());
    let again = stopped.unwrap_or(until) - TimeDelta::seconds(super::system_health::LATE_BY_SECONDS.into());
    let mut remembered = delivered.to_vec();
    remembered
        .extend(events.iter().flat_map(|event: &Event| event.ids().map(|id| (event.at.clone(), short(id).to_owned()))));
    remembered.retain(|(at, _)| instant(at).is_ok_and(|at| at >= again));
    remembered.drain(..remembered.len().saturating_sub(REMEMBERED));
    let after = after.filter(|_| file.is_some());
    let next = Position { epoch: request.epoch.into(), after, done, file, delivered: remembered };
    events.sort_by(|a, b| (&a.at, a.offset.len(), &a.offset).cmp(&(&b.at, b.offset.len(), &b.offset)));
    Ok(Covered {
        events,
        retained_from: missing.map(|at| at.min(until)).filter(|at| *at > from).map(|at| at.to_rfc3339()),
        read_until: stopped.map(|at| at.to_rfc3339()),
        next: Some(serde_json::to_string(&next).map_err(|_| invalid_data())?),
    })
}

/// The last block that is done before the event with the number `next`, and how many events behind that block are done too.
/// `of_the_file` has at least one event, and `next` isn't in front of the last of them.
fn in_front_of(next: i64, of_the_file: &[&Found]) -> (Option<i64>, i64) {
    // An event that is too old isn't in the answer. If one is missing between two others, nobody knows its block.
    let begins_a_block = |pair: &&[&Found]| pair[0].offset < pair[1].offset && pair[0].number + 1 == pair[1].number;
    match of_the_file.windows(2).rev().find(begins_a_block) {
        Some([before, first]) => (Some(before.offset), next - first.number),
        _ => (of_the_file[0].start, next - 1),
    }
}

/// One event of the answer.
struct Found {
    path: String,
    /// Where the read of this file began.
    start: Option<i64>,
    /// The how manieth deadlock it is behind that place, counted from 1.
    number: i64,
    offset: i64,
    at: DateTime<Utc>,
    content: Content,
}

enum Content {
    Read(Event),
    /// The events before it filled the answer.
    NoRoom,
    /// It wouldn't even fit into an answer of its own.
    TooLarge,
}

impl Found {
    fn decode(row: &NativeRow, path: String, largest: u32) -> Result<Self> {
        let content = if integer(row, "event_bytes")? > i64::from(largest) {
            Content::TooLarge
        } else if optional_text(row, "event_xml")?.is_none() {
            Content::NoRoom
        } else {
            Content::Read(native::decode_with_parser(row).map_err(|failure| failure.error)?)
        };
        Ok(Self {
            path,
            start: optional_integer(row, "event_start")?,
            number: integer(row, "event_number")?,
            offset: integer(row, "file_offset")?,
            at: instant(&text(row, "at")?)?,
            content,
        })
    }
}

fn instant(at: &str) -> Result<DateTime<Utc>> {
    parse_utc_instant(&canonical_time(at)?).map_err(|_| invalid_data())
}

#[cfg(test)]
mod tests;
