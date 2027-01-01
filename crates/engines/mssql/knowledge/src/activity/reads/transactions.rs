//! Which transaction each session has open, since when, and how much log it has written.
use super::{roster::SessionNumber, text_list};
use crate::activity::session_context::MssqlSessionTransaction;
use crate::rights;
use crate::row::{NativeRow, optional_integer};
use crate::sql_time::native_time;
use culprit_model::{Counter, coverage::UnreadAnswer, error::SourceRefusal};
use culprit_protocol::CollectionStop;
use std::collections::BTreeMap;

/// A server seldom has more than a few hundred transactions at the same time. With this many entries each list stays
/// below 250 KB. If one of the lists is longer, no session gets a transaction, because the oldest one could be among
/// those that are missing. The poll says so.
const MOST_ENTRIES: usize = 5_000;
/// Only the log of tempdb is never limited or sent anywhere.
const TEMPDB: u32 = 2;

const OF_SESSIONS: &str = "session_transactions";
const BEGUN: &str = "begun_transactions";
const IN_DATABASES: &str = "database_transactions";
/// The number of the error with which SQL Server refused the lists.
const REFUSED: &str = "refused_transactions";

/// Reads the lists into variables.
///
/// A login without the right loses only this part of a poll. SQL Server refuses the views when it reaches them, so the
/// rest of the batch goes on.
pub(super) fn declaration() -> String {
    let list = |values: &[&str], rest: &str| text_list::select(MOST_ENTRIES + 1, values, rest);
    format!(
        "DECLARE /* culprit */ @{OF_SESSIONS} varchar(max),@{BEGUN} varchar(max),@{IN_DATABASES} varchar(max),@{REFUSED} int;
BEGIN TRY
 SELECT @{OF_SESSIONS}={of_sessions},
  @{BEGUN}={begun},
  @{IN_DATABASES}={in_databases} OPTION(MAXDOP 1);
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN({errors}) THROW;
 SET @{REFUSED}=ERROR_NUMBER();
END CATCH;
",
        of_sessions = list(
            &["t.session_id", "t.transaction_id", "CONVERT(int,t.is_user_transaction)"],
            "FROM sys.dm_tran_session_transactions t",
        ),
        begun = list(
            &["t.transaction_id", "CONVERT(varchar(40),CAST(t.transaction_begin_time AS datetime2),126)"],
            "FROM sys.dm_tran_active_transactions t",
        ),
        in_databases = list(
            &["t.transaction_id", "t.database_id", "t.database_transaction_log_bytes_used"],
            "FROM sys.dm_tran_database_transactions t WHERE @P1=0 OR t.database_id=DB_ID()",
        ),
        errors = super::visibility::MISSING_RIGHT_ERRORS,
    )
}

pub(super) fn columns() -> String {
    [OF_SESSIONS, BEGUN, IN_DATABASES, REFUSED].map(|name| format!(",@{name} AS {name}")).concat()
}

/// The oldest transaction of each session. In the poll of a database only one that has begun work in it counts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OpenTransactions(BTreeMap<SessionNumber, MssqlSessionTransaction>);

impl OpenTransactions {
    pub fn of(&self, session: SessionNumber) -> Option<&MssqlSessionTransaction> {
        self.0.get(&session)
    }

    pub fn read(answer: &NativeRow) -> Result<Self, UnreadAnswer> {
        match optional_integer(answer, REFUSED) {
            Ok(Some(_)) => {
                Err(UnreadAnswer::Refused(Box::new(SourceRefusal::missing_right(rights::SERVER_STATE.named))))
            }
            Ok(None) => Self::join(answer).unwrap_or(Err(UnreadAnswer::Stopped(CollectionStop::InvalidPage))),
            Err(_) => Err(UnreadAnswer::Stopped(CollectionStop::InvalidPage)),
        }
    }

    /// `None` if one of the texts is damaged.
    fn join(answer: &NativeRow) -> Option<Result<Self, UnreadAnswer>> {
        let of_sessions = text_list::entries::<3>(text_list::text(answer, OF_SESSIONS)?)?;
        let begun = text_list::entries::<2>(text_list::text(answer, BEGUN)?)?;
        let in_databases = text_list::entries::<3>(text_list::text(answer, IN_DATABASES)?)?;
        if [of_sessions.len(), begun.len(), in_databases.len()].into_iter().any(|entries| entries > MOST_ENTRIES) {
            return Some(Err(UnreadAnswer::Stopped(CollectionStop::RowLimit)));
        }
        let begun = begun
            .into_iter()
            .map(|[id, at]| Some((id.parse().ok()?, native_time(at).ok()?)))
            .collect::<Option<BTreeMap<u64, String>>>()?;
        let mut log = BTreeMap::<u64, u64>::new();
        for [id, database, bytes] in in_databases {
            let (database, bytes): (u32, u64) = (database.parse().ok()?, bytes.parse().ok()?);
            let written = log.entry(id.parse().ok()?).or_default();
            *written = written.saturating_add(if database == TEMPDB { 0 } else { bytes });
        }
        let mut oldest = BTreeMap::<SessionNumber, (&String, u64, bool)>::new();
        for [session, id, by_user] in of_sessions {
            let (session, id): (_, u64) = (session.parse().ok()?, id.parse().ok()?);
            let by_user = matches!(by_user, "0" | "1").then_some(by_user == "1")?;
            // The views are read one after the other, so a transaction can have ended in between.
            let Some(at) = begun.get(&id).filter(|_| log.contains_key(&id)) else { continue };
            let one = (at, id, by_user);
            oldest.entry(session).and_modify(|known| *known = (*known).min(one)).or_insert(one);
        }
        let known = |(at, id, by_user): (&String, u64, bool)| MssqlSessionTransaction {
            id: id.to_string(),
            began_without_offset: Some(at.clone()),
            opened_by_user: Some(by_user),
            log_bytes: log.get(&id).copied().map(Counter::new),
        };
        Some(Ok(Self(oldest.into_iter().map(|(session, one)| (session, known(one))).collect())))
    }
}

#[cfg(test)]
mod tests;
