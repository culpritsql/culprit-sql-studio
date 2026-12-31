//! Sessions of the scripted server that waited for each other until SQL Server ended one of them. Its own event
//! session keeps the graph.

use super::scripted_server::text;
use chrono::{DateTime, Utc};
use culprit_mssql::deadlock_history::reads::database::fixture::{configuration, target};
use culprit_mssql::row::{NativeRow, Val, replace};

pub(super) struct Party {
    pub(super) session: i64,
    pub(super) hash: &'static str,
    pub(super) sql: &'static str,
    /// Azure SQL Database often shows only what the session sent, and of the statement that waited its hash.
    pub(super) sent: Option<&'static str>,
    /// The row that it has. The one before it waits for it.
    pub(super) row: &'static str,
}

pub(super) struct ScriptedDeadlock {
    pub(super) at: DateTime<Utc>,
    pub(super) object: &'static str,
    /// Each waits for the next one, and the last for the first. SQL Server ended the first one.
    pub(super) parties: Vec<Party>,
}

impl ScriptedDeadlock {
    /// `None` is a statement that has nothing to do with the event session.
    pub(super) fn answer(
        deadlocks: &[Self],
        database: &str,
        sql: &str,
        edition: i64,
        now: DateTime<Utc>,
    ) -> Option<Vec<NativeRow>> {
        let now_there = || text(now.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string());
        let row = if sql.contains("AS edition,DB_NAME() AS db,") {
            NativeRow::of(&[("edition", Val::Int(edition)), ("db", text(database)), ("observed_at", now_there())])
        } else if sql.contains("s.dropped_event_count") {
            let seen = deadlocks.iter().filter(|deadlock| deadlock.at <= now).zip(1..);
            let ring = target(&seen.map(|(deadlock, sequence)| deadlock.event(database, sequence)).collect::<Vec<_>>());
            replace(&ring, &[("counted_at", now_there())])
        } else if sql.contains("sys.database_event_session_actions") {
            replace(&configuration(), &[("maximum_events", Val::Int(256))])
        } else {
            return None;
        };
        Some(vec![row])
    }

    fn event(&self, database: &str, sequence: u64) -> String {
        let at = self.at.format("%Y-%m-%dT%H:%M:%S%.3fZ");
        let next = |at: usize| &self.parties[(at + 1) % self.parties.len()];
        let process = |party: &Party, waits_for: &Party| {
            let (frame, module) = party.sent.map_or((party.sql, "adhoc"), |_| ("unknown", "unknown"));
            format!(
                r#"<process id="process{id}" spid="{id}" status="suspended" waitresource="KEY: 7:72057594047234048 ({row})" waittime="2100" lockMode="X" transactionname="user_transaction" clientapp="app" hostname="app_host" loginname="app_user" currentdb="7" currentdbname="{database}"><executionStack><frame procname="{module}" line="1" stmtstart="0" stmtend="-1" sqlhandle="0x02{id:038x}{zeros}" queryhash="0x{hash}">{frame}</frame></executionStack><inputbuf>{sent}</inputbuf></process>"#,
                id = party.session,
                row = waits_for.row,
                zeros = "0".repeat(24),
                hash = party.hash,
                sent = party.sent.unwrap_or(party.sql),
            )
        };
        let lock = |owner: &Party, waiter: &Party| {
            format!(
                r#"<keylock hobtid="72057594047234048" dbid="7" objectname="{database}.{object}" indexname="PK" id="lock{row}" mode="X"><owner-list><owner id="process{owner}" mode="X"/></owner-list><waiter-list><waiter id="process{waiter}" mode="X" requestType="wait"/></waiter-list></keylock>"#,
                object = self.object,
                row = owner.row,
                owner = owner.session,
                waiter = waiter.session,
            )
        };
        let around = || self.parties.iter().enumerate();
        let processes: String = around().map(|(at, party)| process(party, next(at))).collect();
        let locks: String = around().map(|(at, party)| lock(next(at), party)).collect();
        format!(
            r#"<event name="database_xml_deadlock_report" package="sqlserver" timestamp="{at}"><action name="event_sequence" package="package0"><value>{sequence}</value></action><data name="xml_report"><value><deadlock><victim-list><victimProcess id="process{ended}"/></victim-list><process-list>{processes}</process-list><resource-list>{locks}</resource-list></deadlock></value></data></event>"#,
            ended = self.parties[0].session,
        )
    }
}
