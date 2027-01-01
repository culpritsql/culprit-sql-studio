//! What SQL Server writes when one search finds several deadlocks: all of them in one report, first every victim, then every
//! process, then every lock.
use std::ops::Range;

/// What the report calls a session.
pub fn process_of(session: usize) -> String {
    format!("processe{:08x}", 0x0868_64e8 + session * 0x3e0)
}

/// The first deadlock has the sessions 100 and 101, the next one 102 and 103. SQL Server ends the first one of each.
pub fn one_report(deadlocks: Range<usize>) -> String {
    let (victim, other) = (|deadlock: usize| 100 + 2 * deadlock, |deadlock: usize| 101 + 2 * deadlock);
    let victims = deadlocks.clone().map(|nth| format!(r#"<victimProcess id="{}"/>"#, process_of(victim(nth))));
    let process = |session: usize, sql: String| {
        let id = process_of(session);
        format!(
            r#"<process id="{id}" logused="240" waittime="4806" lasttranstarted="2026-10-11T12:04:41.457" lockMode="X" spid="{session}" ecid="0" lastbatchstarted="2026-10-11T12:04:36.583" clientapp="billing" hostname="worker-2" loginname="app" isolationlevel="read committed (2)" xactid="{session}" currentdb="5" currentdbname="shop"><executionStack><frame procname="adhoc" line="1">{sql}</frame></executionStack><inputbuf>{sql}</inputbuf></process>"#
        )
    };
    let processes = |session: fn(usize) -> usize, table: &'static str| {
        deadlocks
            .clone()
            .map(move |nth| process(session(nth), format!("UPDATE dbo.{table} SET note = 1 WHERE id = {nth}")))
    };
    let lock = |table: &str, nth: usize, holder: usize, waiter: usize| {
        let (holder, waiter) = (process_of(holder), process_of(waiter));
        format!(
            r#"<keylock hobtid="72057594045792256" dbid="5" objectname="shop.dbo.{table}" indexname="PK_{table}" id="lock_{table}_{nth}" mode="X"><owner-list><owner id="{holder}" mode="X"/></owner-list><waiter-list><waiter id="{waiter}" mode="X" requestType="wait"/></waiter-list></keylock>"#
        )
    };
    let locks = deadlocks
        .clone()
        .map(|nth| lock("orders", nth, other(nth), victim(nth)) + &lock("items", nth, victim(nth), other(nth)));
    format!(
        "<deadlock><victim-list>{}</victim-list><process-list>{}{}</process-list><resource-list>{}</resource-list></deadlock>",
        victims.collect::<String>(),
        processes(victim, "orders").collect::<String>(),
        processes(other, "items").collect::<String>(),
        locks.collect::<String>(),
    )
}
