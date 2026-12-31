//! Who stopped the sending of a distributed table, asked only while a queue of the database is stopped.
use std::collections::BTreeSet;

use chrono::TimeDelta;
use culprit_model::{
    Result,
    coverage::{SourcePart, WhyPartial},
};

use super::{
    CapturedRows, DeclaredRead, Effort, Identity, SendingStopRow, SendingStops, Session, Window, decode_response,
    invalid_response, query_log::whole_texts,
};
use crate::evidence::ClickHouseObservation;

/// ClickHouse forgets a stop when it restarts. Few keep their log of queries for longer than this.
const LOOKS_BACK: TimeDelta = TimeDelta::days(7);

impl SendingStops {
    pub(super) async fn capture(
        session: &impl Session,
        owner: &Identity,
        tables: &BTreeSet<String>,
        effort: &mut Effort,
    ) -> Result<CapturedRows> {
        let until = owner.clock()?;
        let looks_back = LOOKS_BACK.min(TimeDelta::seconds(i64::from(owner.uptime_s)));
        let wanted = Window { start: until - looks_back, end: until };
        let parameters = |window: &Window| {
            let mut parameters = window.parameters(Self::READ.row_limit);
            parameters.extend(whole_texts());
            parameters
        };
        let (answer, window) = effort.read(session, &Self::READ, &wanted, parameters).await?;
        let rows = decode_response::<SendingStopRow>(&answer)?;
        if rows.iter().any(|row| row.node != owner.node) {
            return Err(invalid_response());
        }
        let (stops, part) = newest_stops(&rows, tables, &owner.database);
        Ok(CapturedRows { unread_log: window.unread_of(&wanted), ..CapturedRows::new(stops, part) })
    }
}

/// The answer has the newest statement about each table, the newest one about all of them, and the newest one that nobody
/// could read. That one can be about any table, so it hides who stopped those whose own statement is older.
fn newest_stops(
    rows: &[SendingStopRow],
    tables: &BTreeSet<String>,
    database: &str,
) -> (Vec<ClickHouseObservation>, Option<SourcePart>) {
    let about = |table: &str| rows.iter().find(|row| row.is_read != 0 && row.of_table == table);
    let not_understood = rows.iter().find(|row| row.is_read == 0).map(|row| row.ended_us);
    let mut stops = Vec::new();
    let mut lacks_one = false;
    for table in tables {
        let row = [about(table), about("")].into_iter().flatten().max_by_key(|row| row.ended_us);
        if not_understood.is_some_and(|at| row.is_none_or(|row| row.ended_us <= at)) {
            lacks_one = true;
        } else if let Some(row) = row.filter(|row| row.is_stop != 0) {
            let stop = row.stop(database, table);
            lacks_one |= stop.is_none();
            stops.extend(stop);
        }
    }
    (stops, lacks_one.then_some(SourcePart::Because(WhyPartial::NotUnderstood)))
}
