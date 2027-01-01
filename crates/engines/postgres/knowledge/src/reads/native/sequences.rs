//! How far the sequences of a database have counted, read the same way for a scan and for a capture.
//!
//! PostgreSQL 14 to 17 lock a sequence for whoever asks for its value, and keep the lock until the transaction ends. All
//! sessions of a server share one table of such locks, and once it's full, their statements fail. So the read lists the
//! sequences first, which locks none of them. Then it asks for the values in steps, each a transaction of its own that
//! takes a small part of the places that are free. PostgreSQL 18 can tell a value and let go of the sequence at once.
//!
//! How much a sequence has left shows only its value. So an answer that has no room for all of them keeps those that come
//! closest to their end, and the read looks at many more than it keeps.
//! https://github.com/postgres/postgres/blob/REL_17_STABLE/src/backend/commands/sequence.c (lock_and_open_sequence)
//! https://github.com/postgres/postgres/blob/REL_18_STABLE/src/backend/commands/sequence.c (pg_get_sequence_data)
use super::*;
use crate::{
    catalog_scan::{SEQUENCE_OBJECT, SEQUENCES_SOURCE, decode_sequence, project_sequence},
    family::{
        activity::{LOCK_TABLE_SIZE, MAX_POSSIBLE_LOCKS},
        session::refused_only_this_statement,
    },
    reads::paged::PageStatement,
};
use culprit_model::{
    Error, MeasurementScope,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    coverage::{ChosenBy, SourcePart, UnreadValues},
    native_counters::NativeCounterSet,
    resources::LowSequenceHeadroom,
};
use culprit_protocol::{
    NativeRow,
    list_parts::{ListLimits, SlowStatement, Took},
    text_query::ArrayParameter,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::{Duration, Instant},
};

/// One step takes at most one of so many free places for locks. A server with 100 connections has 6,400 places, so a step
/// takes 320 of them if nobody else has any, and fewer the more the others have. The server can hold more locks than that
/// for as long as it has shared memory to spare. That is the reserve of everybody, so the read doesn't count on it.
pub const PLACES_FOR_ONE: u64 = 20;
/// So many values cost less than 30 ms.
const LARGEST_STEP: u64 = 500;
/// The read looks at so many sequences at least, also if its answer has room for fewer.
const LOOKED_AT: usize = culprit_model::limits::MAX_RESULT_ROWS - 1;
/// How long a step waits for a sequence that another session has locked. While it waits, it keeps the others of its step.
const PATIENCE: Duration = Duration::from_millis(100);
/// How often the read sends a step that the server refuses.
const TRIES: u32 = 3;
/// At the end the read asks whether it is still the same server.
const CLOSING: Duration = Duration::from_secs(1);
/// What people know the value as.
const VALUE: &str = "last_value";

/// Whether the server lets go of a sequence as soon as it has told its value.
const fn lets_go_at_once(version: u32) -> bool {
    version >= 180_000
}

/// How many places for locks are free on the server now. NULL if the read needs none.
fn free_places(version: u32) -> String {
    if lets_go_at_once(version) {
        return "NULL::bigint".into();
    }
    // The list of the locks holds up the other sessions while it's read. A server with that many places has enough.
    format!(
        "(SELECT CASE WHEN places.of_all<={MAX_POSSIBLE_LOCKS} THEN greatest(places.of_all-(SELECT count(*) FROM pg_catalog.pg_locks WHERE NOT fastpath),0) ELSE places.of_all END FROM (SELECT {LOCK_TABLE_SIZE} AS of_all) places)"
    )
}

/// How many sequences the read looks at.
fn looked_at(rows: usize) -> usize {
    rows.max(LOOKED_AT)
}

/// Those that can have used the most of their numbers come first. The server counts how often each sequence was read or
/// written since it last reset its statistics, and tells that without a lock. Without such counts, those with the fewest
/// numbers come first. If there is no time for all of them, the last ones lack their value.
fn list_sql(version: u32, rows: usize) -> String {
    let places = free_places(version);
    format!(
        "SELECT listed.sequence_oid, listed.database_oid, listed.name, listed.table_name, listed.step, listed.min_value, listed.max_value, listed.cycle, (count(*) OVER ())::text AS all_rows, {places}::text AS free_places, ({LOCK_TABLE_SIZE}<={MAX_POSSIBLE_LOCKS})::text AS shows_locks
   FROM (SELECT c.oid::text AS sequence_oid,
                (SELECT oid::text FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()) AS database_oid,
                n.nspname || '.' || c.relname AS name, own.table_name, s.seqincrement::text AS step,
                greatest(s.seqmin, coalesce(own.col_min, s.seqmin))::text AS min_value,
                least(s.seqmax, coalesce(own.col_max, s.seqmax))::text AS max_value, s.seqcycle AS cycle,
                (pg_catalog.pg_stat_get_blocks_fetched(c.oid) + 1)::numeric * abs(s.seqincrement::numeric) * s.seqcache AS used
           FROM pg_catalog.pg_sequence s
           JOIN pg_catalog.pg_class c ON c.oid = s.seqrelid AND c.relkind = 'S'
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           LEFT JOIN LATERAL (
                SELECT tn.nspname || '.' || tc.relname AS table_name,
                       CASE a.atttypid WHEN 21 THEN -32768::bigint WHEN 23 THEN -2147483648::bigint END AS col_min,
                       CASE a.atttypid WHEN 21 THEN 32767::bigint WHEN 23 THEN 2147483647::bigint END AS col_max
                  FROM pg_catalog.pg_depend d
                  JOIN pg_catalog.pg_class tc ON tc.oid = d.refobjid
                  JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace
                  JOIN pg_catalog.pg_attribute a ON a.attrelid = tc.oid AND a.attnum = d.refobjsubid AND NOT a.attisdropped
                 WHERE d.classid = 'pg_catalog.pg_class'::regclass AND d.objid = c.oid
                   AND d.refclassid = 'pg_catalog.pg_class'::regclass AND d.refobjsubid > 0 AND d.deptype IN ('a', 'i')
                 LIMIT 1
           ) own ON true
          WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND NOT pg_catalog.pg_is_other_temp_schema(n.oid)
        ) listed
  ORDER BY listed.used / nullif(listed.max_value::numeric - listed.min_value::numeric, 0) DESC, listed.sequence_oid::bigint LIMIT {rows}"
    )
}

/// The values of one step. NULL if nobody has used the sequence yet, or if the login may not read it. The time limit for
/// locks holds for this transaction alone, and is set before the first of them.
///
/// Other sessions can have filled the table of the locks since the step was planned. So the statement counts the free
/// places again before its first lock, and takes none if the step has become too large.
fn values_sql(version: u32) -> String {
    let patience =
        format!("(SELECT pg_catalog.set_config('lock_timeout','{}ms',true)) IS NOT NULL", PATIENCE.as_millis());
    let (value, from) = if lets_go_at_once(version) {
        let from = format!(
            "CROSS JOIN LATERAL pg_catalog.pg_get_sequence_data(CASE WHEN {patience} THEN c.oid END::regclass) told"
        );
        ("CASE WHEN told.is_called THEN told.last_value END".to_owned(), from)
    } else {
        // A standby has no values of unlogged sequences, and some releases end the statement instead of saying so.
        let value = format!(
            "CASE WHEN {patience} AND (room.free+{PLACES_FOR_ONE}-1)/{PLACES_FOR_ONE}>=pg_catalog.cardinality($1::bigint[]) THEN CASE WHEN pg_catalog.has_sequence_privilege(c.oid,'SELECT,USAGE') AND NOT (c.relpersistence='u' AND pg_catalog.pg_is_in_recovery()) THEN pg_catalog.pg_sequence_last_value(c.oid) END END"
        );
        (value, String::new())
    };
    let room = free_places(version);
    format!(
        "WITH room AS MATERIALIZED (SELECT {room} AS free) SELECT c.oid::text AS sequence_oid, ({value})::text AS current_value, room.free::text AS free_places FROM room CROSS JOIN pg_catalog.pg_class c {from} WHERE c.oid = ANY ($1::bigint[]::oid[]) AND c.relkind = 'S'"
    )
}

/// Which sequences of a step another session has locked, or waits to lock, in a way that a read has to wait for.
/// https://www.postgresql.org/docs/current/explicit-locking.html#LOCKING-TABLES
fn holders_sql(version: u32) -> String {
    let modes = if lets_go_at_once(version) {
        "'AccessExclusiveLock'"
    } else {
        "'ShareLock','ShareRowExclusiveLock','ExclusiveLock','AccessExclusiveLock'"
    };
    format!(
        "SELECT DISTINCT l.relation::text AS sequence_oid FROM pg_catalog.pg_locks l WHERE l.locktype = 'relation' AND l.mode IN ({modes}) AND l.database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()) AND l.relation = ANY ($1::bigint[]::oid[])"
    )
}

/// Every statement that the read can send.
pub fn statements(version: u32, rows: usize) -> [String; 3] {
    [list_sql(version, looked_at(rows) + 1), values_sql(version), holders_sql(version)]
}

/// All reads of a scan share 512 statements and a minute.
pub const OF_A_SCAN: ListLimits = ListLimits {
    statement: Duration::from_secs(20),
    read: Duration::from_secs(15),
    statements: 200,
    part: crate::reads::paged::PART,
    rows: culprit_model::limits::MAX_RESULT_ROWS - 1,
    slow_statement: SlowStatement::EndsTheList,
};

struct Listed {
    oid: i64,
    row: Row,
}

/// A sequence with its value, or without it if nobody knows it.
struct Counted<'a> {
    row: &'a Row,
    value: Option<&'a str>,
}

impl NativeRow for Counted<'_> {
    fn value(&self, column: &str) -> Option<Option<&str>> {
        if column == "current_value" { Some(self.value) } else { self.row.value(column) }
    }
}

fn oid_of(row: &Row) -> Result<i64> {
    text(row, "sequence_oid")?.parse().map_err(|_| invalid())
}

/// Which sequence keeps its place in an answer that has no room for all of them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    FewSteps(u16),
    SmallFraction(u128),
    /// Nobody knows how many it has left.
    Unread,
    /// With so many left. A sequence that nobody has used yet has all of them.
    Enough(u128),
}

impl Place {
    fn of(sequence: &NativeCatalogCounters) -> Self {
        let sequence = project_sequence(&sequence.catalog.properties);
        match sequence.as_ref().and_then(|sequence| sequence.low_headroom()) {
            Some(LowSequenceHeadroom::FewSteps(steps)) => Self::FewSteps(steps),
            Some(LowSequenceHeadroom::SmallFraction(steps)) => Self::SmallFraction(steps),
            None => {
                Self::Enough(sequence.and_then(|sequence| sequence.remaining()).map_or(u128::MAX, |(left, _)| left))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    List,
    Values,
    /// Who has locked what a step waited for.
    Holders,
    Done,
}

pub struct SequenceRead {
    version: u32,
    limits: ListLimits,
    step: Step,
    asked: u32,
    pause: Duration,
    slowest: Duration,
    /// How many sequences the server has, and how many of them go into one step.
    all: u64,
    size: usize,
    shows_locks: bool,
    waiting: VecDeque<Listed>,
    asking: Vec<Listed>,
    /// What has come of the open statement.
    values: BTreeMap<i64, Option<String>>,
    holders: BTreeSet<i64>,
    refusals: u32,
    counted: Vec<NativeCatalogCounters>,
    /// Those without their value.
    without: Vec<Listed>,
    unread: UnreadValues,
}

impl SequenceRead {
    pub fn new(version: u32, limits: ListLimits) -> Self {
        Self {
            version,
            limits,
            step: Step::List,
            asked: 0,
            pause: Duration::ZERO,
            slowest: Duration::ZERO,
            all: 0,
            size: 0,
            shows_locks: false,
            waiting: VecDeque::new(),
            asking: Vec::new(),
            values: BTreeMap::new(),
            holders: BTreeSet::new(),
            refusals: 0,
            counted: Vec::new(),
            without: Vec::new(),
            unread: UnreadValues { column: VALUE.into(), ..UnreadValues::default() },
        }
    }

    /// None once there is nothing more to ask for.
    pub fn statement(&self) -> Option<PageStatement> {
        let of_step = |sql| PageStatement {
            sql,
            limit: self.asking.len(),
            parameter: Some(ArrayParameter::Signed(self.asking.iter().map(|listed| listed.oid).collect())),
            pause: self.pause,
        };
        Some(match self.step {
            Step::List => {
                let limit = looked_at(self.limits.rows) + 1;
                PageStatement { sql: list_sql(self.version, limit), limit, parameter: None, pause: self.pause }
            }
            Step::Values => of_step(values_sql(self.version)),
            Step::Holders => of_step(holders_sql(self.version)),
            Step::Done => return None,
        })
    }

    /// Takes these rows. `last` says that no more rows of this statement follow.
    pub fn rows(&mut self, rows: &[Row], last: bool) -> Result<()> {
        match self.step {
            Step::List => {
                if let Some(first) = rows.first().filter(|_| self.waiting.is_empty()) {
                    self.measure(first)?;
                }
                for row in rows.iter().take(looked_at(self.limits.rows) - self.waiting.len()) {
                    self.waiting.push_back(Listed { oid: oid_of(row)?, row: row.clone() });
                }
            }
            Step::Values => {
                if let Some(first) = rows.first() {
                    self.size = Self::share(first)?;
                }
                for row in rows {
                    self.values.insert(oid_of(row)?, row.value("current_value").flatten().map(str::to_owned));
                }
                if last {
                    let values = std::mem::take(&mut self.values);
                    if !values.is_empty() && self.size < self.asking.len() {
                        // Others have taken so many places since then that the statement took no lock and told no value.
                        for listed in std::mem::take(&mut self.asking).into_iter().rev() {
                            self.waiting.push_front(listed);
                        }
                        return Ok(());
                    }
                    // One without a row has been dropped since the list was read.
                    let step = std::mem::take(&mut self.asking);
                    for listed in &step {
                        if let Some(value) = values.get(&listed.oid) {
                            self.counted.push(decode(&listed.row, value.as_deref())?);
                        }
                    }
                }
            }
            Step::Holders => {
                for row in rows {
                    self.holders.insert(oid_of(row)?);
                }
            }
            Step::Done => return Err(invalid()),
        }
        Ok(())
    }

    /// What the list says about the server, the same in each row.
    fn measure(&mut self, row: &Row) -> Result<()> {
        let number = |text: &str| text.parse::<u64>().map_err(|_| invalid());
        self.all = number(&text(row, "all_rows")?)?;
        self.shows_locks = text(row, "shows_locks")? == "true";
        self.size = Self::share(row)?;
        Ok(())
    }

    /// How many sequences a step may have, as many places as are free now.
    fn share(row: &Row) -> Result<usize> {
        let free =
            row.value("free_places").flatten().map(|text| text.parse::<u64>().map_err(|_| invalid())).transpose()?;
        Ok(free.map_or(LARGEST_STEP, |free| free.div_ceil(PLACES_FOR_ONE)).min(LARGEST_STEP) as usize)
    }

    /// Every row of the open statement has come.
    pub fn complete(&mut self, took: Took) {
        self.answered(took);
        match self.step {
            Step::List | Step::Values => self.next(took),
            Step::Holders => {
                let holders = std::mem::take(&mut self.holders);
                let step = std::mem::take(&mut self.asking).into_iter();
                let (locked, others) = step.partition(|listed| holders.contains(&listed.oid));
                self.asking = others;
                self.leave_out(locked, |unread| &mut unread.locked);
                if self.asking.is_empty() { self.next(took) } else { self.try_again(took) }
            }
            Step::Done => {}
        }
    }

    /// The server ended the open statement with this error. Says whether the read goes on without its answer.
    pub fn refused(&mut self, error: &Error, took: Took) -> bool {
        if self.step != Step::Values || !refused_only_this_statement(error) {
            return false;
        }
        self.answered(took);
        self.values.clear();
        self.refusals += 1;
        let code = error.diagnostic().and_then(|told| told.native_code()).map(|code| code.to_string());
        match code.as_deref() {
            // The step waited too long for a lock.
            Some("55P03") if self.shows_locks && self.refusals < TRIES => self.step = Step::Holders,
            Some("55P03") => {
                let step = std::mem::take(&mut self.asking);
                self.leave_out(step, |unread| &mut unread.too_many);
                self.next(took);
            }
            // The table of the locks is full. Another step could take the place that somebody's statement needs.
            Some("53200") => {
                self.asking.extend(std::mem::take(&mut self.waiting));
                let rest = std::mem::take(&mut self.asking);
                self.leave_out(rest, |unread| &mut unread.no_room);
                self.step = Step::Done;
            }
            // Somebody dropped a sequence between the list and its lock. The next statement doesn't find it any more.
            _ if self.refusals < TRIES => self.try_again(took),
            _ => return false,
        }
        true
    }

    /// The sequences of the answer. Asked once the read has ended.
    pub fn sequences(&mut self) -> Result<Vec<NativeCatalogCounters>> {
        let counted = std::mem::take(&mut self.counted).into_iter().map(|sequence| (Place::of(&sequence), sequence));
        let mut all: Vec<_> = counted.collect();
        for listed in std::mem::take(&mut self.without) {
            all.push((Place::Unread, decode(&listed.row, None)?));
        }
        if all.len() > self.limits.rows {
            all.sort_by_key(|(place, _)| *place);
            all.truncate(self.limits.rows);
        }
        Ok(all.into_iter().map(|(_, sequence)| sequence).collect())
    }

    /// What the list lacks. Asked once it has ended.
    pub fn part(&self) -> Option<SourcePart> {
        if self.all > self.limits.rows as u64 {
            let looked_at_all = self.all <= looked_at(self.limits.rows) as u64;
            let by = if looked_at_all { ChosenBy::ClosestToEnd } else { ChosenBy::MostUsed };
            return Some(SourcePart::Chosen { of: self.all, by });
        }
        (self.unread.rows() > 0).then(|| SourcePart::WithoutValue(self.unread.clone()))
    }

    fn answered(&mut self, took: Took) {
        self.asked += 1;
        self.pause = took.statement;
        self.slowest = self.slowest.max(took.statement);
    }

    fn leave_out(&mut self, sequences: Vec<Listed>, because: impl Fn(&mut UnreadValues) -> &mut u32) {
        *because(&mut self.unread) += sequences.len() as u32;
        self.without.extend(sequences);
    }

    fn has_time(&self, took: Took) -> bool {
        self.asked < self.limits.statements && took.read + self.pause + self.slowest + CLOSING <= self.limits.read
    }

    fn try_again(&mut self, took: Took) {
        if self.has_time(took) {
            self.step = Step::Values;
        } else {
            let step = std::mem::take(&mut self.asking);
            self.leave_out(step, |unread| &mut unread.too_many);
            self.next(took);
        }
    }

    fn next(&mut self, took: Took) {
        self.refusals = 0;
        if self.size > 0 && !self.waiting.is_empty() && self.has_time(took) {
            self.asking = self.waiting.drain(..self.size.min(self.waiting.len())).collect();
            self.step = Step::Values;
            return;
        }
        let rest = std::mem::take(&mut self.waiting).into();
        let has_room = self.size > 0;
        self.leave_out(rest, |unread| if has_room { &mut unread.too_many } else { &mut unread.no_room });
        self.step = Step::Done;
    }
}

/// All steps one after the other, for a scan. It runs once and not on a schedule, so the server gets no pauses.
pub async fn read(
    client: &mut impl QueryRead,
    version: u32,
    limits: ListLimits,
) -> Result<(Vec<NativeCatalogCounters>, Option<SourcePart>)> {
    let (began, mut read) = (Instant::now(), SequenceRead::new(version, limits));
    while let Some(PageStatement { sql, limit, parameter, .. }) = read.statement() {
        let sent = Instant::now();
        let answer = match parameter {
            Some(these) => client.query_array_rows(&sql, these, limit).await,
            None => client.query(&sql, limit).await,
        };
        let took = Took { statement: sent.elapsed(), read: began.elapsed() };
        match answer {
            Ok(rows) => {
                read.rows(&rows, true)?;
                read.complete(took);
            }
            Err(error) if read.refused(&error, took) => {}
            Err(error) => return Err(error),
        }
    }
    Ok((read.sequences()?, read.part()))
}

/// Exact signed bounds. A missing last value stays unknown.
fn decode(row: &Row, value: Option<&str>) -> Result<NativeCatalogCounters> {
    let source = decode_sequence(&Counted { row, value })?;
    let identity = source.identity;
    let catalog = NativeCatalogDefinition {
        identity: identity.clone(),
        object_type: SEQUENCE_OBJECT.into(),
        properties: source.properties,
        definition: None,
        predicate: None,
        digests: Default::default(),
    };
    let counters = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity,
        scope: MeasurementScope::Database,
        counters: vec![],
        properties: BTreeMap::from([("native_source".into(), SEQUENCES_SOURCE.into())]),
    };
    let reading = NativeCatalogCounters { catalog, counters };
    if !reading.is_valid() {
        return Err(invalid());
    }
    Ok(reading)
}

#[cfg(test)]
mod tests;
