//! What one read of `pg_stat_statements` hands to the collector, and what the collector remembers of it for the next one.
//!
//! The first read lists all statements that it may read. For two hours the next ones list only statements that have run
//! since the read before, and of those only the ones that did most. The others are one sum. Each listed statement brings
//! its totals of both reads, so every read answers for its own interval, whatever happened to an earlier capture.
use crate::statement_selection::{KINDS_OF_WORK, OTHER_WORK, SurveyedStatements, Work};
use culprit_check_kit::counter_growth::{CounterGrowth, EarlierReading};
use culprit_model::{
    Counter, MeasurementScope, NativeQueryIdentity, ObservationBounds, ResetMarker, Result, UtcInstant,
    native_counters::MeasurementValue,
    runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    workload::family::WorkExtent,
};
use culprit_protocol::{
    CollectionStop, EarlierTotals, StatementCounterBlock, StatementCounterSample, StatementPopulation, StatementsSince,
    UnlistedStatements,
};
use std::{collections::HashMap, mem::size_of, sync::Arc, time::Duration};

/// How many statements a read lists between two full ones. Measured on PostgreSQL 18.6 with 5,000 statements and a read
/// every five minutes: at 5, 50 and 500 calls a second, 548, 2,434 and 4,898 statements had run between two reads. The
/// 600 that did most took 100%, 86% and 77% of the time of all.
const MAX_CHANGED: usize = 600;
/// Each kind of work besides time brings its own first ones, so a statement that only reads or writes a lot is listed too.
const PLACES_OF_OTHER_WORK: usize = 20;
const PLACES_BY_TIME: usize = MAX_CHANGED - OTHER_WORK * PLACES_OF_OTHER_WORK;
/// In between a capture alone doesn't show the statements that didn't run. The measured servers need 83 to 87 MB a day for
/// their captures this way, before compression, and 100 to 103 MB with a full read every hour.
const EVERY_STATEMENT_AFTER: Duration = Duration::from_secs(2 * 60 * 60);
/// A full table of 5,000 statements with 40 counters takes less than 4 MB.
const MAX_REMEMBERED_BYTES: usize = 8 * 1024 * 1024;

/// What the server says about the counters of all statements together.
#[derive(Clone, Debug, PartialEq)]
pub struct CounterEpoch {
    /// When it last set all of them to zero.
    pub reset: ResetMarker,
    /// How often it had to remove statements to make room for others.
    pub removals: Option<Counter>,
}

impl CounterEpoch {
    /// For a server that doesn't say. Two of its reads are never compared.
    pub const UNKNOWN: Self = Self { reset: ResetMarker::Unknown, removals: None };
}

/// The entry of one statement. Its database is the one of the read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Entry {
    query: i64,
    user: u32,
    top_level: Option<bool>,
}

impl Entry {
    fn of(identity: &NativeQueryIdentity) -> Result<Self> {
        let invalid = || CollectionStop::InvalidPage.error();
        let top_level = identity.qualifiers.get("toplevel").map(|text| text.parse().map_err(|_| invalid()));
        Ok(Self {
            query: identity.query_id.parse().map_err(|_| invalid())?,
            user: identity.qualifiers.get("userid").and_then(|user| user.parse().ok()).ok_or_else(invalid)?,
            top_level: top_level.transpose()?,
        })
    }
}

/// The numbers and IDs of one read. A statement's text or a value never gets here.
#[derive(Debug)]
pub struct StatementMemory {
    observed_at: UtcInstant,
    /// When a read last listed all that it may.
    listed_every_at: UtcInstant,
    epoch: CounterEpoch,
    /// The sums of all statements.
    totals: Vec<StatementCounter>,
    /// Whether it has every statement of the server.
    complete: bool,
    /// All statements of a read have the same counters, so their names are here once.
    names: Vec<(RuntimeMetricKey, RuntimeMetricUnit)>,
    statements: HashMap<Entry, Remembered>,
}

#[derive(Debug)]
struct Remembered {
    reset: ResetMarker,
    totals: Box<[Option<MeasurementValue>]>,
}

impl StatementMemory {
    /// Whether the server has counted on since. After a restart, a reset or a step of its clock back nothing is compared.
    fn continues_until(&self, epoch: &CounterEpoch, observed_at: &UtcInstant) -> bool {
        epoch.reset != ResetMarker::Unknown
            && epoch.reset == self.epoch.reset
            && ObservationBounds::new(self.observed_at.as_str(), observed_at.as_str())
                .is_some_and(|bounds| bounds.has_positive_duration())
    }

    fn lists_every_statement_again(&self, observed_at: &UtcInstant) -> bool {
        ObservationBounds::new(self.listed_every_at.as_str(), observed_at.as_str())
            .and_then(|bounds| bounds.duration())
            .is_none_or(|elapsed| elapsed >= EVERY_STATEMENT_AFTER)
    }

    fn earlier(&self, sample: &StatementCounterSample) -> Result<EarlierTotals> {
        if let Some(statement) = self.statements.get(&Entry::of(&sample.identity)?) {
            let totals = self.names.iter().zip(&statement.totals);
            let totals = totals.filter_map(|((key, unit), total)| {
                Some(StatementCounter { key: key.clone(), unit: *unit, total: total.clone()? })
            });
            let earlier = EarlierTotals::Counted { reset: statement.reset.clone(), totals: totals.collect() };
            // A counter that only one of the reads has can't be compared.
            return Ok(if earlier.is_valid_before(sample) { earlier } else { EarlierTotals::NotListed });
        }
        let counted_only_since = match &sample.reset {
            ResetMarker::At(start) => ObservationBounds::new(self.observed_at.as_str(), start).is_some(),
            ResetMarker::Unknown | ResetMarker::Generation(_) => self.complete,
        };
        Ok(if counted_only_since { EarlierTotals::Absent } else { EarlierTotals::NotListed })
    }

    fn remember(&mut self, sample: &StatementCounterSample) -> Result<()> {
        let mut totals = vec![None; self.names.len()];
        for counter in &sample.totals {
            let name = (&counter.key, counter.unit);
            let at = self.names.iter().position(|(key, unit)| (key, *unit) == name).unwrap_or_else(|| {
                self.names.push((counter.key.clone(), counter.unit));
                totals.push(None);
                self.names.len() - 1
            });
            totals[at] = Some(counter.total.clone());
        }
        let remembered = Remembered { reset: sample.reset.clone(), totals: totals.into() };
        match self.statements.insert(Entry::of(&sample.identity)?, remembered) {
            Some(_) => Err(CollectionStop::InvalidPage.error()),
            None => Ok(()),
        }
    }

    fn bytes(&self) -> usize {
        let counters = |statement: &Remembered| {
            let reset = match &statement.reset {
                ResetMarker::At(text) | ResetMarker::Generation(text) => text.capacity(),
                ResetMarker::Unknown => 0,
            };
            reset + size_of_val(&*statement.totals)
        };
        self.statements.capacity() * size_of::<(Entry, Remembered)>()
            + self.statements.values().map(counters).sum::<usize>()
    }
}

/// Whether the server can have removed a statement, and all that it had counted, between two reads. Without both numbers
/// nobody knows.
pub fn removed_since(before: Option<Counter>, now: Option<Counter>) -> bool {
    before.zip(now).is_none_or(|(before, now)| before != now)
}

/// How the totals of a statement in one read continue the ones of the read before.
pub fn earlier_reading<'a>(
    earlier: &'a EarlierTotals,
    sample: &StatementCounterSample,
    removed_since: bool,
) -> EarlierReading<'a> {
    match earlier {
        EarlierTotals::Counted { reset, totals } => match (reset, &sample.reset) {
            (ResetMarker::Unknown, _) | (_, ResetMarker::Unknown) => EarlierReading::StartNotRecorded(totals),
            (before, now) if before == now => EarlierReading::Continued(totals),
            _ => EarlierReading::Restarted,
        },
        // Without a recorded start, the server can have started the entry more than once.
        EarlierTotals::Absent => {
            EarlierReading::NoEntry { removed_since: removed_since || sample.reset == ResetMarker::Unknown }
        }
        EarlierTotals::NotListed => EarlierReading::Unknown,
    }
}

/// A record of a read.
#[derive(Clone, Debug, PartialEq)]
pub enum StatementRecord {
    Listed(StatementCounterBlock),
    All(StatementPopulation),
}

/// A statement that has run since the read before.
struct Changed {
    sample: StatementCounterSample,
    earlier: EarlierTotals,
    /// None if nobody knows which part of its totals is new.
    growth: Option<CounterGrowth>,
    work: [f64; KINDS_OF_WORK],
    nested: bool,
}

/// One read of the statements while its rows come in.
///
/// Each row has its own clock, a few microseconds after the one before. But `pg_stat_statements` hands out its first row
/// only after it has read all of them. So the time of the first row holds for the counters of the whole read.
pub struct StatementRead {
    kinds: Work,
    scope: MeasurementScope,
    before: Option<Arc<StatementMemory>>,
    surveyed: Option<SurveyedStatements>,
    /// None until the first row.
    now: Option<StatementMemory>,
    lists_every: bool,
    changed: Vec<Changed>,
    unchanged: u32,
    nested: u32,
    unlisted: UnlistedStatements,
}

impl StatementRead {
    /// `surveyed` is what the server said about all statements if it has more of them than the read may list.
    pub fn new(
        kinds: Work,
        scope: MeasurementScope,
        before: Option<Arc<StatementMemory>>,
        surveyed: Option<SurveyedStatements>,
    ) -> Self {
        let unlisted =
            UnlistedStatements { statements: 0, without_earlier: 0, totals: vec![], extent: WorkExtent::Exact };
        Self {
            kinds,
            scope,
            before,
            surveyed,
            now: None,
            lists_every: true,
            changed: vec![],
            unchanged: 0,
            nested: 0,
            unlisted,
        }
    }

    /// The records of these rows. The ones of a choice come with the last rows.
    pub fn records(
        &mut self,
        epoch: CounterEpoch,
        rows: Vec<StatementCounterSample>,
        last: bool,
    ) -> Result<Vec<StatementRecord>> {
        let Some(first) = rows.first() else { return if last { self.finish() } else { Ok(vec![]) } };
        if self.now.is_none() {
            self.start(epoch, first.observed_at.clone());
        }
        let now = self.now.as_mut().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        let removed =
            self.before.as_ref().is_some_and(|before| removed_since(before.epoch.removals, now.epoch.removals));
        let (mut every, mut compared) = (vec![], vec![]);
        for mut sample in rows {
            sample.observed_at = now.observed_at.clone();
            now.remember(&sample)?;
            if self.surveyed.is_none() {
                add(&mut now.totals, &sample.totals)?;
            }
            let Some(before) = &self.before else {
                every.push(sample);
                continue;
            };
            let earlier = before.earlier(&sample)?;
            if self.lists_every {
                compared.push((sample, earlier));
            } else if matches!(&earlier, EarlierTotals::Counted { reset, totals }
                if *reset == sample.reset && *totals == sample.totals)
            {
                self.unchanged += 1;
            } else {
                let growth = earlier_reading(&earlier, &sample, removed).growth(&sample.totals);
                // A statement that the read before had left out did little until then. It's shown rather than hidden.
                let work = self.kinds.of(growth.as_ref().map_or(&sample.totals, |growth| &growth.totals));
                let nested = Entry::of(&sample.identity)?.top_level == Some(false);
                self.changed.push(Changed { sample, earlier, growth, work, nested });
            }
        }
        self.leave_out()?;
        let blocks =
            StatementCounterBlock::pack(every).into_iter().chain(StatementCounterBlock::pack_changes(compared));
        let mut records: Vec<_> = blocks.map(StatementRecord::Listed).collect();
        if last {
            records.extend(self.finish()?);
        }
        Ok(records)
    }

    fn start(&mut self, epoch: CounterEpoch, observed_at: UtcInstant) {
        self.before = self.before.take().filter(|before| before.continues_until(&epoch, &observed_at));
        let since = self.before.as_ref().filter(|before| !before.lists_every_statement_again(&observed_at));
        self.lists_every = since.is_none();
        self.now = Some(StatementMemory {
            listed_every_at: since.map_or(&observed_at, |before| &before.listed_every_at).clone(),
            observed_at,
            epoch,
            totals: self.surveyed.as_ref().map(|all| all.totals.clone()).unwrap_or_default(),
            complete: self.surveyed.is_none(),
            names: vec![],
            statements: HashMap::new(),
        });
    }

    /// Only the statements that did most stay. The first ones of a part of the rows include the first ones of all rows, so
    /// this can run after each part, and the read never holds more than one part besides its choice.
    fn leave_out(&mut self) -> Result<()> {
        let mut listed = vec![false; self.changed.len()];
        let mut places = [PLACES_OF_OTHER_WORK; KINDS_OF_WORK];
        places[0] = PLACES_BY_TIME;
        for (kind, places) in places.into_iter().enumerate() {
            let amount = |at: &usize| self.changed[*at].work[kind];
            let mut order: Vec<_> = (0..listed.len()).filter(|at| amount(at) > 0.0).collect();
            order.sort_by(|a, b| amount(b).total_cmp(&amount(a)));
            order.into_iter().take(places).for_each(|at| listed[at] = true);
        }
        let mut listed = listed.into_iter();
        let (changed, unlisted) =
            std::mem::take(&mut self.changed).into_iter().partition::<Vec<_>, _>(|_| listed.next() == Some(true));
        self.changed = changed;
        for Changed { growth, nested, .. } in unlisted {
            if nested {
                self.nested += 1;
                continue;
            }
            let sum = &mut self.unlisted;
            sum.statements += 1;
            sum.without_earlier += u32::from(growth.as_ref().is_none_or(|growth| !growth.continues));
            sum.extent = sum.extent.max(growth.as_ref().map_or(WorkExtent::AtLeast, |growth| growth.extent));
            if let Some(growth) = growth {
                add(&mut sum.totals, &growth.totals)?;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<Vec<StatementRecord>> {
        let Some(now) = &self.now else { return Ok(vec![]) };
        let invalid = || CollectionStop::InvalidPage.error();
        let changed = std::mem::take(&mut self.changed).into_iter().map(|changed| (changed.sample, changed.earlier));
        let blocks = StatementCounterBlock::pack_changes(changed.collect());
        let read = u32::try_from(now.statements.len()).map_err(|_| invalid())?;
        let population = StatementPopulation {
            scope: self.scope,
            observed_at: now.observed_at.clone(),
            reset: now.epoch.reset.clone(),
            removals: now.epoch.removals,
            statements: self.surveyed.as_ref().map_or(read, |all| all.statements),
            totals: now.totals.clone(),
            since: self.before.as_ref().map(|before| StatementsSince {
                observed_at: before.observed_at.clone(),
                removals: before.epoch.removals,
                totals: before.totals.clone(),
                unchanged: self.unchanged,
                nested: self.nested,
                unlisted: self.unlisted.clone(),
            }),
        };
        if !population.is_valid() {
            return Err(invalid());
        }
        let blocks = blocks.into_iter().map(StatementRecord::Listed);
        Ok(blocks.chain([StatementRecord::All(population)]).collect())
    }

    /// What the next read needs, once all rows have come in and the server is still the same. None if there was nothing.
    pub fn remembered(self) -> Option<StatementMemory> {
        self.now.filter(|now| now.bytes() <= MAX_REMEMBERED_BYTES)
    }
}

/// Adds the counters of a statement to a sum. One that a statement doesn't have adds nothing.
fn add(sum: &mut Vec<StatementCounter>, totals: &[StatementCounter]) -> Result<()> {
    let invalid = || CollectionStop::InvalidPage.error();
    for counter in totals {
        let Some(known) = sum.iter_mut().find(|known| (&known.key, known.unit) == (&counter.key, counter.unit)) else {
            sum.push(counter.clone());
            continue;
        };
        known.total = match (&known.total, &counter.total) {
            (MeasurementValue::Integer(sum), MeasurementValue::Integer(more)) => {
                MeasurementValue::count(sum.get().checked_add(more.get()).ok_or_else(invalid)?)
            }
            (MeasurementValue::Real(sum), MeasurementValue::Real(more)) => MeasurementValue::Real(sum + more),
            _ => return Err(invalid()),
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests;
