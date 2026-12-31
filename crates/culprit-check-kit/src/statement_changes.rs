//! What one read of a server's statement counters hands to the collector, and what the collector remembers of it for the
//! next one.
//!
//! The first read lists all statements that it may read. For some time the next ones list only statements that have run
//! since the read before, and of those only the ones that did most. The others are one sum. Each listed statement brings
//! its totals of both reads, so every read answers for its own interval, whatever happened to an earlier capture.
//!
//! What identifies a statement and what makes it one of those that did most is up to its engine: [`CountedStatements`].
use crate::counter_growth::{CounterGrowth, EarlierReading};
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
use std::{collections::HashMap, hash::Hash, mem::size_of, sync::Arc, time::Duration};

mod interval;
pub use interval::{ChangedStatement, EntryKey, StatementInterval, entry_key};
mod places;
pub use places::{KINDS_OF_WORK, MAX_LISTED, OTHER_WORK, listed_within, places};

/// What only an engine knows about the statements that its servers count.
pub trait CountedStatements {
    /// What tells an entry of the server from its other ones.
    type Entry: Copy + Eq + Hash;
    /// What the entries of one statement have in common. A server can count a statement apart for each user that runs it.
    type Statement: Eq + Hash;

    fn entry(identity: &NativeQueryIdentity) -> Result<Self::Entry>;
    fn statement(entry: Self::Entry) -> Self::Statement;
    /// Whether another statement called this one. The server then counts its work in the caller too.
    fn is_nested(identity: &NativeQueryIdentity) -> bool;
    /// How much of each kind of work these counters show. Every statement has the same kinds in the same order.
    fn work(&self, totals: &[StatementCounter]) -> Vec<f64>;
    fn limits(&self) -> ListLimits;
    /// For each kind of work, how many of the listed statements that did most of it lead the read. The counters name a
    /// statement only by its ID, and the SQL of these goes with the read if somebody knows it.
    fn leading_places(&self) -> &'static [usize] {
        &[]
    }
}

/// How many statements a read lists between two full ones, and what the next read may keep of it.
#[derive(Clone, Copy, Debug)]
pub struct ListLimits {
    /// For each kind of work, how many of the statements that did most of it get a place.
    pub places: &'static [usize],
    pub every_statement_after: Duration,
    /// A larger read isn't remembered, so the one after it lists every statement again.
    pub remembered_bytes: usize,
}

/// What the server said about all of its statements just before it listed some of them.
#[derive(Clone, Debug, PartialEq)]
pub struct SurveyedStatements {
    pub statements: u32,
    pub totals: Vec<StatementCounter>,
}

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

/// The numbers and IDs of one read. A statement's text or a value never gets here.
#[derive(Debug)]
pub struct StatementMemory<Entry> {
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

/// The numbers of one statement, in the order of the names of its read.
type Numbers = Box<[Option<MeasurementValue>]>;

#[derive(Debug)]
struct Remembered {
    reset: ResetMarker,
    totals: Numbers,
}

impl<Entry: Copy + Eq + Hash> StatementMemory<Entry> {
    /// Whether the server has counted on since. After a restart, a reset or a step of its clock back nothing is compared.
    fn continues_until(&self, epoch: &CounterEpoch, observed_at: &UtcInstant) -> bool {
        epoch.reset != ResetMarker::Unknown
            && epoch.reset == self.epoch.reset
            && ObservationBounds::new(self.observed_at.as_str(), observed_at.as_str())
                .is_some_and(|bounds| bounds.has_positive_duration())
    }

    fn lists_every_statement_again(&self, observed_at: &UtcInstant, after: Duration) -> bool {
        ObservationBounds::new(self.listed_every_at.as_str(), observed_at.as_str())
            .and_then(|bounds| bounds.duration())
            .is_none_or(|elapsed| elapsed >= after)
    }

    /// Whether a read at this time lists every statement, so its engine can prepare the list.
    pub fn precedes_a_full_list(&self, epoch: &CounterEpoch, observed_at: &UtcInstant, limits: &ListLimits) -> bool {
        !self.continues_until(epoch, observed_at)
            || self.lists_every_statement_again(observed_at, limits.every_statement_after)
    }

    fn earlier(&self, entry: Entry, sample: &StatementCounterSample) -> EarlierTotals {
        if let Some(statement) = self.statements.get(&entry) {
            let totals = self.counters(&statement.totals);
            let earlier = EarlierTotals::Counted { reset: statement.reset.clone(), totals };
            // A counter that only one of the reads has can't be compared.
            return if earlier.is_valid_before(sample) { earlier } else { EarlierTotals::NotListed };
        }
        let counted_only_since = match &sample.reset {
            ResetMarker::At(start) => ObservationBounds::new(self.observed_at.as_str(), start).is_some(),
            ResetMarker::Unknown | ResetMarker::Generation(_) => self.complete,
        };
        if counted_only_since { EarlierTotals::Absent } else { EarlierTotals::NotListed }
    }

    /// The numbers of these counters. The first counter with a name adds it.
    fn numbers<'a>(&mut self, totals: impl IntoIterator<Item = &'a StatementCounter>) -> Numbers {
        let mut numbers = vec![None; self.names.len()];
        for counter in totals {
            let name = (&counter.key, counter.unit);
            let at = self.names.iter().position(|(key, unit)| (key, *unit) == name).unwrap_or_else(|| {
                self.names.push((counter.key.clone(), counter.unit));
                numbers.push(None);
                self.names.len() - 1
            });
            numbers[at] = Some(counter.total.clone());
        }
        numbers.into()
    }

    /// The counters of these numbers.
    fn counters(&self, numbers: &[Option<MeasurementValue>]) -> Vec<StatementCounter> {
        let named = self.names.iter().zip(numbers);
        let known = named.filter_map(|((key, unit), total)| {
            Some(StatementCounter { key: key.clone(), unit: *unit, total: total.clone()? })
        });
        known.collect()
    }

    fn remember(&mut self, entry: Entry, sample: &StatementCounterSample) -> Result<()> {
        let remembered = Remembered { reset: sample.reset.clone(), totals: self.numbers(&sample.totals) };
        match self.statements.insert(entry, remembered) {
            Some(_) => Err(CollectionStop::InvalidPage.error()),
            None => Ok(()),
        }
    }

    /// How much memory it takes.
    pub fn bytes(&self) -> usize {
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

/// Whether a sum over all statements is smaller than before, so that some of them have lost their numbers. Only whole
/// numbers show it, because a sum of fractions also depends on the order of the statements.
pub fn a_sum_fell(before: &[StatementCounter], now: &[StatementCounter]) -> bool {
    now.iter().any(|now| {
        let before = before.iter().find(|before| (&before.key, before.unit) == (&now.key, now.unit));
        let both = before.and_then(|before| before.total.integer().zip(now.total.integer()));
        both.is_some_and(|(before, now)| now < before)
    })
}

/// How the totals of a statement in one read continue the ones of the read before. Both reads are of the same run of the
/// server and since the same reset of all counters, otherwise nobody compares them.
///
/// Somebody can also reset a single statement by hand, which neither the reset of all counters nor the number of removals
/// shows. Mostly one of its counters falls, or a sum over all statements. If neither does, because it was new or did more
/// until the next read than ever before, then its work looks smaller than it was.
pub fn earlier_reading<'a>(
    earlier: &'a EarlierTotals,
    sample: &StatementCounterSample,
    removed_since: bool,
) -> EarlierReading<'a> {
    match earlier {
        EarlierTotals::Counted { reset, totals } => match (reset, &sample.reset) {
            (ResetMarker::Unknown, _) | (_, ResetMarker::Unknown) => {
                EarlierReading::StartNotRecorded { earlier: totals, removed_since }
            }
            (before, now) if before == now => EarlierReading::Continued(totals),
            _ => EarlierReading::Restarted,
        },
        EarlierTotals::Absent => EarlierReading::NoEntry { removed_since },
        EarlierTotals::NotListed => EarlierReading::Unknown,
    }
}

/// A record of a read.
#[derive(Clone, Debug, PartialEq)]
pub enum StatementRecord {
    Listed(StatementCounterBlock),
    All(Box<StatementPopulation>),
}

/// The entries without a place in the list, as their sum and as the work of each statement.
struct LeftOut<Statement> {
    sum: UnlistedStatements,
    /// All entries of a statement together. Only the most of them gets into the sum, once every entry is there.
    of_each: HashMap<Statement, Numbers>,
}

impl<Statement: Eq + Hash> LeftOut<Statement> {
    fn none() -> Self {
        Self { sum: UnlistedStatements::none(), of_each: HashMap::new() }
    }

    fn add<Entry: Copy + Eq + Hash>(
        &mut self,
        statement: Statement,
        growth: Option<CounterGrowth>,
        now: &mut StatementMemory<Entry>,
    ) -> Result<()> {
        self.sum.statements += 1;
        self.sum.without_earlier += u32::from(growth.as_ref().is_none_or(|growth| !growth.continues));
        let extent = growth.as_ref().map_or(WorkExtent::AtLeast, |growth| growth.extent);
        self.sum.extent = self.sum.extent.max(extent);
        let Some(growth) = growth else { return Ok(()) };
        add(&mut self.sum.totals, &growth.totals)?;
        let mut together = self.of_each.get(&statement).map(|known| now.counters(known)).unwrap_or_default();
        add(&mut together, &growth.totals)?;
        self.of_each.insert(statement, now.numbers(&together));
        Ok(())
    }

    /// One of these can have been reset, so they did at least as much as they show.
    fn lost_some(&mut self) {
        if self.sum.statements > 0 {
            self.sum.extent = WorkExtent::AtLeast;
        }
    }

    fn with_highest<Entry: Copy + Eq + Hash>(&self, now: &StatementMemory<Entry>) -> Result<UnlistedStatements> {
        let mut sum = self.sum.clone();
        for numbers in self.of_each.values() {
            raise(&mut sum.highest, &now.counters(numbers))?;
        }
        Ok(sum)
    }
}

/// A statement that has run since the read before.
struct Changed<Entry> {
    entry: Entry,
    sample: StatementCounterSample,
    earlier: EarlierTotals,
    /// None if nobody knows which part of its totals is new.
    growth: Option<CounterGrowth>,
    work: Vec<f64>,
    nested: bool,
}

/// A listed statement and how much it did, as far as somebody knows it.
struct Leading {
    identity: NativeQueryIdentity,
    work: Vec<f64>,
}

/// Those that did most of each kind of work, by their places. A statement has one place, and one that did nothing of a
/// kind gets none for it.
fn that_did_most(places: &[usize], work: &[&[f64]]) -> Vec<usize> {
    let mut chosen = vec![];
    for (kind, places) in places.iter().enumerate() {
        let amount = |at: usize| work[at].get(kind).copied().unwrap_or(0.0);
        let mut order: Vec<_> = (0..work.len()).filter(|at| amount(*at) > 0.0).collect();
        order.sort_by(|a, b| amount(*b).total_cmp(&amount(*a)));
        order.truncate(*places);
        order.retain(|at| !chosen.contains(at));
        chosen.extend(order);
    }
    chosen
}

/// One read of the statements while its rows come in.
///
/// Each row can have its own clock, a little after the one before. The time of the first row holds for the counters of the
/// whole read, so an engine has to read all of them before it hands out the first one.
pub struct StatementRead<Engine: CountedStatements> {
    engine: Engine,
    scope: MeasurementScope,
    before: Option<Arc<StatementMemory<Engine::Entry>>>,
    surveyed: Option<SurveyedStatements>,
    /// None until the first row.
    now: Option<StatementMemory<Engine::Entry>>,
    lists_every: bool,
    changed: Vec<Changed<Engine::Entry>>,
    /// Empty unless the engine has places for them.
    leading: Vec<Leading>,
    unchanged: u32,
    unlisted: LeftOut<Engine::Statement>,
    nested: LeftOut<Engine::Statement>,
}

impl<Engine: CountedStatements> StatementRead<Engine> {
    /// `surveyed` is what the server said about all statements if it has more of them than the read may list.
    pub fn new(
        engine: Engine,
        scope: MeasurementScope,
        before: Option<Arc<StatementMemory<Engine::Entry>>>,
        surveyed: Option<SurveyedStatements>,
    ) -> Self {
        Self {
            engine,
            scope,
            before,
            surveyed,
            now: None,
            lists_every: true,
            changed: vec![],
            leading: vec![],
            unchanged: 0,
            unlisted: LeftOut::none(),
            nested: LeftOut::none(),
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
        // Whether a sum fell is only known after the last row.
        let removed =
            self.before.as_ref().is_some_and(|before| removed_since(before.epoch.removals, now.epoch.removals));
        let (mut every, mut compared) = (vec![], vec![]);
        for mut sample in rows {
            sample.observed_at = now.observed_at.clone();
            let entry = Engine::entry(&sample.identity)?;
            now.remember(entry, &sample)?;
            if self.surveyed.is_none() {
                add(&mut now.totals, &sample.totals)?;
            }
            let Some(before) = &self.before else {
                self.leading.extend(leading(&self.engine, &sample, None));
                every.push(sample);
                continue;
            };
            let earlier = before.earlier(entry, &sample);
            if self.lists_every {
                let growth = earlier_reading(&earlier, &sample, removed).growth(&sample.totals);
                self.leading.extend(leading(&self.engine, &sample, growth));
                compared.push((sample, earlier));
            } else if matches!(&earlier, EarlierTotals::Counted { reset, totals }
                if *reset == sample.reset && *totals == sample.totals)
            {
                self.unchanged += 1;
            } else {
                let growth = earlier_reading(&earlier, &sample, removed).growth(&sample.totals);
                // A statement that the read before had left out did little until then. It's shown rather than hidden.
                let work = self.engine.work(growth.as_ref().map_or(&sample.totals, |growth| &growth.totals));
                let nested = Engine::is_nested(&sample.identity);
                self.changed.push(Changed { entry, sample, earlier, growth, work, nested });
            }
        }
        self.leave_out()?;
        self.keep_leading();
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
        let after = self.engine.limits().every_statement_after;
        let since = self.before.as_ref().filter(|before| !before.lists_every_statement_again(&observed_at, after));
        self.lists_every = since.is_none();
        self.now = Some(StatementMemory {
            listed_every_at: since.map_or(&observed_at, |before| &before.listed_every_at).clone(),
            observed_at,
            epoch,
            totals: self.surveyed.as_ref().map(|all| all.totals.iter().map(in_a_sum).collect()).unwrap_or_default(),
            complete: self.surveyed.is_none(),
            names: vec![],
            statements: HashMap::new(),
        });
    }

    /// Only the statements that did most stay. The first ones of a part of the rows include the first ones of all rows, so
    /// this can run after each part, and the read never holds more than one part besides its choice.
    fn leave_out(&mut self) -> Result<()> {
        let work: Vec<_> = self.changed.iter().map(|changed| changed.work.as_slice()).collect();
        let mut listed = vec![false; work.len()];
        that_did_most(self.engine.limits().places, &work).into_iter().for_each(|at| listed[at] = true);
        let mut listed = listed.into_iter();
        let (changed, unlisted) =
            std::mem::take(&mut self.changed).into_iter().partition::<Vec<_>, _>(|_| listed.next() == Some(true));
        self.changed = changed;
        let Some(now) = &mut self.now else { return Ok(()) };
        for Changed { entry, growth, nested, .. } in unlisted {
            let left_out = if nested { &mut self.nested } else { &mut self.unlisted };
            left_out.add(Engine::statement(entry), growth, now)?;
        }
        Ok(())
    }

    fn keep_leading(&mut self) {
        let work: Vec<_> = self.leading.iter().map(|leading| leading.work.as_slice()).collect();
        let chosen = that_did_most(self.engine.leading_places(), &work);
        let mut all: Vec<_> = std::mem::take(&mut self.leading).into_iter().map(Some).collect();
        self.leading = chosen.into_iter().filter_map(|at| all[at].take()).collect();
    }

    /// The statements that lead the read, once its last rows have come in.
    pub fn leading(&self) -> impl Iterator<Item = &NativeQueryIdentity> {
        self.leading.iter().map(|leading| &leading.identity)
    }

    fn finish(&mut self) -> Result<Vec<StatementRecord>> {
        if !self.engine.leading_places().is_empty() {
            let own = self.changed.iter().filter(|changed| !changed.nested);
            let own = own.map(|own| Leading { identity: own.sample.identity.clone(), work: own.work.clone() });
            self.leading.extend(own);
            self.keep_leading();
        }
        let Some(now) = &self.now else { return Ok(vec![]) };
        let invalid = || CollectionStop::InvalidPage.error();
        let changed = std::mem::take(&mut self.changed).into_iter().map(|changed| (changed.sample, changed.earlier));
        let blocks = StatementCounterBlock::pack_changes(changed.collect());
        let read = u32::try_from(now.statements.len()).map_err(|_| invalid())?;
        if self.before.as_ref().is_some_and(|before| a_sum_fell(&before.totals, &now.totals)) {
            [&mut self.unlisted, &mut self.nested].into_iter().for_each(LeftOut::lost_some);
        }
        let since = match &self.before {
            Some(before) => Some(StatementsSince {
                observed_at: before.observed_at.clone(),
                removals: before.epoch.removals,
                totals: before.totals.clone(),
                unchanged: self.unchanged,
                unlisted: self.unlisted.with_highest(now)?,
                nested: self.nested.with_highest(now)?,
            }),
            None => None,
        };
        let population = StatementPopulation {
            scope: self.scope,
            observed_at: now.observed_at.clone(),
            reset: now.epoch.reset.clone(),
            removals: now.epoch.removals,
            statements: self.surveyed.as_ref().map_or(read, |all| all.statements),
            totals: now.totals.clone(),
            since,
        };
        if !population.is_valid() {
            return Err(invalid());
        }
        let blocks = blocks.into_iter().map(StatementRecord::Listed);
        Ok(blocks.chain([StatementRecord::All(Box::new(population))]).collect())
    }

    /// What the next read needs, once all rows have come in and the server is still the same. None if there was nothing.
    pub fn remembered(self) -> Option<StatementMemory<Engine::Entry>> {
        let most = self.engine.limits().remembered_bytes;
        self.now.filter(|now| now.bytes() <= most)
    }
}

/// None for an engine without places, and for a statement that another one called. `growth` is what it did since the read
/// before. Without it, nobody knows more than its totals.
fn leading<Engine: CountedStatements>(
    engine: &Engine,
    sample: &StatementCounterSample,
    growth: Option<CounterGrowth>,
) -> Option<Leading> {
    let has_place = !engine.leading_places().is_empty() && !Engine::is_nested(&sample.identity);
    has_place.then(|| Leading {
        identity: sample.identity.clone(),
        work: engine.work(growth.as_ref().map_or(&sample.totals, |growth| &growth.totals)),
    })
}

/// A counter as the sums have it. Some servers count time in whole picoseconds, and those of all statements together pass
/// 64 bits after 213 days of work. A sum of times is therefore a real number, whatever its size, so that two reads can
/// always be compared.
fn in_a_sum(counter: &StatementCounter) -> StatementCounter {
    let total = match &counter.total {
        MeasurementValue::Integer(time) if counter.unit.is_time() => MeasurementValue::Real(time.get() as f64),
        total => total.clone(),
    };
    StatementCounter { key: counter.key.clone(), unit: counter.unit, total }
}

/// Adds the counters of a statement to a sum. One that a statement doesn't have adds nothing.
fn add(sum: &mut Vec<StatementCounter>, totals: &[StatementCounter]) -> Result<()> {
    combine(sum, totals, u64::checked_add, |sum, more| sum + more)
}

/// Keeps the higher number of each counter.
fn raise(highest: &mut Vec<StatementCounter>, totals: &[StatementCounter]) -> Result<()> {
    combine(highest, totals, |highest, other| Some(highest.max(other)), f64::max)
}

fn combine(
    known: &mut Vec<StatementCounter>,
    totals: &[StatementCounter],
    counts: impl Fn(u64, u64) -> Option<u64>,
    amounts: impl Fn(f64, f64) -> f64,
) -> Result<()> {
    let invalid = || CollectionStop::InvalidPage.error();
    for counter in totals.iter().map(in_a_sum) {
        let Some(known) = known.iter_mut().find(|known| (&known.key, known.unit) == (&counter.key, counter.unit))
        else {
            known.push(counter);
            continue;
        };
        known.total = match (&known.total, &counter.total) {
            (MeasurementValue::Integer(one), MeasurementValue::Integer(other)) => {
                MeasurementValue::count(counts(one.get(), other.get()).ok_or_else(invalid)?)
            }
            (MeasurementValue::Real(one), MeasurementValue::Real(other)) => {
                MeasurementValue::Real(amounts(*one, *other))
            }
            _ => return Err(invalid()),
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests;
