//! Many statements of one read in a single record. In memory they are ordinary samples. When they're saved, the names
//! of their counters, and whatever else all of them have in common, are written only once. With a record of its own, a
//! statement would take about twenty times as much room.
use super::{EarlierTotals, StatementCounter, StatementCounterSample, StatementDistribution, StatementPoint};
use crate::{ObservedSample, invalid_page};
use culprit_model::{
    MeasurementScope, NativeQueryIdentity, ResetMarker, Result, SharedResourceIdentity, UtcInstant,
    runtime_measurement::{
        MAX_STATEMENT_METRICS, MeasurementValue, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit,
    },
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _, ser::Error as _};
use std::{borrow::Cow, collections::BTreeMap};
use ts_rs::TS;

/// The most statements in one record. With 45 counters each it stays below 40 KB.
pub const MAX_BLOCK_STATEMENTS: usize = 100;

#[derive(TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[ts(as = "PackedStatements")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementCounterBlock {
    pub samples: Vec<StatementCounterSample>,
    /// What the read before had of each of them, in the same order. None if this read isn't compared with another.
    pub earlier: Option<Vec<EarlierTotals>>,
}

impl StatementCounterBlock {
    /// Put the statements of one read into as few records as possible, in their order.
    pub fn pack(samples: Vec<StatementCounterSample>) -> Vec<Self> {
        let mut blocks = Vec::with_capacity(samples.len().div_ceil(MAX_BLOCK_STATEMENTS));
        let mut samples = samples.into_iter().peekable();
        while samples.peek().is_some() {
            blocks.push(Self { samples: samples.by_ref().take(MAX_BLOCK_STATEMENTS).collect(), earlier: None });
        }
        blocks
    }

    /// The same for statements with what the read before had of them.
    pub fn pack_changes(statements: Vec<(StatementCounterSample, EarlierTotals)>) -> Vec<Self> {
        let (samples, earlier): (Vec<_>, Vec<_>) = statements.into_iter().unzip();
        let mut earlier = earlier.into_iter();
        let mut blocks = Self::pack(samples);
        for block in &mut blocks {
            block.earlier = Some(earlier.by_ref().take(block.samples.len()).collect());
        }
        blocks
    }

    /// Statements are unique within a capture, so the first one names its record.
    pub fn key(&self) -> Result<String> {
        self.samples.first().ok_or_else(invalid_page)?.key()
    }

    pub fn scope(&self) -> MeasurementScope {
        self.samples.first().map_or(MeasurementScope::Unknown, |sample| sample.scope)
    }

    /// Every statement of an admitted record, or nothing if one of them doesn't belong to it.
    pub fn points<'a>(&'a self, observed: ObservedSample<'a>) -> Option<Vec<StatementPoint<'a>>> {
        let first = self.samples.first()?;
        if self.samples.len() > MAX_BLOCK_STATEMENTS
            || !observed.is_plain_at(first.scope)
            || first.key().ok()? != observed.key
            || self.earlier.as_ref().is_some_and(|earlier| earlier.len() != self.samples.len())
        {
            return None;
        }
        let point = |(at, sample): (usize, &'a StatementCounterSample)| {
            let earlier = self.earlier.as_ref().map(|earlier| &earlier[at]);
            let same_read =
                (&sample.member, sample.scope, &sample.observed_at) == (&first.member, first.scope, &first.observed_at);
            if !same_read || !sample.is_valid() || earlier.is_some_and(|earlier| !earlier.is_valid_before(sample)) {
                return None;
            }
            Some(StatementPoint { source: observed.source, key: Cow::Owned(sample.key().ok()?), sample, earlier })
        };
        self.samples.iter().enumerate().map(point).collect()
    }
}

impl Serialize for StatementCounterBlock {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        PackedStatements::of(self).map_err(S::Error::custom)?.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StatementCounterBlock {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        PackedStatements::deserialize(deserializer)?.block().map_err(D::Error::custom)
    }
}

/// How a block is saved.
#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
struct PackedStatements {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    member: Option<SharedResourceIdentity>,
    scope: MeasurementScope,
    observed_at: UtcInstant,
    /// The part of the identity that all statements share.
    qualifiers: BTreeMap<String, String>,
    totals: Vec<CounterName>,
    distributions: Vec<CounterName>,
    statements: Vec<PackedStatement>,
    /// What the read before had of each statement, in the same order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    earlier: Option<Vec<PackedEarlier>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct CounterName {
    key: RuntimeMetricKey,
    unit: RuntimeMetricUnit,
    number: NumberKind,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum NumberKind {
    /// Exact and whole. Text if it's too large for a number in JavaScript.
    Count,
    Real,
}

/// One statement: its ID, its own part of the identity, the reset of its totals, and its numbers in the order of the
/// record's names. `null` is a counter that the server didn't give for it.
#[derive(Serialize, Deserialize, TS)]
struct PackedStatement(
    String,
    BTreeMap<String, String>,
    ResetMarker,
    Vec<Option<PackedNumber>>,
    Vec<Option<PackedDistribution>>,
);

/// Average, minimum, maximum, latest value and standard deviation. The two resets are there only if they differ from
/// the one of the totals.
#[derive(Serialize, Deserialize, TS)]
struct PackedDistribution([Option<PackedNumber>; 5], Option<ResetMarker>, Option<ResetMarker>);

/// The earlier totals of a statement, or why there are none.
#[derive(Serialize, Deserialize, TS)]
#[serde(untagged)]
enum PackedEarlier {
    /// The reset of the totals if it was another one, and the numbers in the order of the record's names. `null` is a
    /// counter that has the same number now. After the last one that changed the list ends.
    Counted(Option<ResetMarker>, Vec<Option<PackedNumber>>),
    None(NoEarlier),
}

#[derive(Serialize, Deserialize, TS, Clone, Copy)]
#[serde(rename_all = "kebab-case")]
enum NoEarlier {
    Absent,
    NotListed,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(untagged)]
enum PackedNumber {
    Count(#[ts(type = "number")] u64),
    Real(f64),
    LargeCount(String),
}

const EXACT_IN_JAVASCRIPT: u64 = (1 << 53) - 1;

impl PackedNumber {
    fn of(value: &MeasurementValue) -> (NumberKind, Self) {
        match value {
            MeasurementValue::Integer(count) if count.get() <= EXACT_IN_JAVASCRIPT => {
                (NumberKind::Count, Self::Count(count.get()))
            }
            MeasurementValue::Integer(count) => (NumberKind::Count, Self::LargeCount(count.get().to_string())),
            MeasurementValue::Real(value) => (NumberKind::Real, Self::real(*value)),
        }
    }

    /// Most counters are zero, and `0` is half as long as `0.0`.
    fn real(value: f64) -> Self {
        if value == 0.0 { Self::Count(0) } else { Self::Real(value) }
    }

    fn value(&self, kind: NumberKind) -> Result<MeasurementValue> {
        Ok(match (kind, self) {
            (NumberKind::Count, Self::Count(count)) if *count <= EXACT_IN_JAVASCRIPT => MeasurementValue::count(*count),
            (NumberKind::Count, Self::LargeCount(text)) => {
                let count = text.parse::<u64>().map_err(|_| invalid_page())?;
                if count <= EXACT_IN_JAVASCRIPT || count.to_string() != *text {
                    return Err(invalid_page());
                }
                MeasurementValue::count(count)
            }
            // A store may write a whole number without its decimal point.
            (NumberKind::Real, Self::Count(value)) if *value <= EXACT_IN_JAVASCRIPT => {
                MeasurementValue::Real(*value as f64)
            }
            (NumberKind::Real, Self::Real(value)) => MeasurementValue::Real(*value),
            _ => return Err(invalid_page()),
        })
    }

    fn as_real(&self) -> Result<f64> {
        self.value(NumberKind::Real)?.exact_real().ok_or_else(invalid_page)
    }
}

impl PackedStatements {
    fn of(StatementCounterBlock { samples, earlier }: &StatementCounterBlock) -> Result<Self> {
        let first = samples.first().ok_or_else(invalid_page)?;
        let mut qualifiers = first.identity.qualifiers.clone();
        qualifiers.retain(|name, value| samples.iter().all(|one| one.identity.qualifiers.get(name) == Some(value)));
        let mut packed = Self {
            member: first.member.clone(),
            scope: first.scope,
            observed_at: first.observed_at.clone(),
            qualifiers,
            totals: Vec::new(),
            distributions: Vec::new(),
            statements: Vec::with_capacity(samples.len()),
            earlier: None,
        };
        for sample in samples {
            let own = (&sample.member, sample.scope, &sample.observed_at);
            if own != (&packed.member, packed.scope, &packed.observed_at) {
                return Err(invalid_page());
            }
            let statement = packed.statement(sample)?;
            packed.statements.push(statement);
        }
        if let Some(earlier) = earlier {
            if earlier.len() != samples.len() {
                return Err(invalid_page());
            }
            let before = samples.iter().zip(earlier).map(|(sample, earlier)| packed.earlier(sample, earlier));
            packed.earlier = Some(before.collect::<Result<_>>()?);
        }
        Ok(packed)
    }

    /// Most counters of a statement stand still between two reads, so only the numbers that changed are written.
    fn earlier(&self, sample: &StatementCounterSample, earlier: &EarlierTotals) -> Result<PackedEarlier> {
        let (reset, totals) = match earlier {
            EarlierTotals::Counted { reset, totals } => (reset, totals),
            EarlierTotals::Absent => return Ok(PackedEarlier::None(NoEarlier::Absent)),
            EarlierTotals::NotListed => return Ok(PackedEarlier::None(NoEarlier::NotListed)),
        };
        if !earlier.is_valid_before(sample) {
            return Err(invalid_page());
        }
        let mut changed = Vec::new();
        for (now, before) in sample.totals.iter().zip(totals).filter(|(now, before)| now != before) {
            let (number, value) = PackedNumber::of(&before.total);
            let at = self
                .totals
                .iter()
                .position(|name| (&name.key, name.unit, name.number) == (&now.key, now.unit, number))
                .ok_or_else(invalid_page)?;
            place(&mut changed, at, value);
        }
        Ok(PackedEarlier::Counted((*reset != sample.reset).then(|| reset.clone()), changed))
    }

    fn statement(&mut self, sample: &StatementCounterSample) -> Result<PackedStatement> {
        let mut totals = Vec::new();
        for counter in &sample.totals {
            let (number, value) = PackedNumber::of(&counter.total);
            put(
                &mut self.totals,
                &mut totals,
                CounterName { key: counter.key.clone(), unit: counter.unit, number },
                value,
            )?;
        }
        let mut distributions = Vec::new();
        for one in &sample.distributions {
            let RuntimeMetric { key, unit, average, minimum, maximum, last, standard_deviation } = &one.statistics;
            let mut values = [minimum, maximum, last].into_iter().flatten().map(|value| PackedNumber::of(value).0);
            let number = values.next().unwrap_or(NumberKind::Real);
            if !values.all(|other| other == number) {
                return Err(invalid_page());
            }
            let real = |value: &Option<f64>| value.map(PackedNumber::real);
            let bound = |value: &Option<MeasurementValue>| value.as_ref().map(|value| PackedNumber::of(value).1);
            let values = [real(average), bound(minimum), bound(maximum), bound(last), real(standard_deviation)];
            let other = |reset: &ResetMarker| (*reset != sample.reset).then(|| reset.clone());
            let packed = PackedDistribution(values, other(&one.reset), other(&one.extrema_reset));
            put(
                &mut self.distributions,
                &mut distributions,
                CounterName { key: key.clone(), unit: *unit, number },
                packed,
            )?;
        }
        let own = sample.identity.qualifiers.iter().filter(|(name, _)| !self.qualifiers.contains_key(*name));
        let own = own.map(|(name, value)| (name.clone(), value.clone())).collect();
        Ok(PackedStatement(sample.identity.query_id.clone(), own, sample.reset.clone(), totals, distributions))
    }

    fn block(&self) -> Result<StatementCounterBlock> {
        if self.statements.is_empty()
            || self.statements.len() > MAX_BLOCK_STATEMENTS
            || self.earlier.as_ref().is_some_and(|earlier| earlier.len() != self.statements.len())
        {
            return Err(invalid_page());
        }
        let samples = self.statements.iter().map(|statement| self.sample(statement)).collect::<Result<Vec<_>>>()?;
        let earlier = self.earlier.as_ref().map(|earlier| {
            let statements = self.statements.iter().zip(&samples).zip(earlier);
            statements.map(|((packed, sample), earlier)| self.earlier_totals(packed, sample, earlier)).collect()
        });
        Ok(StatementCounterBlock { samples, earlier: earlier.transpose()? })
    }

    fn earlier_totals(
        &self,
        PackedStatement(_, _, _, now, _): &PackedStatement,
        sample: &StatementCounterSample,
        earlier: &PackedEarlier,
    ) -> Result<EarlierTotals> {
        let (reset, changed) = match earlier {
            PackedEarlier::Counted(reset, changed) => (reset, changed),
            PackedEarlier::None(NoEarlier::Absent) => return Ok(EarlierTotals::Absent),
            PackedEarlier::None(NoEarlier::NotListed) => return Ok(EarlierTotals::NotListed),
        };
        let mut numbers: Vec<Option<&PackedNumber>> = now.iter().map(Option::as_ref).collect();
        for (at, number) in changed.iter().enumerate() {
            let Some(number) = number else { continue };
            // A counter that the statement doesn't have now had no value then either.
            *numbers.get_mut(at).filter(|now| now.is_some()).ok_or_else(invalid_page)? = Some(number);
        }
        if changed.last().is_some_and(Option::is_none) {
            return Err(invalid_page());
        }
        let names = self.totals.iter().zip(numbers).filter_map(|(name, number)| Some((name, number?)));
        let totals = names
            .map(|(CounterName { key, unit, number }, value)| {
                Ok(StatementCounter { key: key.clone(), unit: *unit, total: value.value(*number)? })
            })
            .collect::<Result<_>>()?;
        let earlier = EarlierTotals::Counted { reset: reset.as_ref().unwrap_or(&sample.reset).clone(), totals };
        if earlier.is_valid_before(sample) { Ok(earlier) } else { Err(invalid_page()) }
    }

    fn sample(
        &self,
        PackedStatement(id, own, reset, totals, distributions): &PackedStatement,
    ) -> Result<StatementCounterSample> {
        let mut qualifiers = self.qualifiers.clone();
        for (name, value) in own {
            if qualifiers.insert(name.clone(), value.clone()).is_some() {
                return Err(invalid_page());
            }
        }
        let totals = named(&self.totals, totals)?
            .map(|(CounterName { key, unit, number }, value)| {
                Ok(StatementCounter { key: key.clone(), unit: *unit, total: value.value(*number)? })
            })
            .collect::<Result<_>>()?;
        let distributions = named(&self.distributions, distributions)?
            .map(|(name, one)| one.unpack(name, reset))
            .collect::<Result<_>>()?;
        let sample = StatementCounterSample {
            member: self.member.clone(),
            identity: NativeQueryIdentity { query_id: id.clone(), qualifiers },
            scope: self.scope,
            observed_at: self.observed_at.clone(),
            reset: reset.clone(),
            totals,
            distributions,
        };
        if sample.is_valid() { Ok(sample) } else { Err(invalid_page()) }
    }
}

impl PackedDistribution {
    fn unpack(&self, name: &CounterName, totals: &ResetMarker) -> Result<StatementDistribution> {
        let Self([average, minimum, maximum, last, standard_deviation], reset, extrema_reset) = self;
        let real = |value: &Option<PackedNumber>| value.as_ref().map(PackedNumber::as_real).transpose();
        let bound = |value: &Option<PackedNumber>| value.as_ref().map(|value| value.value(name.number)).transpose();
        Ok(StatementDistribution {
            statistics: RuntimeMetric {
                key: name.key.clone(),
                unit: name.unit,
                average: real(average)?,
                minimum: bound(minimum)?,
                maximum: bound(maximum)?,
                last: bound(last)?,
                standard_deviation: real(standard_deviation)?,
            },
            reset: reset.as_ref().unwrap_or(totals).clone(),
            extrema_reset: extrema_reset.as_ref().unwrap_or(totals).clone(),
        })
    }
}

/// Put a value under its name. A name that no earlier statement had is added at the end.
fn put<T>(names: &mut Vec<CounterName>, values: &mut Vec<Option<T>>, name: CounterName, value: T) -> Result<()> {
    let at = names.iter().position(|known| *known == name).unwrap_or_else(|| {
        names.push(name);
        names.len() - 1
    });
    if names.len() > MAX_STATEMENT_METRICS {
        return Err(invalid_page());
    }
    place(values, at, value);
    Ok(())
}

fn place<T>(values: &mut Vec<Option<T>>, at: usize, value: T) {
    if values.len() <= at {
        values.resize_with(at + 1, || None);
    }
    values[at] = Some(value);
}

/// A statement without the last names of its record simply ends earlier.
fn named<'a, T>(
    names: &'a [CounterName],
    values: &'a [Option<T>],
) -> Result<impl Iterator<Item = (&'a CounterName, &'a T)>> {
    if values.len() > names.len() || values.last().is_some_and(Option::is_none) {
        return Err(invalid_page());
    }
    Ok(names.iter().zip(values).filter_map(|(name, value)| Some((name, value.as_ref()?))))
}

#[cfg(test)]
impl StatementCounterBlock {
    /// Writes the types of the app for a block. Its parts are private, so the list of Protocol's types can't name them.
    #[ts_rs::writer]
    pub(crate) fn export_with_parts(config: &ts_rs::Config) {
        Self::export(config).unwrap();
        CounterName::export(config).unwrap();
        NumberKind::export(config).unwrap();
        PackedStatement::export(config).unwrap();
        PackedDistribution::export(config).unwrap();
        PackedNumber::export(config).unwrap();
        PackedEarlier::export(config).unwrap();
        NoEarlier::export(config).unwrap();
    }
}

#[cfg(test)]
mod tests;
