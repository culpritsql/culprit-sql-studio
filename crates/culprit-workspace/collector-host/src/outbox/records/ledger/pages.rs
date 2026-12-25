//! The saved form of an hour and of a day. A collector keeps thousands of them, so a page has numbers instead of names:
//! each subject has its number in the dictionary of its scope.
use culprit_model::{
    Digest, Result, UtcInstant, WaitClass,
    cause::CauseSubject,
    ledger::{
        BusiestHours, Combined, Covered, DayPage, HourPage, HoursOfDay, LedgerKey, LedgerMeasure, LedgerValue, LeftOut,
        PlanInHour, PlansOfQueries, TextRules, UtcDay, UtcHour,
    },
    locate_error,
    workload::{
        family::{FollowedAs, StatementId, WorkExtent},
        share::WorkMeasure,
    },
};
use std::collections::{BTreeMap, BTreeSet};

/// What the columns of a saved page say.
pub struct Place {
    pub scope: String,
    pub source: String,
    /// The hour or the day.
    pub at: i64,
    /// Written by [`write_plans`]. A day has none.
    pub plans: Option<Vec<u8>>,
}

pub fn write_hour(page: &HourPage, mut number: impl FnMut(&CauseSubject) -> Result<u64>) -> Result<Vec<u8>> {
    let mut out = Writer(Vec::new());
    out.text(&page.epoch);
    out.text_rules(page.text_rules);
    out.text(page.read_at.as_str());
    out.text(page.input.as_str());
    out.count(page.covered.parts().len());
    for &(from, until) in page.covered.parts() {
        out.whole(from.into());
        out.whole(until.into());
    }
    out.whole(page.skipped.into());
    out.count(page.measured.len());
    page.measured.iter().for_each(|&measure| out.whole(code(measure)));
    out.numbers(&page.entries, &page.left_out, &mut number)?;
    out.places(&page.entries, &page.partly_listed);
    out.places(&page.entries, &page.large_so_far);
    out.count(page.matching_calls.len());
    for (id, queries) in &page.matching_calls {
        out.whole(number(&CauseSubject::Statement { id: id.clone() })?);
        out.count(queries.len());
        for (query, &calls) in queries {
            out.text(query);
            out.number(calls, false);
        }
    }
    out.followed(&page.followed, number)?;
    Ok(out.0)
}

pub fn read_hour(place: Place, saved: &[u8], subjects: &BTreeMap<u64, CauseSubject>) -> Result<HourPage> {
    let mut from = Reader(saved);
    let epoch = from.text()?.to_owned();
    let text_rules = from.text_rules()?;
    let read_at = UtcInstant::parse(from.text()?)?;
    let input = Digest::parse(from.text()?)?;
    let mut covered = Covered::default();
    for _ in 0..from.whole()? {
        covered.add(&Covered::part(from.small()?, from.small()?)?);
    }
    let skipped = from.whole()? == 1;
    let measured = (0..from.whole()?).map(|_| from.measure()).collect::<Result<_>>()?;
    let (entries, left_out) = from.numbers(subjects)?;
    let partly_listed = from.places(&entries)?;
    let large_so_far = from.places(&entries)?;
    let mut matching_calls = BTreeMap::new();
    for _ in 0..from.whole()? {
        let id = from.statement(subjects)?;
        let queries = (0..from.whole()?).map(|_| Ok((Digest::parse(from.text()?)?, from.number()?.0)));
        matching_calls.insert(id, queries.collect::<Result<_>>()?);
    }
    let followed = from.followed(subjects)?;
    let Place { scope, source, at, plans } = place;
    let plans = plans.as_deref().map(read_plans).transpose()?.unwrap_or_default();
    let hour = UtcHour(at);
    let page = HourPage {
        scope,
        source,
        hour,
        epoch,
        text_rules,
        read_at,
        input,
        covered,
        skipped,
        measured,
        entries,
        left_out,
        partly_listed,
        large_so_far,
        matching_calls,
        plans,
        followed,
    };
    if !from.0.is_empty() || !page.is_valid() {
        return Err(locate_error!(super::integrity()));
    }
    Ok(page)
}

/// They have a place of their own, so that they can go without the page. `None` if there are no plans.
pub fn write_plans(queries: &PlansOfQueries) -> Option<Vec<u8>> {
    if queries.is_empty() {
        return None;
    }
    let mut out = Writer(Vec::new());
    out.count(queries.len());
    for (query, plans) in queries {
        out.digest(query);
        out.count(plans.len());
        for (id, plan) in plans {
            out.digest(id);
            out.text(&plan.native_id);
            out.number(plan.runs, plan.is_forced.is_some());
            out.number(plan.elapsed_ms, plan.is_forced == Some(true));
            for amount in [plan.cpu_ms, plan.logical_reads] {
                out.whole(amount.is_some().into());
                amount.into_iter().for_each(|amount| out.number(amount, false));
            }
            out.number(plan.first.millis() as f64, false);
            out.number(plan.last.millis() as f64, false);
        }
    }
    Some(out.0)
}

fn read_plans(saved: &[u8]) -> Result<PlansOfQueries> {
    let mut from = Reader(saved);
    let mut queries = PlansOfQueries::new();
    for _ in 0..from.whole()? {
        let query = from.digest()?;
        let plans = (0..from.whole()?).map(|_| Ok((from.digest()?, from.plan()?))).collect::<Result<_>>()?;
        queries.insert(query, plans);
    }
    if from.0.is_empty() { Ok(queries) } else { Err(locate_error!(super::integrity())) }
}

pub fn write_day(page: &DayPage, mut number: impl FnMut(&CauseSubject) -> Result<u64>) -> Result<Vec<u8>> {
    let mut out = Writer(Vec::new());
    out.text(&page.epoch);
    out.text_rules(page.text_rules);
    out.count(page.measured.len());
    for (&measure, hours) in &page.measured {
        out.whole(code(measure));
        out.whole(hours.bits().into());
    }
    out.numbers(&page.entries, &page.left_out, &mut number)?;
    for key in page.entries.keys().filter(|key| key.has_busiest_hours()) {
        let busiest = page.busiest.get(key).ok_or_else(|| locate_error!(super::integrity()))?;
        out.whole(busiest.hours.bits().into());
        out.number(busiest.amount, false);
    }
    out.followed(&page.followed, number)?;
    Ok(out.0)
}

pub fn read_day(place: Place, saved: &[u8], subjects: &BTreeMap<u64, CauseSubject>) -> Result<DayPage> {
    let mut from = Reader(saved);
    let epoch = from.text()?.to_owned();
    let text_rules = from.text_rules()?;
    let mut measured = BTreeMap::new();
    for _ in 0..from.whole()? {
        measured.insert(from.measure()?, HoursOfDay::from_bits(from.small()?));
    }
    let (entries, left_out) = from.numbers(subjects)?;
    let mut busiest = BTreeMap::new();
    for key in entries.keys().filter(|key| key.has_busiest_hours()) {
        let hours = HoursOfDay::from_bits(from.small()?);
        busiest.insert(key.clone(), BusiestHours { hours, amount: from.number()?.0 });
    }
    let followed = from.followed(subjects)?;
    if !from.0.is_empty() {
        return Err(locate_error!(super::integrity()));
    }
    let Place { scope, source, at, plans: _ } = place;
    Ok(DayPage { scope, source, day: UtcDay(at), epoch, text_rules, measured, entries, busiest, left_out, followed })
}

const WAITS: u64 = 32;

/// These numbers are saved. A new measure gets a new one, and none ever means something else.
fn code(measure: LedgerMeasure) -> u64 {
    match measure {
        LedgerMeasure::Work(work) => match work {
            WorkMeasure::Elapsed => 0,
            WorkMeasure::Cpu => 1,
            WorkMeasure::Calls => 2,
            WorkMeasure::Rows => 3,
            WorkMeasure::LogicalReads => 4,
            WorkMeasure::PhysicalReads => 5,
            WorkMeasure::LogBytes => 13,
            WorkMeasure::TemporaryBytes => 14,
            WorkMeasure::Planning => 15,
            WorkMeasure::Io => 16,
            WorkMeasure::Wait { class } => WAITS + wait_code(class),
        },
        LedgerMeasure::Failures => 6,
        LedgerMeasure::LongestRun => 7,
        LedgerMeasure::WaitingAtOnce => 8,
        LedgerMeasure::Used => 9,
        LedgerMeasure::SecondsRead => 10,
        LedgerMeasure::SecondsNearLimit => 11,
        LedgerMeasure::SecondsAtLimit => 12,
        LedgerMeasure::ActiveEstimate => 13,
        LedgerMeasure::ActiveSamples => 14,
    }
}

fn wait_code(class: WaitClass) -> u64 {
    match class {
        WaitClass::Cpu => 0,
        WaitClass::Workers => 1,
        WaitClass::Rpc => 2,
        WaitClass::Storage => 3,
        WaitClass::Io => 4,
        WaitClass::Rows => 5,
        WaitClass::Lock => 6,
        WaitClass::Latch => 7,
        WaitClass::Log => 8,
        WaitClass::LogGovernance => 9,
        WaitClass::Network => 10,
        WaitClass::Parallelism => 11,
        WaitClass::Memory => 12,
        WaitClass::Compilation => 13,
        WaitClass::Other => 14,
    }
}

fn measures() -> impl Iterator<Item = LedgerMeasure> {
    use LedgerMeasure::{
        ActiveEstimate, ActiveSamples, Failures, LongestRun, SecondsAtLimit, SecondsNearLimit, SecondsRead, Used,
        WaitingAtOnce, Work,
    };
    WorkMeasure::all().map(Work).chain([
        Failures,
        LongestRun,
        WaitingAtOnce,
        Used,
        SecondsRead,
        SecondsNearLimit,
        SecondsAtLimit,
        ActiveEstimate,
        ActiveSamples,
    ])
}

struct Writer(Vec<u8>);

impl Writer {
    /// Seven bits in a byte, the lowest first. Small numbers need one byte.
    fn whole(&mut self, mut value: u64) {
        while value > 0x7F {
            self.0.push(value as u8 | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }

    fn count(&mut self, count: usize) {
        self.whole(count as u64);
    }

    fn text(&mut self, text: &str) {
        self.count(text.len());
        self.0.extend_from_slice(text.as_bytes());
    }

    /// Half as long as its text.
    fn digest(&mut self, digest: &Digest) {
        let half = |digit: u8| char::from(digit).to_digit(16).unwrap_or_default() as u8;
        self.0.extend(
            digest.as_bytes().chunks(2).map(|pair| pair.iter().fold(0, |byte, &digit| byte << 4 | half(digit))),
        );
    }

    /// No version is zero.
    fn text_rules(&mut self, rules: Option<TextRules>) {
        self.whole(rules.map_or(0, |rules| rules.redaction).into());
        self.whole(rules.map_or(0, |rules| rules.comparison).into());
    }

    /// Most numbers are counts or milliseconds with three decimals, and both are saved as whole numbers.
    fn number(&mut self, value: f64, flag: bool) {
        const MOST: f64 = (1_u64 << 52) as f64;
        let flag = u64::from(flag) << 2;
        let is_whole = |value: f64| (0.0..MOST).contains(&value) && value.fract() == 0.0 && value.is_sign_positive();
        let thousandths = (value * 1_000.0).round();
        if is_whole(value) {
            self.whole((value as u64) << 3 | flag);
        } else if is_whole(thousandths) && thousandths / 1_000.0 == value {
            self.whole((thousandths as u64) << 3 | flag | 1);
        } else {
            self.whole(flag | 2);
            self.0.extend_from_slice(&value.to_le_bytes());
        }
    }

    fn value(&mut self, value: LedgerValue) {
        match value {
            LedgerValue::Sum { amount, extent } => self.number(amount, extent == WorkExtent::AtLeast),
            LedgerValue::Highest { value } => self.number(value, false),
            LedgerValue::Level { first, last, lowest, highest, limit } => {
                self.number(first, limit.is_some());
                [last, lowest, highest].into_iter().chain(limit).for_each(|value| self.number(value, false));
            }
        }
    }

    fn numbers(
        &mut self,
        entries: &BTreeMap<LedgerKey, LedgerValue>,
        left_out: &BTreeMap<LedgerMeasure, LeftOut>,
        mut number: impl FnMut(&CauseSubject) -> Result<u64>,
    ) -> Result<()> {
        self.count(entries.len());
        for (key, &value) in entries {
            self.whole(number(&key.subject)?);
            self.whole(key.by.as_ref().map(&mut number).transpose()?.map_or(0, |by| by + 1));
            self.whole(code(key.measure));
            self.value(value);
        }
        self.count(left_out.len());
        for (&measure, left) in left_out {
            self.whole(code(measure));
            self.whole(left.subjects.into());
            self.value(left.value);
            self.number(left.highest, false);
            self.value(left.unidentified);
        }
        Ok(())
    }

    /// Which of the numbers these are, with one bit for each. Many pages name none of them, and some nearly all.
    fn places(&mut self, entries: &BTreeMap<LedgerKey, LedgerValue>, some: &BTreeSet<LedgerKey>) {
        self.whole((!some.is_empty()).into());
        if some.is_empty() {
            return;
        }
        let mut bits = vec![0_u8; entries.len().div_ceil(8)];
        for (place, _) in entries.keys().enumerate().filter(|(_, key)| some.contains(key)) {
            bits[place / 8] |= 1 << (place % 8);
        }
        self.0.extend(bits);
    }

    fn followed(
        &mut self,
        followed: &BTreeMap<StatementId, FollowedAs>,
        mut number: impl FnMut(&CauseSubject) -> Result<u64>,
    ) -> Result<()> {
        let mut statement = |id: &StatementId| number(&CauseSubject::Statement { id: id.clone() });
        self.count(followed.len());
        for (id, followed) in followed {
            self.whole(statement(id)?);
            self.whole(match followed {
                FollowedAs::OneOfSeveral => 0,
                FollowedAs::Statement { id } => statement(id)? + 1,
            });
        }
        Ok(())
    }
}

type Numbers = (BTreeMap<LedgerKey, LedgerValue>, BTreeMap<LedgerMeasure, LeftOut>);

fn statement(subjects: &BTreeMap<u64, CauseSubject>, number: u64) -> Result<StatementId> {
    match subjects.get(&number) {
        Some(CauseSubject::Statement { id }) => Ok(id.clone()),
        _ => Err(locate_error!(super::integrity())),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, count: usize) -> Result<&'a [u8]> {
        let (bytes, rest) = self.0.split_at_checked(count).ok_or_else(|| locate_error!(super::integrity()))?;
        self.0 = rest;
        Ok(bytes)
    }

    fn whole(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.bytes(1)?[0];
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(locate_error!(super::integrity()))
    }

    fn statement(&mut self, subjects: &BTreeMap<u64, CauseSubject>) -> Result<StatementId> {
        let number = self.whole()?;
        statement(subjects, number)
    }

    fn followed(&mut self, subjects: &BTreeMap<u64, CauseSubject>) -> Result<BTreeMap<StatementId, FollowedAs>> {
        let mut followed = BTreeMap::new();
        for _ in 0..self.whole()? {
            let id = self.statement(subjects)?;
            let goes_on = match self.whole()? {
                0 => FollowedAs::OneOfSeveral,
                other => FollowedAs::Statement { id: statement(subjects, other - 1)? },
            };
            followed.insert(id, goes_on);
        }
        Ok(followed)
    }

    fn places(&mut self, entries: &BTreeMap<LedgerKey, LedgerValue>) -> Result<BTreeSet<LedgerKey>> {
        if self.whole()? == 0 {
            return Ok(BTreeSet::new());
        }
        let bits = self.bytes(entries.len().div_ceil(8))?;
        let named = entries.keys().enumerate().filter(|(place, _)| bits[place / 8] & (1 << (place % 8)) != 0);
        Ok(named.map(|(_, key)| key.clone()).collect())
    }

    fn small<T: TryFrom<u64>>(&mut self) -> Result<T> {
        T::try_from(self.whole()?).map_err(|_| locate_error!(super::integrity()))
    }

    fn text(&mut self) -> Result<&'a str> {
        let count = self.small()?;
        std::str::from_utf8(self.bytes(count)?).map_err(|_| locate_error!(super::integrity()))
    }

    fn digest(&mut self) -> Result<Digest> {
        Digest::parse(&self.bytes(32)?.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
    }

    fn known(&mut self) -> Result<Option<f64>> {
        if self.whole()? == 0 { Ok(None) } else { Ok(Some(self.number()?.0)) }
    }

    fn plan(&mut self) -> Result<PlanInHour> {
        let native_id = self.text()?.to_owned();
        let ((runs, is_known), (elapsed_ms, is_forced)) = (self.number()?, self.number()?);
        let (cpu_ms, logical_reads) = (self.known()?, self.known()?);
        let mut ended = || UtcInstant::from_millis(self.number()?.0 as i64);
        let (first, last) = (ended()?, ended()?);
        let is_forced = is_known.then_some(is_forced);
        Ok(PlanInHour { native_id, runs, elapsed_ms, cpu_ms, logical_reads, first, last, is_forced })
    }

    fn text_rules(&mut self) -> Result<Option<TextRules>> {
        let (redaction, comparison) = (self.small()?, self.small()?);
        Ok((redaction != 0).then_some(TextRules { redaction, comparison }))
    }

    fn measure(&mut self) -> Result<LedgerMeasure> {
        let saved = self.whole()?;
        measures().find(|&measure| code(measure) == saved).ok_or_else(|| locate_error!(super::integrity()))
    }

    fn number(&mut self) -> Result<(f64, bool)> {
        let saved = self.whole()?;
        let value = match saved & 3 {
            0 => (saved >> 3) as f64,
            1 => (saved >> 3) as f64 / 1_000.0,
            _ => f64::from_le_bytes(self.bytes(8)?.try_into().map_err(|_| locate_error!(super::integrity()))?),
        };
        Ok((value, saved & 4 != 0))
    }

    fn value(&mut self, measure: LedgerMeasure) -> Result<LedgerValue> {
        let (first, flag) = self.number()?;
        Ok(match measure.combined() {
            Combined::Sum => {
                let extent = if flag { WorkExtent::AtLeast } else { WorkExtent::Exact };
                LedgerValue::Sum { amount: first, extent }
            }
            Combined::Highest => LedgerValue::Highest { value: first },
            Combined::Level => LedgerValue::Level {
                first,
                last: self.number()?.0,
                lowest: self.number()?.0,
                highest: self.number()?.0,
                limit: if flag { Some(self.number()?.0) } else { None },
            },
        })
    }

    fn numbers(&mut self, subjects: &BTreeMap<u64, CauseSubject>) -> Result<Numbers> {
        let subject = |number: u64| subjects.get(&number).cloned().ok_or_else(|| locate_error!(super::integrity()));
        let mut entries = BTreeMap::new();
        for _ in 0..self.whole()? {
            let named = subject(self.whole()?)?;
            let by = match self.whole()? {
                0 => None,
                by => Some(subject(by - 1)?),
            };
            let measure = self.measure()?;
            entries.insert(LedgerKey { subject: named, by, measure }, self.value(measure)?);
        }
        let mut left_out = BTreeMap::new();
        for _ in 0..self.whole()? {
            let measure = self.measure()?;
            let (subjects, value) = (self.small()?, self.value(measure)?);
            let (highest, unidentified) = (self.number()?.0, self.value(measure)?);
            left_out.insert(measure, LeftOut { subjects, value, highest, unidentified });
        }
        Ok((entries, left_out))
    }
}

#[cfg(test)]
mod tests;
