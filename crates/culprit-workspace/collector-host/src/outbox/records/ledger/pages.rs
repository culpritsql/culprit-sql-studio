//! The saved form of an hour and of a day. A collector keeps thousands of them, so a page has numbers instead of names:
//! each subject has its number in the dictionary of its scope.
use culprit_model::{
    Digest, Result, UtcInstant, WaitClass,
    cause::CauseSubject,
    ledger::{
        BusiestHours, Combined, Covered, DayPage, HourPage, HoursOfDay, LastingQueryId, LedgerKey, LedgerMeasure,
        LedgerValue, LeftOut, PlanInHour, PlansOfQueries, SeenEvent, SeenEvents, TextRules, UtcDay, UtcHour,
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
    out.digest(&page.input);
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
    out.events(&page.events, &mut number)?;
    out.followed(&page.followed, number)?;
    Ok(out.0)
}

pub fn read_hour(place: Place, saved: &[u8], subjects: &BTreeMap<u64, CauseSubject>) -> Result<HourPage> {
    let mut from = Reader(saved);
    let epoch = from.text()?.to_owned();
    let text_rules = from.text_rules()?;
    let read_at = UtcInstant::parse(from.text()?)?;
    let input = from.digest()?;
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
    let events = from.events(subjects)?;
    let followed = from.followed(subjects)?;
    let Place { scope, source, at, plans } = place;
    let hour = UtcHour(at);
    let plans = plans.as_deref().map(|plans| read_plans(plans, hour)).transpose()?.unwrap_or_default();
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
        events,
    };
    if !from.0.is_empty() || !page.is_valid() {
        return Err(locate_error!(super::integrity()));
    }
    Ok(page)
}

/// They have a place of their own, so that they can go without the page. `None` if there are no plans.
pub fn write_plans(page: &HourPage) -> Option<Vec<u8>> {
    if page.plans.is_empty() {
        return None;
    }
    let mut out = Writer(Vec::new());
    out.count(page.plans.len());
    for (query, plans) in &page.plans {
        out.digest(&query.0);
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
            // Both are close to the start of their hour, and small numbers need fewer bytes.
            out.number((plan.first.millis() - start_ms(page.hour)) as f64, false);
            out.number((plan.last.millis() - plan.first.millis()) as f64, false);
        }
    }
    Some(out.0)
}

fn start_ms(hour: UtcHour) -> i64 {
    hour.0.saturating_mul(3_600_000)
}

fn read_plans(saved: &[u8], hour: UtcHour) -> Result<PlansOfQueries> {
    let mut from = Reader(saved);
    let mut queries = PlansOfQueries::new();
    for _ in 0..from.whole()? {
        let query = from.digest()?;
        let plans = (0..from.whole()?).map(|_| Ok((from.digest()?, from.plan(hour)?))).collect::<Result<_>>()?;
        queries.insert(LastingQueryId(query), plans);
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
        LedgerMeasure::ActiveEstimate => 17,
        LedgerMeasure::ActiveSamples => 18,
        LedgerMeasure::UnreadMinutes => 19,
        LedgerMeasure::IndexReads => 20,
        LedgerMeasure::IndexWrites => 21,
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
        ActiveEstimate, ActiveSamples, Failures, IndexReads, IndexWrites, LongestRun, SecondsAtLimit, SecondsNearLimit,
        SecondsRead, UnreadMinutes, Used, WaitingAtOnce, Work,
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
        UnreadMinutes,
        IndexReads,
        IndexWrites,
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
        let measures: BTreeSet<_> = entries.keys().map(|key| key.measure).collect();
        self.count(measures.len());
        measures.iter().for_each(|&measure| self.whole(code(measure)));
        // All numbers of a subject follow one another, so it's named once for all of them.
        let entries: Vec<_> = entries.iter().collect();
        let is_one = |(one, _): &(&LedgerKey, &LedgerValue), (other, _): &(&LedgerKey, &LedgerValue)| {
            (&one.subject, &one.by) == (&other.subject, &other.by)
        };
        self.count(entries.chunk_by(is_one).count());
        for own in entries.chunk_by(is_one) {
            let (key, _) = own[0];
            self.whole(number(&key.subject)? << 1 | u64::from(key.by.is_some()));
            if let Some(by) = &key.by {
                self.whole(number(by)?);
            }
            self.bits(measures.iter().map(|measure| own.iter().any(|(key, _)| key.measure == *measure)));
            own.iter().for_each(|(_, value)| self.value(**value));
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
        self.bits(entries.keys().map(|key| some.contains(key)));
    }

    fn bits(&mut self, all: impl ExactSizeIterator<Item = bool>) {
        let mut bits = vec![0_u8; all.len().div_ceil(8)];
        for (place, _) in all.enumerate().filter(|(_, is_set)| *is_set) {
            bits[place / 8] |= 1 << (place % 8);
        }
        self.0.extend(bits);
    }

    fn events(&mut self, events: &SeenEvents, mut number: impl FnMut(&CauseSubject) -> Result<u64>) -> Result<()> {
        self.count(events.len());
        for (subject, events) in events {
            self.whole(number(subject)?);
            self.count(events.len());
            for (id, event) in events {
                self.digest(id);
                self.text(event.at.as_str());
                self.whole(event.incident.is_some().into());
                event.incident.iter().for_each(|incident| self.digest(incident));
            }
        }
        Ok(())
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

    fn events(&mut self, subjects: &BTreeMap<u64, CauseSubject>) -> Result<SeenEvents> {
        let mut all = SeenEvents::new();
        for _ in 0..self.whole()? {
            let subject = subjects.get(&self.whole()?).ok_or_else(|| locate_error!(super::integrity()))?;
            let events = (0..self.whole()?).map(|_| {
                let (id, at) = (self.digest()?, UtcInstant::parse(self.text()?)?);
                let incident = if self.whole()? == 1 { Some(self.digest()?) } else { None };
                Ok((id, SeenEvent { at, incident }))
            });
            all.insert(subject.clone(), events.collect::<Result<_>>()?);
        }
        Ok(all)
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
        Ok(self.set_bits(entries.keys())?.into_iter().cloned().collect())
    }

    /// Those whose bit is set.
    fn set_bits<T>(&mut self, all: impl ExactSizeIterator<Item = T>) -> Result<Vec<T>> {
        let bits = self.bytes(all.len().div_ceil(8))?;
        let set = all.enumerate().filter(|(place, _)| bits[place / 8] & (1 << (place % 8)) != 0);
        Ok(set.map(|(_, one)| one).collect())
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

    fn plan(&mut self, hour: UtcHour) -> Result<PlanInHour> {
        let native_id = self.text()?.to_owned();
        let ((runs, is_known), (elapsed_ms, is_forced)) = (self.number()?, self.number()?);
        let (cpu_ms, logical_reads) = (self.known()?, self.known()?);
        let first = start_ms(hour).saturating_add(self.number()?.0 as i64);
        let last = first.saturating_add(self.number()?.0 as i64);
        let (first, last) = (UtcInstant::from_millis(first)?, UtcInstant::from_millis(last)?);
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
        let measures = (0..self.whole()?).map(|_| self.measure()).collect::<Result<Vec<_>>>()?;
        let mut entries = BTreeMap::new();
        for _ in 0..self.whole()? {
            let saved = self.whole()?;
            let named = subject(saved >> 1)?;
            let by = if saved & 1 == 1 { Some(subject(self.whole()?)?) } else { None };
            for &measure in self.set_bits(measures.iter())? {
                let key = LedgerKey { subject: named.clone(), by: by.clone(), measure };
                entries.insert(key, self.value(measure)?);
            }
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
