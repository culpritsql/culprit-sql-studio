//! Which recorded queries are one statement. The engine says what its hashes and keys mean, and this decides.
//!
//! Two queries are one statement when they have the same hash and the same text. The hash alone isn't enough, because
//! two texts can share one, and neither is the text, because its names can mean different tables.
use super::normalized;
use culprit_check_kit::recorded_statement::{CallLevel, RecordedStatements, StatementHash, StatementIdentity, TextKey};
use culprit_model::{
    TelemetryInterval, UtcInstant,
    ledger::TextRules,
    plan::{REDACTION_VERSION, digest},
    workload::{
        family::{
            FamilyBasis, FamilyDifference, FamilyMember, MAX_FAMILY_MEMBERS, OmittedMembers, RecordedPeriod,
            RecordedQuery, StatementFamily, StatementId,
        },
        share::WorkMeasure,
    },
};
use std::collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry};

/// The statements of one interval. A statement with one query is a family of one, and each query is in one family at
/// most, so the work of all families adds up without counting anything twice.
pub struct Recognized {
    pub families: Vec<StatementFamily>,
    /// Which statement each query is. `None` for a query that is in no family.
    pub ids: Vec<Option<StatementId>>,
}

/// Raise `comparison` when a text gets another digest, because of [`normalized`] or because more of the text is shown.
/// The hours before that are then compared by the hash alone, and nothing looks new. Raise `REDACTION_VERSION` instead
/// when a text that was saved can hold a value that is hidden now: texts with an older version aren't read any more.
pub const TEXT_RULES: TextRules = TextRules { redaction: REDACTION_VERSION, comparison: 2 };

pub fn text_digest(text: &str) -> String {
    digest(normalized(text).as_bytes())
}

/// Whether two IDs that aren't the same can still belong to one statement. With `same_rules`, two known texts are two
/// statements.
pub fn can_be_one_statement(one: &StatementId, other: &StatementId, same_rules: bool) -> bool {
    use StatementId::{HashAndText, HashOnly, Text};
    match (one, other) {
        (HashAndText { .. }, HashAndText { .. }) | (Text { .. }, Text { .. }) if same_rules => false,
        (Text { schema, .. }, Text { schema: other, .. }) => schema == other,
        (
            HashAndText { hash, schema, .. } | HashOnly { hash, schema },
            HashAndText { hash: second, schema: other, .. } | HashOnly { hash: second, schema: other },
        ) => hash == second && (schema.is_none() || other.is_none() || schema == other),
        (Text { .. }, _) | (_, Text { .. }) => false,
    }
}

/// The caller passes every query of one interval, population and database incarnation once: hashes and keys say nothing
/// about queries of another one. Every query is listed, see [`list_main_members`].
pub fn families(
    engine: &dyn RecordedStatements,
    interval: &TelemetryInterval,
    queries: &[RecordedQuery<'_>],
) -> Recognized {
    let mut by_hash = BTreeMap::<StatementHash<'_>, Vec<Record<'_, '_>>>::new();
    for (at, query) in queries.iter().enumerate() {
        let Some(identity) = engine.identify(query) else { continue };
        let text = match (identity.text_key, identity.hash) {
            (TextKey::IsTheHash, StatementHash::OfTables(hash) | StatementHash::OfText { hash, .. }) => {
                Some(text_digest(hash))
            }
            _ => identity.text.map(text_digest),
        };
        by_hash.entry(identity.hash).or_default().push(Record { at, query, identity, text });
    }
    let mut recognized = Recognized { families: Vec::new(), ids: vec![None; queries.len()] };
    for (hash, mut records) in by_hash {
        lend_texts(&mut records);
        let tables_known = !matches!(hash, StatementHash::OfText { schema: None, .. });
        let mut by_text = BTreeMap::<Option<&str>, Vec<_>>::new();
        for record in &records {
            by_text.entry(record.text.as_deref().filter(|_| tables_known)).or_default().push(record);
        }
        for (text, records) in by_text {
            let Some(id) = statement_id(hash, text) else { continue };
            records.iter().for_each(|record: &&Record<'_, '_>| recognized.ids[record.at] = Some(id.clone()));
            recognized.families.push(family(id, text, records, interval));
        }
    }
    recognized
}

/// `text` is `None` when it isn't known which text the queries have, or which tables its names mean.
pub(crate) fn statement_id(hash: StatementHash<'_>, text: Option<&str>) -> Option<StatementId> {
    let (hash, schema) = match hash {
        StatementHash::OfTables(hash) => (hash, None),
        StatementHash::OfText { hash, schema } => (hash, schema),
        StatementHash::NotKept { schema } => {
            return Some(StatementId::Text { schema: schema.to_owned(), text_digest: text?.to_owned() });
        }
    };
    let (hash, schema) = (hash.to_owned(), schema.map(str::to_owned));
    Some(match text {
        Some(text) => StatementId::HashAndText { hash, schema, text_digest: text.to_owned() },
        None => StatementId::HashOnly { hash, schema },
    })
}

struct Record<'a, 'q> {
    /// Its place among the queries of the interval.
    at: usize,
    query: &'a RecordedQuery<'q>,
    identity: StatementIdentity<'q>,
    text: Option<String>,
}

/// A query whose text is missing has the text of another one with the same key.
fn lend_texts(records: &mut [Record<'_, '_>]) {
    let mut texts = BTreeMap::<&str, BTreeSet<String>>::new();
    for record in records.iter() {
        if let (TextKey::Recorded(key), Some(text)) = (record.identity.text_key, &record.text) {
            texts.entry(key).or_default().insert(text.clone());
        }
    }
    for record in records.iter_mut().filter(|record| record.text.is_none()) {
        let TextKey::Recorded(key) = record.identity.text_key else { continue };
        // One key with two texts isn't the key of a text, so it proves nothing.
        if let Some(known) = texts.get(key).filter(|known| known.len() == 1) {
            record.text = known.first().cloned();
        }
    }
}

fn family(
    id: StatementId,
    text: Option<&str>,
    records: Vec<&Record<'_, '_>>,
    interval: &TelemetryInterval,
) -> StatementFamily {
    let mut recorded = BTreeMap::<_, BTreeSet<&str>>::new();
    for (difference, value) in records.iter().flat_map(|record| &record.identity.told_apart_by) {
        recorded.entry(*difference).or_default().insert(value);
    }
    let level = |level| records.iter().any(|record| record.identity.level == level);
    let also_in_callers = level(CallLevel::Nested);
    let mut differs_in: BTreeSet<_> =
        recorded.into_iter().filter(|(_, values)| values.len() > 1).map(|(kind, _)| kind).collect();
    if also_in_callers && level(CallLevel::TopLevel) {
        differs_in.insert(FamilyDifference::Nesting);
    }
    StatementFamily {
        id,
        basis: if text.is_some() { FamilyBasis::VerifiedDefinition } else { FamilyBasis::QueryHashOnly },
        text_digest: text.map(str::to_owned),
        differs_in,
        also_in_callers,
        members: records
            .into_iter()
            .map(|record| FamilyMember {
                query: record.query.query.clone(),
                object: record.identity.object.map(str::to_owned),
                object_lookup: record.identity.object_lookup.clone(),
                plans: record.query.plans.iter().map(|plan| (*plan).clone()).collect(),
                periods: vec![RecordedPeriod::one(interval.clone(), record.query.work.clone())],
            })
            .collect(),
        omitted: None,
    }
}

/// The queries with the most time stay in the list. The others stay in the sums of their hours.
pub fn list_main_members(family: &mut StatementFamily) {
    list_at_most(MAX_FAMILY_MEMBERS, family, WorkMeasure::Elapsed);
}

/// So many queries stay in the list, the ones that did most of this work. The others stay in the sums of their hours,
/// with those that weren't in the list before.
pub fn list_at_most(most: usize, family: &mut StatementFamily, work: WorkMeasure) {
    sort_by_work(&mut family.members, work);
    let rest = family.members.split_off(family.members.len().min(most));
    sort_by_work(&mut family.members, WorkMeasure::Elapsed);
    if rest.is_empty() {
        return;
    }
    let members = u32::try_from(rest.len()).unwrap_or(u32::MAX);
    let periods = rest.into_iter().flat_map(|member| member.periods);
    family.omitted = Some(match family.omitted.take() {
        None => OmittedMembers { members, periods: add_up(periods) },
        Some(before) => {
            let mut periods = add_up(before.periods.into_iter().chain(periods));
            periods.sort_by_cached_key(|period| UtcInstant::parse(&period.interval.from).ok());
            OmittedMembers { members: members.saturating_add(before.members), periods }
        }
    });
}

fn sort_by_work(members: &mut [FamilyMember], work: WorkMeasure) {
    members.sort_by(|first, second| {
        let (one, other) = (&first.query, &second.query);
        amount_of(second, work)
            .total_cmp(&amount_of(first, work))
            .then_with(|| (&one.query_id, &one.qualifiers).cmp(&(&other.query_id, &other.qualifiers)))
    });
}

/// An unknown amount comes after every known one.
fn amount_of(member: &FamilyMember, work: WorkMeasure) -> f64 {
    let sum = member.periods.iter().map(|period| period.work.amount(work)).sum::<Option<f64>>();
    sum.unwrap_or(f64::NEG_INFINITY)
}

/// One period for each interval, in the order in which they come.
pub fn add_up(periods: impl IntoIterator<Item = RecordedPeriod>) -> Vec<RecordedPeriod> {
    let mut sums = Vec::<RecordedPeriod>::new();
    let mut places = HashMap::<String, usize>::new();
    for period in periods {
        match places.entry(period.interval.native_id.clone()) {
            Entry::Occupied(place) => sums[*place.get()].work.add(&period.work),
            Entry::Vacant(place) => {
                place.insert(sums.len());
                sums.push(period);
            }
        }
    }
    sums
}

#[cfg(test)]
mod tests;
