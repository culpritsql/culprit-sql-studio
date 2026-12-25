//! Which recorded queries are one statement. The engine says what its hashes and keys mean, and this decides.
//!
//! Two queries are one statement when they have the same hash and the same text. The hash alone isn't enough, because
//! two texts can share one, and neither is the text, because its names can mean different tables.
use super::normalized;
use culprit_check_kit::recorded_statement::{CallLevel, RecordedStatements, StatementHash, StatementIdentity, TextKey};
use culprit_model::{
    TelemetryInterval,
    plan::digest,
    workload::family::{
        FamilyBasis, FamilyDifference, FamilyMember, MAX_FAMILY_MEMBERS, OmittedMembers, RecordedPeriod, RecordedQuery,
        RecordedWork, StatementFamily, StatementId,
    },
};
use std::collections::{BTreeMap, BTreeSet};

/// The statements of one interval. A statement with one query is a family of one, and each query is in one family at
/// most, so the work of all families adds up without counting anything twice.
pub struct Recognized {
    pub families: Vec<StatementFamily>,
    /// Which statement each query is. `None` for a query that is in no family.
    pub ids: Vec<Option<StatementId>>,
}

/// The texts that earlier hours had for each hash, the first one first. A statement keeps its ID when a second text
/// turns up with its hash, and when its own text is missing for an hour.
#[derive(Default)]
pub struct KnownTexts(BTreeMap<(String, Option<String>), Vec<String>>);

impl KnownTexts {
    pub fn learn(&mut self, families: &[StatementFamily]) {
        let (first, later): (Vec<_>, Vec<_>) =
            families.iter().partition(|family| matches!(family.id, StatementId::Hash { .. }));
        for family in first.into_iter().chain(later) {
            let (StatementId::Hash { hash, schema } | StatementId::HashAndText { hash, schema, .. }) = &family.id
            else {
                continue;
            };
            let Some(text) = &family.text_digest else { continue };
            let texts = self.0.entry((hash.clone(), schema.clone())).or_default();
            if !texts.contains(text) {
                texts.push(text.clone());
            }
        }
    }

    fn of(&self, hash: &str, schema: Option<&str>) -> &[String] {
        self.0.get(&(hash.to_owned(), schema.map(str::to_owned))).map_or(&[], Vec::as_slice)
    }
}

/// The caller passes every query of one interval, population and database incarnation once: hashes and keys say nothing
/// about queries of another one.
pub fn families(
    engine: &dyn RecordedStatements,
    interval: &TelemetryInterval,
    queries: &[RecordedQuery<'_>],
    known: &KnownTexts,
) -> Recognized {
    let mut by_hash = BTreeMap::<StatementHash<'_>, Vec<Record<'_, '_>>>::new();
    for (at, query) in queries.iter().enumerate() {
        let Some(identity) = engine.identify(query) else { continue };
        let text = identity.text.map(|text| digest(normalized(text).as_bytes()));
        by_hash.entry(identity.hash).or_default().push(Record { at, query, identity, text });
    }
    let mut recognized = Recognized { families: Vec::new(), ids: vec![None; queries.len()] };
    for (hash, mut records) in by_hash {
        lend_texts(&mut records);
        let tables_known = !matches!(hash, StatementHash::OfText { schema: None, .. });
        let mut by_text = Texts::new();
        for record in &records {
            by_text.entry(record.text.as_deref().filter(|_| tables_known)).or_default().push(record);
        }
        for (text, id) in statement_ids(hash, &by_text, known) {
            let records = &by_text[&text];
            records.iter().for_each(|record| recognized.ids[record.at] = Some(id.clone()));
            recognized.families.push(family(id, text, records.clone(), interval));
        }
    }
    recognized
}

type Texts<'r, 'a, 'q> = BTreeMap<Option<&'r str>, Vec<&'r Record<'a, 'q>>>;

/// The hash alone names the first statement that it was seen with, so an hour without the text has the same ID. No two
/// statements of an hour have the same one.
fn statement_ids<'r>(
    hash: StatementHash<'_>,
    texts: &Texts<'r, '_, '_>,
    known: &KnownTexts,
) -> Vec<(Option<&'r str>, StatementId)> {
    let (hash, schema) = match hash {
        StatementHash::OfTables(hash) => (hash, None),
        StatementHash::OfText { hash, schema } => (hash, schema),
        StatementHash::NotKept { schema } => {
            let named = |text: &'r str| {
                (Some(text), StatementId::Text { schema: schema.to_owned(), text_digest: text.to_owned() })
            };
            return texts.keys().flatten().map(|text| named(text)).collect();
        }
    };
    let known = known.of(hash, schema);
    let first = known.first().map(String::as_str).or_else(|| costliest(texts));
    let (hash, schema) = (hash.to_owned(), schema.map(str::to_owned));
    texts
        .keys()
        .map(|&text| {
            let (hash, schema) = (hash.clone(), schema.clone());
            let id = match text {
                Some(text) if Some(text) != first => {
                    StatementId::HashAndText { hash, schema, text_digest: text.to_owned() }
                }
                None if texts.len() > 1 || known.len() > 1 => StatementId::TextUnknown { hash, schema },
                _ => StatementId::Hash { hash, schema },
            };
            (text, id)
        })
        .collect()
}

/// Among several new texts, the one that needed most time. The digest decides between equals.
fn costliest<'r>(texts: &Texts<'r, '_, '_>) -> Option<&'r str> {
    let time =
        |records: &[&Record<'_, '_>]| -> f64 { records.iter().filter_map(|record| record.query.work.elapsed_ms).sum() };
    texts
        .iter()
        .filter_map(|(text, records)| Some(((*text)?, time(records))))
        .max_by(|(one, first), (other, second)| first.total_cmp(second).then_with(|| other.cmp(one)))
        .map(|(text, _)| text)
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
    mut records: Vec<&Record<'_, '_>>,
    interval: &TelemetryInterval,
) -> StatementFamily {
    let time = |record: &Record<'_, '_>| record.query.work.elapsed_ms.unwrap_or(f64::NEG_INFINITY);
    records.sort_by(|first, second| {
        let (one, other) = (first.query.query, second.query.query);
        time(second)
            .total_cmp(&time(first))
            .then_with(|| (&one.query_id, &one.qualifiers).cmp(&(&other.query_id, &other.qualifiers)))
    });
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
    let period = |work| RecordedPeriod { interval: interval.clone(), work };
    let rest = records.split_off(records.len().min(MAX_FAMILY_MEMBERS));
    let omitted = (!rest.is_empty()).then(|| {
        let mut sum = RecordedWork::nothing();
        rest.iter().for_each(|record| sum.add(&record.query.work));
        OmittedMembers { members: u32::try_from(rest.len()).unwrap_or(u32::MAX), periods: vec![period(sum)] }
    });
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
                plans: record.query.plans.iter().map(|plan| (*plan).clone()).collect(),
                periods: vec![period(record.query.work.clone())],
            })
            .collect(),
        omitted,
    }
}

#[cfg(test)]
mod tests;
