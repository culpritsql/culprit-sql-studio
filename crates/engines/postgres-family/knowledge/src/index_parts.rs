//! The index of a partitioned table that some partitions have no part of.
//!
//! `CREATE INDEX … ON ONLY` leaves one, so that the parts can be built one after the other without blocking the writes.
//! The server refuses to drop such an index concurrently, and any other drop takes the attached parts with it.

use crate::invalid_index::partitions;
use culprit_check_kit::{
    index_findings::partitions::NewNames,
    index_remedy::{ExistingIndexAdvice, ExistingIndexChange},
};
use culprit_model::{
    AdviceRelation, AdviceSql, IndexState, MissingIndexPart, MissingIndexParts, PartOwner, PartitionKind, Profile,
    RelationName, catalog::IndexStat, format, native_counters::MAX_NATIVE_PROPERTY_BYTES, t,
};
use culprit_postgres_family_portable::{
    advice_fragments as sql,
    partitioned::{IndexHead, MOST_PARTS, Partitioned, Script},
};

/// How an engine builds the parts.
pub struct PartsAdvice {
    pub profile: &'static Profile,
    pub table: &'static Partitioned,
    /// Build an index again that a failed build left behind, on a server of this version. `None` if no version can.
    pub rebuild: Option<fn(index: &[&str; 2], server_version: &str) -> AdviceSql>,
}

/// The column of the read, and the property of a saved index, with the missing parts.
pub const MISSING: &str = "missing_parts";

/// For an index `x` of `pg_index` that is `i` in `pg_class`: the partitions of its table that have no finished part of it.
/// A partition can be partitioned itself. Then its part exists first, and the parts of its own partitions belong to that.
pub fn missing_sql() -> String {
    // What a partition has for it: the part that is attached, or an index of its own with the same definition. Writing
    // out a definition is what costs here, so an index of another shape is left out before.
    let own = |partition: &str, owner: &str| {
        format!(
            "LATERAL (SELECT oc.oid AS part, oc.relname AS part_name, o.indisvalid AND o.indisready AS valid,
                             EXISTS (SELECT 1 FROM pg_inherits a WHERE a.inhrelid = oc.oid AND a.inhparent = {owner}) AS attached
                        FROM pg_index o JOIN pg_class oc ON oc.oid = o.indexrelid
                       WHERE o.indrelid = {partition} AND o.indisunique = x.indisunique AND o.indnatts = x.indnatts
                         AND o.indnkeyatts = x.indnkeyatts AND o.indclass = x.indclass
                         AND (EXISTS (SELECT 1 FROM pg_inherits a WHERE a.inhrelid = oc.oid AND a.inhparent = {owner})
                              OR NOT oc.relispartition AND {theirs} = (SELECT w.definition FROM whole w))
                       ORDER BY attached DESC, valid DESC, oc.oid LIMIT 1) own ON true",
            theirs = definition_sql("oc.oid"),
        )
    };
    format!(
        "CASE WHEN i.relkind = 'I' AND NOT x.indisvalid THEN (
           WITH RECURSIVE whole AS (SELECT {definition} AS definition),
           place AS (
             SELECT h.inhrelid AS partition, NULL::oid AS above, x.indexrelid AS owner, 1 AS depth, own.*
               FROM pg_inherits h LEFT JOIN {top} WHERE h.inhparent = x.indrelid
             UNION ALL
             SELECT h.inhrelid, p.partition, p.part, p.depth + 1, own.*
               FROM place p JOIN pg_inherits h ON h.inhparent = p.partition LEFT JOIN {below}
              WHERE p.valid IS NOT TRUE),
           named AS (
             SELECT p.*, c.relname, c.relkind, n.nspname
               FROM place p JOIN pg_class c ON c.oid = p.partition JOIN pg_namespace n ON n.oid = c.relnamespace),
           gap AS (
             SELECT row_number() OVER (ORDER BY p.depth, p.partition) - 1 AS nth, p.* FROM named p
              WHERE p.relkind <> 'f' AND NOT (coalesce(p.attached, false) AND (p.valid OR p.relkind = 'p')))
           SELECT json_build_object(
             'count', count(*),
             'of_a_constraint', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = x.indexrelid),
             'listed', coalesce(json_agg(json_build_object(
               'schema', g.nspname, 'table', g.relname,
               'partition', CASE g.relkind WHEN 'p' THEN 'partitioned' ELSE 'table' END,
               'part_of', CASE WHEN g.owner IS NULL
                 THEN json_build_object('listed', (SELECT u.nth FROM gap u WHERE u.partition = g.above))
                 ELSE (SELECT json_build_object('index', json_build_object('schema', wn.nspname, 'name', w.relname))
                         FROM pg_class w JOIN pg_namespace wn ON wn.oid = w.relnamespace WHERE w.oid = g.owner) END,
               'present', CASE WHEN g.part IS NOT NULL
                 THEN json_build_object('name', g.part_name, 'attached', g.attached, 'valid', g.valid) END
             ) ORDER BY g.nth) FILTER (WHERE g.nth < {MOST_PARTS}), '[]'),
             'foreign', (SELECT json_build_object('schema', f.nspname, 'name', f.relname) FROM named f
                          WHERE f.relkind = 'f' ORDER BY f.depth, f.partition LIMIT 1),
             'attach_again', CASE WHEN count(*) = 0 AND NOT EXISTS (SELECT 1 FROM named WHERE relkind = 'f') THEN (
               SELECT json_build_object(
                        'part', json_build_object('schema', pn.nspname, 'name', pc.relname),
                        'part_of', json_build_object('schema', wn.nspname, 'name', w.relname))
                 FROM place p JOIN pg_class pc ON pc.oid = p.part JOIN pg_namespace pn ON pn.oid = pc.relnamespace
                 JOIN pg_class w ON w.oid = p.owner JOIN pg_namespace wn ON wn.oid = w.relnamespace
                WHERE p.attached AND p.valid ORDER BY p.depth DESC, p.part LIMIT 1) END)
             FROM gap g)::text END",
        definition = definition_sql("x.indexrelid"),
        top = own("h.inhrelid", "x.indexrelid"),
        below = own("h.inhrelid", "p.part"),
    )
}

/// The definition of an index from its method on. An index can be attached to another one if they have the same.
fn definition_sql(index: &str) -> String {
    format!("substring(pg_get_indexdef({index}) FROM ' USING .*$')")
}

/// What the read, or a saved index, says of one index.
pub fn missing(answer: Option<&str>) -> Option<MissingIndexParts> {
    serde_json::from_str(answer?).ok()
}

/// The answer as a saved index keeps it: with as many partitions as there is room for. The count stays. The last ones
/// go first, because a partition comes before its own.
pub fn to_save(answer: &str) -> Option<String> {
    let mut missing = missing(Some(answer))?;
    loop {
        let value = serde_json::to_string(&missing).ok()?;
        if value.len() <= MAX_NATIVE_PROPERTY_BYTES || missing.listed.pop().is_none() {
            return Some(value);
        }
    }
}

impl PartsAdvice {
    /// What makes the index complete, or that nobody read what it lacks. `None` if the server doesn't call it incomplete.
    pub fn complete(&self, change: &ExistingIndexChange<'_>) -> Option<ExistingIndexAdvice> {
        let index = Some(change.index).filter(|index| index.state == Some(IndexState::Incomplete))?;
        let missing = index.missing_parts.as_ref();
        if let Some(lost) = missing.and_then(|missing| self.lost(index, missing)) {
            return Some(change.restore(None, lost));
        }
        let sql = missing.and_then(|missing| self.finish(index, missing, &change.server().version));
        Some(change.restore(sql.map(Into::into), how_to_finish(index, missing)))
    }

    /// The server drops no part of an index on its own. So one that it can't build again either takes the whole index
    /// with it.
    fn lost(&self, index: &IndexStat, missing: &MissingIndexParts) -> Option<String> {
        if self.rebuild.is_some() {
            return None;
        }
        let failed = missing.listed.iter().filter_map(|part| part.present.as_ref());
        let failed: Vec<_> = failed.filter(|part| part.attached && !part.valid).map(|part| part.name.clone()).collect();
        let sentence = || {
            t!(
                "common.bring_back.incomplete_lost",
                n = failed.len(),
                parts = format::list(&failed),
                index = &index.name
            )
        };
        (!failed.is_empty()).then(sentence)
    }

    /// Build the parts that the read named, and attach each of them. Writes go on meanwhile. `None` if the server would
    /// refuse a statement, or if nobody read the definition.
    pub fn finish(&self, index: &IndexStat, missing: &MissingIndexParts, server_version: &str) -> Option<AdviceSql> {
        let mut script = Script::new(self.table);
        if let Some(again) = &missing.attach_again {
            script.attach(full_name(&again.part_of), full_name(&again.part));
            return script.build();
        }
        let definition = after_using(index.definition.as_deref()?)?;
        if missing.of_a_constraint {
            return None;
        }
        let names = names(self.profile, &missing.listed, index);
        for (part, own) in missing.listed.iter().zip(&names) {
            match &part.present {
                None => create(&mut script, part, &own.name, index.is_unique, definition),
                Some(_) if part.awaited().is_some() => continue,
                Some(present) if present.attached && !present.valid => {
                    script.patiently(self.rebuild?(&full_name(own), server_version));
                }
                Some(_) => {}
            }
            let owner = match &part.part_of {
                PartOwner::Index(owner) => owner,
                PartOwner::Listed(above) => names.get(usize::try_from(*above).ok()?)?,
            };
            script.attach(full_name(owner), full_name(own));
        }
        script.build()
    }
}

/// What to do about the missing parts, in words. The statements of [`finish`] do it as far as they can. If nobody read
/// what is missing, the index can be in use all the same.
fn how_to_finish(index: &IndexStat, missing: Option<&MissingIndexParts>) -> String {
    let (name, columns) = (&index.name, format::list(&index.columns));
    let untold = || t!("common.bring_back.incomplete_untold", index = name, columns = &columns);
    let Some(missing) = missing else { return untold() };
    let (n, tables) = (missing.count, partitions(missing, &index.schema));
    let mut sentences = Vec::new();
    if missing.count > 0 && missing.of_a_constraint {
        sentences.push(t!(
            "common.bring_back.incomplete_constraint",
            index = name,
            columns = columns,
            n = n,
            tables = tables
        ));
    } else if missing.count > 0 {
        sentences.push(t!("common.bring_back.incomplete", index = name, columns = columns, n = n, tables = tables));
    } else if missing.attach_again.is_some() {
        sentences.push(t!("common.bring_back.incomplete_unnoticed", index = name, columns = columns));
    } else if missing.foreign.is_none() {
        sentences.push(untold());
    }
    let awaited: Vec<String> = missing.listed.iter().filter_map(|part| Some(part.awaited()?.name.clone())).collect();
    if !awaited.is_empty() {
        let (n, indexes) = (awaited.len(), format::list(&awaited));
        sentences.push(t!("common.bring_back.incomplete_awaited", n = n, indexes = indexes));
    }
    if let Some(listed) = u32::try_from(missing.listed.len()).ok().filter(|listed| *listed < missing.count) {
        sentences.push(t!("common.bring_back.incomplete_first", n = listed));
    }
    if let Some(foreign) = &missing.foreign {
        sentences.push(t!(
            "common.bring_back.incomplete_foreign",
            table = format!("{}.{}", foreign.schema, foreign.name),
            index = name
        ));
    }
    sentences.join(" ")
}

/// Each part by its name: the one it has, or a new one that no other part gets.
fn names(profile: &Profile, parts: &[MissingIndexPart], index: &IndexStat) -> Vec<RelationName> {
    let mut new = NewNames::new(profile, &index.columns);
    let present = |part: &MissingIndexPart| part.present.as_ref().map(|present| present.name.clone());
    for name in parts.iter().filter_map(present) {
        new.keep(&name);
    }
    let named = |part: &MissingIndexPart| RelationName {
        schema: part.schema.clone(),
        name: present(part).unwrap_or_else(|| new.for_table(&part.table)),
    };
    parts.iter().map(named).collect()
}

fn full_name(index: &RelationName) -> [&str; 2] {
    [&index.schema, &index.name]
}

/// The part of a partition that is partitioned itself is only the place for the parts below it.
fn create(script: &mut Script<'_>, part: &MissingIndexPart, name: &str, unique: bool, definition: &str) {
    let on = AdviceRelation::Qualified { schema: &part.schema, table: &part.table };
    let head = IndexHead { name, on, unique, partitioned: part.partition == PartitionKind::Partitioned };
    script.create(&head, |rest| {
        rest.fragment(sql::USING).expression(definition);
    });
}

/// The method, the keys and all that follows in a definition that the server wrote. It quotes a name with a space.
fn after_using(definition: &str) -> Option<&str> {
    let mut quoted = false;
    let (at, _) = definition.char_indices().find(|(at, character)| {
        quoted ^= *character == '"';
        !quoted && definition[*at..].starts_with(" USING ")
    })?;
    Some(&definition[at + " USING ".len()..])
}

#[cfg(test)]
mod tests;
