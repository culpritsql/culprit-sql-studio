//! Indexes of a table that is split into partitions.
//!
//! Each partition has an index of its own, and the server attaches them to the one of the whole table. It refuses to
//! build or drop all of them concurrently. Built at once, they keep everybody from writing until the last one is done. So
//! the whole index comes first, without any part, and then one part after the other, while others go on writing.
use crate::{
    PARTITIONED_TABLE_KIND,
    advice_fragments::{self as sql, family},
    dialect::Postgres,
};
use culprit_model::{
    AdviceFragment,
    AdviceIdentifierQuote::Engine,
    AdviceRelation, AdviceSql, AdviceSqlBuilder, NewIndexSpec,
    dialect::{Dialect, EmptyIdentifier, NewIndex},
    i18n::CatalogKey,
};

/// How many partitions one script builds an index for.
pub const MOST_PARTS: usize = 20;

/// An index to create, up to its keys.
pub struct IndexHead<'a> {
    pub name: &'a str,
    pub on: AdviceRelation<'a>,
    pub unique: bool,
    /// Its table has partitions, so it's created without its parts.
    pub partitioned: bool,
}

/// Statements to run one after the other, each in a transaction of its own.
///
/// Whoever waits for a lock makes everybody else wait behind it, so those that lock something give up soon. A concurrent
/// build makes nobody wait. It only has to wait for others itself, however long that takes.
#[derive(Default)]
pub struct Script {
    sql: AdviceSqlBuilder,
    begun: bool,
    gives_up: bool,
}

impl Script {
    /// `define` writes the rest of the definition. A part can only be attached if it has the same one.
    pub fn create(&mut self, index: &IndexHead<'_>, define: impl FnOnce(&mut AdviceSqlBuilder)) {
        let (kind, on) = match index.partitioned {
            true => (family::INDEX_KW, sql::ON_ONLY),
            false => (sql::INDEX_CONCURRENTLY, family::DDL_ON),
        };
        self.next(index.partitioned).fragment(family::CREATE_KW);
        if index.unique {
            self.sql.fragment(family::UNIQUE_KW);
        }
        self.sql.fragment(kind).identifier(index.name, Engine).fragment(on).relation(
            index.on,
            &sql::ADVICE_SYNTAX,
            Engine,
        );
        define(&mut self.sql);
        self.sql.fragment(family::SEMICOLON);
    }

    /// Make an index a part of the one above it. Both are named with their schemas.
    pub fn attach(&mut self, above: [&str; 2], part: [&str; 2]) {
        self.next(true)
            .fragment(sql::ALTER_INDEX)
            .qualified_object(&above, &sql::ADVICE_SYNTAX, Engine)
            .fragment(sql::ATTACH_PARTITION)
            .qualified_object(&part, &sql::ADVICE_SYNTAX, Engine)
            .fragment(family::SEMICOLON);
    }

    /// The server drops the parts with it. Nothing else takes them away.
    fn drop(&mut self, index: [&str; 2]) {
        self.next(true)
            .fragment(family::DROP_INDEX)
            .qualified_object(&index, &sql::ADVICE_SYNTAX, Engine)
            .fragment(family::SEMICOLON);
    }

    /// Any other statement. It waits as long as it has to.
    pub fn patiently(&mut self, statement: AdviceSql) {
        self.next(false).push_advice(statement);
    }

    fn next(&mut self, locks: bool) -> &mut AdviceSqlBuilder {
        if std::mem::replace(&mut self.begun, true) {
            self.sql.fragment(family::NEWLINE);
        }
        if std::mem::replace(&mut self.gives_up, locks) != locks {
            self.sql.fragment(if locks { sql::GIVE_UP_SOON } else { sql::WAIT_AGAIN }).fragment(family::NEWLINE);
        }
        &mut self.sql
    }

    /// `None` without a single statement. The session is as it was before.
    pub fn build(mut self) -> Option<AdviceSql> {
        if self.gives_up {
            self.sql.fragment(family::NEWLINE).fragment(sql::WAIT_AGAIN);
        }
        self.begun.then(|| self.sql.build())
    }
}

pub(crate) struct Partitioned;

impl Dialect for Partitioned {
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        Postgres.quote(ident)
    }

    fn create_index_with_keys(&self, index: &NewIndex) -> Option<String> {
        let name = self.quote(index.name).ok()?;
        let create =
            format!("CREATE INDEX {name}{}{} ({});", sql::ON_ONLY.as_str(), index.target, index.keys.join(", "));
        let [soon, again, rest] = [sql::GIVE_UP_SOON, sql::WAIT_AGAIN, sql::OTHER_PARTS].map(AdviceFragment::as_str);
        Some([soon, &create, again, rest].join("\n"))
    }

    fn create_index_advice(&self, index: &NewIndexSpec<'_>) -> Option<AdviceSql> {
        let define = |rest: &mut AdviceSqlBuilder| {
            rest.fragment(family::SPACE_OPEN_PAREN)
                .index_keys(index.keys, false, &sql::ADVICE_SYNTAX, Engine)
                .fragment(family::CLOSE_PAREN)
                .index_include(index.keys, index.include, &sql::ADVICE_SYNTAX, Engine);
            if let Some(filter) = index.filter {
                rest.fragment(family::WHERE_NEWLINE).expression(filter);
            }
        };
        let mut script = Script::default();
        let whole = IndexHead { name: index.name, on: index.target, unique: index.unique, partitioned: true };
        script.create(&whole, define);
        let parts = &index.parts[..index.parts.len().min(MOST_PARTS)];
        for part in parts {
            let head = IndexHead {
                name: &part.name,
                on: AdviceRelation::Qualified { schema: part.schema, table: part.table },
                unique: index.unique,
                partitioned: part.kind == Some(PARTITIONED_TABLE_KIND),
            };
            script.create(&head, define);
            let above = match part.below {
                Some(above) => parts.get(above).map(|above| [above.schema, above.name.as_str()])?,
                None => [schema_of(index.target)?, index.name],
            };
            script.attach(above, [part.schema, &part.name]);
        }
        let script = script.build()?;
        if !parts.is_empty() && parts.len() == index.parts.len() {
            return Some(script);
        }
        let mut incomplete = AdviceSql::builder();
        incomplete.push_advice(script).fragment(family::NEWLINE).fragment(sql::OTHER_PARTS);
        Some(incomplete.build())
    }

    fn drop_index_advice(&self, schema: &str, _table: &str, index: &str) -> Option<AdviceSql> {
        let mut script = Script::default();
        script.drop([schema, index]);
        let mut drop = AdviceSql::builder();
        drop.fragment(sql::LOCKS_EVERY_PARTITION).fragment(family::NEWLINE).push_advice(script.build()?);
        Some(drop.build())
    }

    fn drop_index_warning(&self) -> Option<CatalogKey<'static>> {
        Some(culprit_model::catalog_key!("core.engines.postgres.drop_index.partitioned"))
    }

    fn refresh_statistics_advice(&self, target: AdviceRelation<'_>) -> Option<AdviceSql> {
        Postgres.refresh_statistics_advice(target)
    }

    fn end_session_advice(&self, session: &str) -> Option<AdviceSql> {
        Postgres.end_session_advice(session)
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        Postgres.advice_fragments()
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        Postgres.advice_syntax()
    }
}

/// An index is always in the schema of its table.
fn schema_of(table: AdviceRelation<'_>) -> Option<&str> {
    match table {
        AdviceRelation::Table(_) => None,
        AdviceRelation::Qualified { schema, .. } => Some(schema),
        AdviceRelation::Parts(parts) => parts.iter().rev().nth(1).copied(),
    }
}

#[cfg(test)]
mod tests;
