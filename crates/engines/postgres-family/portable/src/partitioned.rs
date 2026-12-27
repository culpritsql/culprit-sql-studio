//! Indexes of a table that is split into partitions.
//!
//! Each partition has an index of its own, and the server attaches them to the one of the whole table. It refuses to
//! build or drop all of them concurrently. Built at once, they keep everybody from writing until the last one is done. So
//! the whole index comes first, without any part, and then one part after the other, while others go on writing.
use crate::{PARTITIONED_TABLE_KIND, advice_fragments as sql};
use culprit_model::{
    AdviceFragment,
    AdviceIdentifierQuote::Engine,
    AdviceRelation, AdviceSql, AdviceSqlBuilder, AdviceSyntax, NewIndexSpec,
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

/// The dialect of a partitioned table.
pub struct Partitioned {
    /// The dialect of any other table, which answers the rest.
    pub ordinary: &'static dyn Dialect,
    pub syntax: &'static AdviceSyntax,
    /// What to create, so that others can write while the server builds it.
    pub build: AdviceFragment,
    /// The first key without an order would be a hash.
    pub orders_every_key: bool,
    /// A comment before the first part is attached.
    pub before_attaching: Option<AdviceFragment>,
    /// What to say before a drop, where everybody who uses the table waits for it. Then no statement here waits long for
    /// its own lock. `None` if the server lets others go on. Then a drop is the same as on any other table.
    pub drop_stops_others: Option<CatalogKey<'static>>,
}

/// Statements to run one after the other, each in a transaction of its own.
///
/// Whoever waits for a lock makes everybody else wait behind it, so those that lock something give up soon. A concurrent
/// build makes nobody wait. It only has to wait for others itself, however long that takes.
pub struct Script<'a> {
    table: &'a Partitioned,
    sql: AdviceSqlBuilder,
    begun: bool,
    gives_up: bool,
    attaches: bool,
}

impl<'a> Script<'a> {
    pub fn new(table: &'a Partitioned) -> Self {
        Self { table, sql: AdviceSqlBuilder::default(), begun: false, gives_up: false, attaches: false }
    }

    /// `define` writes the rest of the definition. A part can only be attached if it has the same one.
    pub fn create(&mut self, index: &IndexHead<'_>, define: impl FnOnce(&mut AdviceSqlBuilder)) {
        let (kind, on) = match index.partitioned {
            true => (sql::INDEX_KW, sql::ON_ONLY),
            false => (self.table.build, sql::DDL_ON),
        };
        self.next(index.partitioned).fragment(sql::CREATE_KW);
        if index.unique {
            self.sql.fragment(sql::UNIQUE_KW);
        }
        self.sql.fragment(kind).identifier(index.name, Engine).fragment(on).relation(
            index.on,
            self.table.syntax,
            Engine,
        );
        define(&mut self.sql);
        self.sql.fragment(sql::SEMICOLON);
    }

    /// Make an index a part of the one above it. Both are named with their schemas.
    pub fn attach(&mut self, above: [&str; 2], part: [&str; 2]) {
        if !std::mem::replace(&mut self.attaches, true)
            && let Some(comment) = self.table.before_attaching
        {
            self.next(true).fragment(comment);
        }
        let syntax = self.table.syntax;
        self.next(true)
            .fragment(sql::ALTER_INDEX)
            .qualified_object(&above, syntax, Engine)
            .fragment(sql::ATTACH_PARTITION)
            .qualified_object(&part, syntax, Engine)
            .fragment(sql::SEMICOLON);
    }

    /// The server drops the parts with it. Nothing else takes them away.
    fn drop(&mut self, index: [&str; 2]) {
        let syntax = self.table.syntax;
        self.next(true).fragment(sql::DROP_INDEX).qualified_object(&index, syntax, Engine).fragment(sql::SEMICOLON);
    }

    /// Any other statement. It waits as long as it has to.
    pub fn patiently(&mut self, statement: AdviceSql) {
        self.next(false).push_advice(statement);
    }

    fn next(&mut self, locks: bool) -> &mut AdviceSqlBuilder {
        let locks = locks && self.table.drop_stops_others.is_some();
        if std::mem::replace(&mut self.begun, true) {
            self.sql.fragment(sql::NEWLINE);
        }
        if std::mem::replace(&mut self.gives_up, locks) != locks {
            self.sql.fragment(if locks { sql::GIVE_UP_SOON } else { sql::WAIT_AGAIN }).fragment(sql::NEWLINE);
        }
        &mut self.sql
    }

    /// `None` without a single statement. The session is as it was before.
    pub fn build(mut self) -> Option<AdviceSql> {
        if self.gives_up {
            self.sql.fragment(sql::NEWLINE).fragment(sql::WAIT_AGAIN);
        }
        self.begun.then(|| self.sql.build())
    }
}

impl Dialect for Partitioned {
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        self.ordinary.quote(ident)
    }

    fn create_index_with_keys(&self, index: &NewIndex) -> Option<String> {
        let name = self.quote(index.name).ok()?;
        let order = if self.orders_every_key { " ASC" } else { "" };
        let keys = index.keys.iter().map(|key| format!("{key}{order}")).collect::<Vec<_>>().join(", ");
        let create = format!("CREATE INDEX {name}{}{} ({keys});", sql::ON_ONLY.as_str(), index.target);
        let [soon, again, rest] = [sql::GIVE_UP_SOON, sql::WAIT_AGAIN, sql::OTHER_PARTS].map(AdviceFragment::as_str);
        let lines =
            if self.drop_stops_others.is_some() { vec![soon, &create, again, rest] } else { vec![&*create, rest] };
        Some(lines.join("\n"))
    }

    fn create_index_advice(&self, index: &NewIndexSpec<'_>) -> Option<AdviceSql> {
        let define = |rest: &mut AdviceSqlBuilder| {
            rest.fragment(sql::SPACE_OPEN_PAREN)
                .index_keys(index.keys, self.orders_every_key, self.syntax, Engine)
                .fragment(sql::CLOSE_PAREN)
                .index_include(index.keys, index.include, self.syntax, Engine);
            if let Some(filter) = index.filter {
                rest.fragment(sql::WHERE_NEWLINE).expression(filter);
            }
        };
        let mut script = Script::new(self);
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
        incomplete.push_advice(script).fragment(sql::NEWLINE).fragment(sql::OTHER_PARTS);
        Some(incomplete.build())
    }

    fn drop_index_advice(&self, schema: &str, table: &str, index: &str) -> Option<AdviceSql> {
        if self.drop_stops_others.is_none() {
            return self.ordinary.drop_index_advice(schema, table, index);
        }
        let mut script = Script::new(self);
        script.drop([schema, index]);
        let mut drop = AdviceSql::builder();
        drop.fragment(sql::LOCKS_EVERY_PARTITION).fragment(sql::NEWLINE).push_advice(script.build()?);
        Some(drop.build())
    }

    fn drop_index_warning(&self) -> Option<CatalogKey<'static>> {
        self.drop_stops_others.or_else(|| self.ordinary.drop_index_warning())
    }

    fn refresh_statistics_advice(&self, target: AdviceRelation<'_>) -> Option<AdviceSql> {
        self.ordinary.refresh_statistics_advice(target)
    }

    fn end_session_advice(&self, session: &str) -> Option<AdviceSql> {
        self.ordinary.end_session_advice(session)
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        self.ordinary.advice_fragments()
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        self.ordinary.advice_syntax()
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
