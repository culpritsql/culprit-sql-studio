//! How an engine spells the SQL Culprit writes for a person to copy: a quoted name, a qualified one, a rebuilt
//! `CREATE TABLE` script, or an index built or dropped without blocking writes where the engine can. Each engine
//! implements [`Dialect`] in its own file under `engines/`; checks, plan insights, and the UI read from this module
//! instead of maintaining parallel SQL dialects. Culprit never runs this SQL automatically.

mod identifiers;

pub use identifiers::CatalogIdentifier;
pub(crate) use identifiers::identifier_token_end;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::SqlSyntax;
use crate::i18n::Message;
use crate::model::Engine;
#[cfg(feature = "telemetry")]
use crate::model::{ColumnInfo, ForeignKey, IndexStat, Snapshot, TableStat};

/// Whether an index can be built while the table stays writable, as far as the caller knows. SQL Server needs an
/// edition that has it; the other engines always can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Online {
    Yes,
    No,
    /// The edition isn't known (a plan seen without its server): say how, don't assume.
    Unknown,
}

/// An index to suggest. `target` is the table name as it should appear in SQL. Catalog
/// callers qualify it with [`Dialect::qualified`]. Lint callers supply the original target token.
/// `name` is rendered by the dialect. Catalog keys can carry a trailing " DESC", as `IndexStat::columns` writes it.
pub struct NewIndex<'a> {
    pub target: &'a str,
    pub unique: bool,
    pub name: &'a str,
    pub keys: &'a [String],
    pub include: &'a [String],
    /// The rows it keeps (a filtered or partial index), written as the engine keeps filters.
    pub filter: Option<&'a str>,
    pub online: Online,
}

/// Index keys from catalog statistics or from the original DDL.
#[derive(Clone, Copy)]
pub enum IndexKeys<'a> {
    Catalog,
    Statement { keys: &'a [&'a str], table_schema: &'a str },
}

pub trait Dialect: Send + Sync {
    /// A name quoted for a script, with its closing delimiter doubled so a name can never end the quoting early.
    fn quote(&self, ident: &str) -> String;

    /// Names joined with dots, each quoted: `[dbo].[orders]`, `public.orders`.
    fn qualified(&self, parts: &[&str]) -> String {
        parts.iter().map(|p| self.quote(p)).collect::<Vec<_>>().join(".")
    }

    /// `CREATE INDEX`, built without blocking writes where the engine (and, for SQL Server, the edition) can; `None`
    /// when the engine does not build conventional secondary B-tree indexes via `CREATE INDEX` (e.g. ClickHouse).
    fn create_index(&self, index: &NewIndex) -> Option<String> {
        self.create_index_with_keys(index, IndexKeys::Catalog)
    }

    /// Build an index using the selected source's column spelling.
    fn create_index_with_keys(&self, _index: &NewIndex, _keys: IndexKeys<'_>) -> Option<String> {
        None
    }

    /// `DROP INDEX`, without blocking where the engine can.
    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String;

    /// Rewrite a table-local drop using exactly the table and index tokens from the statement.
    fn drop_index_from_tokens(&self, _table: &str, _index: &str) -> Option<String> {
        None
    }

    /// Recompute a table's optimizer statistics, with the engine's defaults (`target` already qualified); `None` when
    /// the engine has no table-level statistics refresh statement.
    fn refresh_statistics(&self, target: &str) -> Option<String>;

    /// End another session (rolling its transaction back), by the id the engine shows for it; `None` when the engine
    /// has no sessions to end or the target session id lacks required node/generation qualification.
    fn end_session(&self, session: &str) -> Option<String>;
}

/// One SQL block or localized comment note in a rebuilt table DDL script.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct TableDdlItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sql: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub note: Option<Message>,
}

impl TableDdlItem {
    #[cfg(feature = "telemetry")]
    fn sql(sql: String) -> Self {
        Self { sql: Some(sql), note: None }
    }

    #[cfg(feature = "telemetry")]
    fn note(note: Message) -> Self {
        Self { sql: None, note: Some(note) }
    }

    fn render(&self) -> String {
        if let Some(sql) = &self.sql {
            sql.clone()
        } else if let Some(note) = &self.note {
            sql_note(&note.render())
        } else {
            String::new()
        }
    }
}

/// Rebuilt or captured DDL for one catalog table ([`crate::Summary::table_ddls`]).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct TableDdl {
    pub schema: String,
    pub table: String,
    pub original: bool,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<TableDdlItem>,
}

impl TableDdl {
    #[cfg(feature = "telemetry")]
    fn from_items(schema: &str, table: &str, original: bool, items: Vec<TableDdlItem>) -> Self {
        let text = items.iter().map(TableDdlItem::render).collect::<Vec<_>>().join("\n\n");
        Self { schema: schema.into(), table: table.into(), original, text, items }
    }

    pub fn render_recorded_messages(&mut self) {
        if !self.items.is_empty() {
            self.text = self.items.iter().map(TableDdlItem::render).collect::<Vec<_>>().join("\n\n");
        }
    }
}

fn sql_note(note: &str) -> String {
    note.lines().map(|line| format!("-- {line}")).collect::<Vec<_>>().join("\n")
}

/// Quote an identifier strictly (always delimited), matching catalog-exact DDL and preview quoting.
pub fn quote_strict(engine: Engine, name: &str) -> String {
    match engine.sql_syntax() {
        SqlSyntax::Mssql => format!("[{}]", name.replace(']', "]]")),
        SqlSyntax::Clickhouse => format!("`{}`", name.replace('\\', "\\\\").replace('`', "\\`")),
        SqlSyntax::Mysql => format!("`{}`", name.replace('`', "``")),
        SqlSyntax::Postgres | SqlSyntax::Sqlite => format!("\"{}\"", name.replace('"', "\"\"")),
    }
}

#[cfg(feature = "telemetry")]
pub(crate) fn strip_asc_desc(column: &str) -> (&str, bool) {
    let trimmed = column.trim_end();
    if let Some(prefix) = trimmed.strip_suffix(" DESC").or_else(|| trimmed.strip_suffix(" desc")).or_else(|| {
        let upper = trimmed.to_ascii_uppercase();
        upper.ends_with(" DESC").then(|| &trimmed[..trimmed.len() - 5])
    }) {
        (prefix.trim_end(), true)
    } else if let Some(prefix) = trimmed.strip_suffix(" ASC").or_else(|| trimmed.strip_suffix(" asc")).or_else(|| {
        let upper = trimmed.to_ascii_uppercase();
        upper.ends_with(" ASC").then(|| &trimmed[..trimmed.len() - 4])
    }) {
        (prefix.trim_end(), false)
    } else {
        (trimmed, false)
    }
}

/// Build `TableDdl` for every table in `snapshot`, sorted in `snapshot.tables` order.
#[cfg(feature = "telemetry")]
pub fn snapshot_table_ddls(snapshot: &Snapshot) -> Vec<TableDdl> {
    let engine = snapshot.server.engine;
    snapshot
        .tables
        .iter()
        .map(|table| {
            let mut columns: Vec<&ColumnInfo> = snapshot
                .columns
                .iter()
                .filter(|c| c.schema.eq_ignore_ascii_case(&table.schema) && c.table.eq_ignore_ascii_case(&table.name))
                .collect();
            columns.sort_by_key(|c| c.ordinal);
            let indexes: Vec<&IndexStat> = snapshot
                .indexes
                .iter()
                .filter(|i| i.schema.eq_ignore_ascii_case(&table.schema) && i.table.eq_ignore_ascii_case(&table.name))
                .collect();
            let outgoing: Vec<&ForeignKey> = snapshot
                .foreign_keys
                .iter()
                .filter(|fk| {
                    fk.schema.eq_ignore_ascii_case(&table.schema) && fk.table.eq_ignore_ascii_case(&table.name)
                })
                .collect();
            table_ddl_refs(engine, table, &columns, &indexes, &outgoing)
        })
        .collect()
}

/// Rebuild approximate or captured DDL for one table from its catalog metadata.
#[cfg(feature = "telemetry")]
pub fn table_ddl(
    engine: Engine,
    table: &TableStat,
    columns: &[ColumnInfo],
    indexes: &[IndexStat],
    outgoing_foreign_keys: &[ForeignKey],
) -> TableDdl {
    let col_refs: Vec<&ColumnInfo> = columns.iter().collect();
    let idx_refs: Vec<&IndexStat> = indexes.iter().collect();
    let fk_refs: Vec<&ForeignKey> = outgoing_foreign_keys.iter().collect();
    table_ddl_refs(engine, table, &col_refs, &idx_refs, &fk_refs)
}

#[cfg(feature = "telemetry")]
fn table_ddl_refs(
    engine: Engine,
    table: &TableStat,
    columns: &[&ColumnInfo],
    indexes: &[&IndexStat],
    outgoing_foreign_keys: &[&ForeignKey],
) -> TableDdl {
    let spec = engine.spec();
    let native = crate::native_spec(engine);
    let original_sql = table.definition.as_deref().map(|d| format!("{};", d.trim_end().trim_end_matches(';')));
    let has_original = table.definition.is_some();
    let single = |item: TableDdlItem| TableDdl::from_items(&table.schema, &table.name, has_original, vec![item]);

    if let Some(missing) = native.table_ddl_captured_only() {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(sql)),
            None => single(TableDdlItem::note(missing)),
        };
    }
    if matches!(table.kind.as_deref(), Some("hypertable" | "timescale-unresolved")) {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.timescale")));
    }
    if table.is_virtual() {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(sql)),
            None => single(TableDdlItem::note(crate::message!("ui.schema_model.virtual_missing"))),
        };
    }
    if spec.requires_docdb_sharding_for_index_catalog()
        && table.storage.as_ref().and_then(|s| s.docdb.as_ref()).is_none()
    {
        return match original_sql {
            Some(sql) => single(TableDdlItem::sql(sql)),
            None => single(TableDdlItem::note(crate::message!("ui.schema_model.docdb_missing"))),
        };
    }
    if original_sql.is_none()
        && columns
            .iter()
            .any(|c| c.generated && spec.table_ddl_generated_column_clauses("NOT NULL", c.default.as_deref()).is_none())
    {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.generated_missing")));
    }

    let q = |n: &str| quote_strict(engine, n);
    let qualified_table = format!("{}.{}", q(&table.schema), q(&table.name));

    let pk = indexes.iter().copied().find(|i| i.is_primary_key);
    if spec.requires_docdb_sharding_for_index_catalog()
        && original_sql.is_none()
        && let Some(pk) = pk
        && pk.docdb.is_none()
    {
        return single(TableDdlItem::note(crate::message!("ui.schema_model.primary_key_sharding_missing")));
    }

    let create_table = match original_sql {
        Some(sql) => sql,
        None => {
            let mut lines: Vec<String> = columns
                .iter()
                .map(|c| {
                    let mut parts = vec![format!("  {} {}", q(&c.name), c.data_type)];
                    let nullability = if c.nullable { "NULL" } else { "NOT NULL" };
                    if c.generated
                        && let Some(clauses) =
                            spec.table_ddl_generated_column_clauses(nullability, c.default.as_deref())
                    {
                        parts.extend(clauses);
                    } else {
                        parts.push(nullability.into());
                        if let Some(def) = c.default.as_deref().filter(|_| !c.generated) {
                            parts.push(format!("DEFAULT {def}"));
                        }
                    }
                    parts.join(" ")
                })
                .collect();

            if let Some(pk) = pk {
                let keys = native.table_ddl_primary_key_columns(pk, &q);
                lines.push(format!("  CONSTRAINT {} PRIMARY KEY ({keys})", q(&pk.name)));
            }

            for fk in outgoing_foreign_keys {
                let cols = fk.columns.iter().map(|c| q(c)).collect::<Vec<_>>().join(", ");
                let refs = fk.ref_columns.iter().map(|c| q(c)).collect::<Vec<_>>().join(", ");
                lines.push(format!(
                    "  CONSTRAINT {} FOREIGN KEY ({cols}) REFERENCES {}.{} ({refs})",
                    q(&fk.name),
                    q(&fk.ref_schema),
                    q(&fk.ref_table)
                ));
            }

            let distribution = native.table_ddl_table_suffix(table);

            format!("CREATE TABLE {qualified_table} (\n{}\n){distribution};", lines.join(",\n"))
        }
    };

    let mut items = Vec::new();
    if let Some(note) = native.table_ddl_leading_note(table) {
        items.push(TableDdlItem::note(note));
    }
    items.push(TableDdlItem::sql(create_table));

    for idx in indexes.iter().copied().filter(|i| {
        !i.is_primary_key && (!native.table_ddl_skips_undefined_secondary_indexes() || i.definition.is_some())
    }) {
        if let Some(def) = idx.definition.as_deref()
            && def.len() >= 7
            && def[..7].eq_ignore_ascii_case("CREATE ")
        {
            items.push(TableDdlItem::sql(format!("{};", def.trim_end().trim_end_matches(';'))));
            continue;
        }
        if spec.requires_native_index_definition() {
            items.push(TableDdlItem::note(crate::message!(
                "ui.schema_model.index_definition_missing",
                index = q(&idx.name)
            )));
            continue;
        }
        let keys: Vec<String> = idx
            .columns
            .iter()
            .map(|c| {
                let (name, desc) = strip_asc_desc(c);
                format!("{}{}", q(name), if desc { " DESC" } else { "" })
            })
            .collect();
        let unique = if idx.is_unique { "UNIQUE " } else { "" };
        let kind = spec.table_ddl_index_clustering_keyword(idx.is_clustered);
        let include = if idx.include.is_empty() {
            String::new()
        } else {
            format!(" INCLUDE ({})", idx.include.iter().map(|c| q(c)).collect::<Vec<_>>().join(", "))
        };
        let filter = idx.filter.as_deref().map_or_else(String::new, |f| format!(" WHERE {f}"));
        items.push(TableDdlItem::sql(format!(
            "CREATE {unique}{kind}INDEX {} ON {qualified_table} ({}){include}{filter};",
            q(&idx.name),
            keys.join(", ")
        )));
    }

    TableDdl::from_items(&table.schema, &table.name, has_original, items)
}

/// The included columns that aren't keys already, quoted.
pub(crate) fn included(d: &dyn Dialect, index: &NewIndex) -> Vec<String> {
    index.include.iter().filter(|c| !index.keys.iter().any(|k| k.eq_ignore_ascii_case(c))).map(|c| d.quote(c)).collect()
}

impl IndexKeys<'_> {
    pub(crate) fn render(self, dialect: &dyn Dialect, index: &NewIndex, force_order: bool) -> String {
        let asc = if force_order { " ASC" } else { "" };
        match self {
            Self::Catalog => index
                .keys
                .iter()
                .map(|key| {
                    let name = crate::model::strip_direction(key);
                    let descending =
                        if force_order { key.to_ascii_uppercase().ends_with(" DESC") } else { name.len() != key.len() };
                    let direction = if descending { " DESC" } else { asc };
                    format!("{}{direction}", dialect.quote(name))
                })
                .collect::<Vec<_>>(),
            Self::Statement { keys, .. } => keys.iter().map(|token| format!("{token}{asc}")).collect(),
        }
        .join(", ")
    }
}

pub(crate) fn unique(index: &NewIndex) -> &'static str {
    if index.unique { "UNIQUE " } else { "" }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "telemetry")]
    use crate::signals::{DocdbIndex, DocdbTable, TableStorage};

    #[test]
    fn a_name_can_never_end_its_quoting() {
        assert_eq!(Engine::Mssql.dialect().quote("a]b"), "[a]]b]");
        assert_eq!(Engine::Mysql.dialect().quote("a`b"), "`a``b`");
        assert_eq!(Engine::Postgres.dialect().quote("Orders"), "\"Orders\"");
        assert_eq!(Engine::Postgres.dialect().quote("orders"), "orders");
        assert_eq!(Engine::Postgres.dialect().quote("1st"), "\"1st\"");
    }

    #[test]
    fn indexes_are_built_without_blocking_where_the_engine_can_and_refused_when_unsupported() {
        let keys = vec!["customer_id".to_string()];
        let include = vec!["total".to_string(), "customer_id".to_string()];
        let index = |online| NewIndex {
            target: "x",
            unique: false,
            name: "ix_t_customer_id",
            keys: &keys,
            include: &include,
            filter: None,
            online,
        };
        let ms = Engine::Mssql.dialect();
        assert!(ms.create_index(&index(Online::Yes)).unwrap().ends_with("INCLUDE ([total])\n    WITH (ONLINE = ON);"));
        assert!(ms.create_index(&index(Online::Unknown)).unwrap().contains("-- Add WITH (ONLINE = ON)"));
        assert!(
            Engine::Postgres
                .dialect()
                .create_index(&index(Online::No))
                .unwrap()
                .starts_with("CREATE INDEX CONCURRENTLY")
        );
        assert!(
            Engine::Mysql.dialect().create_index(&index(Online::No)).unwrap().ends_with("ALGORITHM=INPLACE LOCK=NONE;")
        );
        let filtered = NewIndex { filter: Some("([is_deleted]=(0))"), ..index(Online::Yes) };
        assert_eq!(Engine::Postgres.dialect().end_session("42").as_deref(), Some("SELECT pg_terminate_backend(42);"));
        assert_eq!(
            Engine::Mysql.dialect().refresh_statistics("`shop`.`orders`").as_deref(),
            Some("ANALYZE TABLE `shop`.`orders`;")
        );
        assert!(
            ms.create_index(&filtered).unwrap().contains("\n    WHERE ([is_deleted]=(0))\n    WITH (ONLINE = ON);")
        );

        // Unsupported operations return None rather than SQL comments masquerading as executable DDL.
        assert!(Engine::Clickhouse.dialect().create_index(&index(Online::No)).is_none());
        assert!(Engine::Clickhouse.dialect().refresh_statistics("`analytics`.`events`").is_none());
        assert!(Engine::Sqlite.dialect().end_session("1").is_none());
    }

    #[cfg(feature = "telemetry")]
    mod native_definition_pins;

    #[cfg(feature = "telemetry")]
    fn base_table(schema: &str, name: &str) -> TableStat {
        TableStat {
            schema: schema.into(),
            name: name.into(),
            rows: None,
            total_bytes: None,
            data_bytes: None,
            index_bytes: None,
            has_primary_key: true,
            is_heap: None,
            seq_scans: None,
            seq_rows_read: None,
            index_scans: None,
            inserts: None,
            updates: None,
            deletes: None,
            dead_rows: None,
            modifications_since_analyze: None,
            last_vacuum: None,
            last_analyze: None,
            forwarded_records: None,
            xid_age: None,
            forwarded_fetches: None,
            storage: None,
            mssql: None,
            in_row_bytes: None,
            lob_bytes: None,
            overflow_bytes: None,
            partition_of: None,
            counters_since: None,
            kind: Some("table".into()),
            definition: None,
        }
    }

    #[cfg(feature = "telemetry")]
    #[test]
    fn table_ddl_preserves_postgres_identity_generated_sqlite_virtual_and_yugabyte_sharding() {
        let pg_table = base_table("public", "orders");
        let pg_cols = vec![
            ColumnInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "id".into(),
                data_type: "bigint".into(),
                nullable: false,
                generated: true,
                default: None,
                ordinal: 1,
            },
            ColumnInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "legacy_id".into(),
                data_type: "integer".into(),
                nullable: false,
                generated: true,
                default: Some("nextval('orders_legacy_id_seq'::regclass)".into()),
                ordinal: 2,
            },
            ColumnInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "gross".into(),
                data_type: "numeric".into(),
                nullable: false,
                generated: true,
                default: Some("subtotal + tax".into()),
                ordinal: 3,
            },
        ];
        let pg_ddl = table_ddl(Engine::Postgres, &pg_table, &pg_cols, &[], &[]).text;
        assert!(pg_ddl.contains("\"id\" bigint GENERATED BY DEFAULT AS IDENTITY NOT NULL"), "{pg_ddl}");
        assert!(
            pg_ddl.contains("\"legacy_id\" integer NOT NULL DEFAULT nextval('orders_legacy_id_seq'::regclass)"),
            "{pg_ddl}"
        );
        assert!(pg_ddl.contains("\"gross\" numeric GENERATED ALWAYS AS (subtotal + tax) STORED NOT NULL"), "{pg_ddl}");
        assert!(!pg_ddl.contains(" GENERATED NOT NULL"), "{pg_ddl}");

        // Virtual and managed tables never invent ordinary CREATE TABLE DDL.
        let mut virtual_tbl = base_table("main", "search");
        virtual_tbl.kind = Some("virtual".into());
        assert!(!table_ddl(Engine::Sqlite, &virtual_tbl, &[], &[], &[]).text.contains("CREATE TABLE"));
        virtual_tbl.definition = Some("CREATE VIRTUAL TABLE search USING fts5(title)".into());
        assert_eq!(
            table_ddl(Engine::Sqlite, &virtual_tbl, &[], &[], &[]).text,
            "CREATE VIRTUAL TABLE search USING fts5(title);"
        );

        for kind in ["hypertable", "timescale-unresolved"] {
            let mut managed = pg_table.clone();
            managed.kind = Some(kind.into());
            let text = table_ddl(Engine::Postgres, &managed, &pg_cols, &[], &[]).text;
            assert!(!text.contains("CREATE TABLE") && text.contains("TimescaleDB"), "{text}");
        }

        // YugabyteDB preserves HASH groups, explicit ASC/DESC range keys, and refuses unknown DocDB sharding.
        let mut yb_table = base_table("public", "documents");
        yb_table.kind = Some("docdb".into());
        assert!(!table_ddl(Engine::Yugabyte, &yb_table, &[], &[], &[]).text.contains("CREATE TABLE"));
        yb_table.storage = Some(TableStorage {
            hot_updates: None,
            new_page_updates: None,
            fillfactor: None,
            bloat_bytes: None,
            counter_hours: None,
            planner_rows: None,
            options: Vec::new(),
            hypertable: None,
            docdb: Some(DocdbTable { tablets: Some(3), hash_key_columns: Some(2), colocated: false, tablegroup: None }),
        });
        let yb_pk = IndexStat {
            mssql: None,
            schema: "public".into(),
            table: "documents".into(),
            name: "documents_pkey".into(),
            kind: "lsm".into(),
            columns: vec!["tenant".into(), "id".into(), "created_at DESC".into()],
            include: Vec::new(),
            filter: None,
            is_unique: true,
            is_primary_key: true,
            is_clustered: false,
            is_disabled: false,
            state: None,
            maintained: None,
            has_statistics: None,
            size_bytes: None,
            reads: None,
            writes: None,
            seeks: None,
            scans: None,
            lookups: None,
            last_read: None,
            definition: None,
            contention: None,
            created_at_latest: None,
            partition_of: None,
            opclasses: None,
            counters_since: None,
            filter_facts: None,
            docdb: Some(DocdbIndex { hash_columns: vec!["tenant".into(), "id".into()], tablets: Some(3) }),
        };
        let yb_ddl = table_ddl(Engine::Yugabyte, &yb_table, &[], &[yb_pk], &[]).text;
        assert!(yb_ddl.contains("PRIMARY KEY ((\"tenant\", \"id\") HASH, \"created_at\" DESC)"), "{yb_ddl}");
        assert!(yb_ddl.contains("SPLIT INTO 3 TABLETS"), "{yb_ddl}");
    }
}
