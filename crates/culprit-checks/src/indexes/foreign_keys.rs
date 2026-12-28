//! Decide foreign-key access and type advice over admitted catalog and workload measurements.
use super::*;
use crate::refine::RefinePlan;
use culprit_check_kit::evidence::requirements::Requirement;
use culprit_check_kit::first_few;
use culprit_check_kit::index_findings::enforced_foreign_keys;
use culprit_check_kit::index_findings::write_cost::IndexWriteCost;
use culprit_check_kit::statement_handle::TableTarget;
use culprit_check_kit::workload_finding::{QueryImpact, severity_for_impact};
use culprit_model::catalog::{ColumnInfo, TableStat};
use culprit_model::finding::{ElapsedTimeExplanation, FindingRole, IndexAdviceRole, QueryRef};
use culprit_model::workload::QueryStat;
use culprit_model::{CheckPlans, format};
use wording::BetweenScans;

use culprit_check_kit::engine_policy::{AnalysisPolicies, ForeignKeyWords};

/// Only an admitted plan reading the child by this key establishes lost time.
/// A text reference can show the relation in use without attributing a slowdown.
pub struct KeyRead<'a, Query> {
    pub query: &'a Query,
    pub plan_reads_child: bool,
    /// Its plan also shows that an index on the key would spare it most of what it reads.
    pub misses_index: bool,
}

/// Missing measurements cannot prove rates. Contradictory catalog rows
/// cannot identify either endpoint of a relationship at all.
pub fn observed_keys<'a>(
    keys: &'a [ForeignKey],
    constraints: &'a [culprit_model::catalog::ConstraintIssue],
    ambiguous: impl Fn(&str, &str) -> bool,
) -> impl Iterator<Item = &'a ForeignKey> {
    enforced_foreign_keys(keys, constraints)
        .filter(move |key| !ambiguous(&key.schema, &key.table) && !ambiguous(&key.ref_schema, &key.ref_table))
}

/// Whether every table with a key that no index serves has a known size. Such a key is reported by its table's
/// size (given with whether the table is a partition, which is judged through its parent), so without one it is
/// neither reported nor cleared.
pub fn unindexed_keys_are_sized<'a>(
    keys: impl Iterator<Item = &'a ForeignKey>,
    table: impl Fn(&ForeignKey) -> Option<(bool, Option<f64>)>,
    indexed: impl Fn(&ForeignKey) -> bool,
) -> bool {
    keys.filter(|key| table(key).is_none_or(|(partition, rows)| !partition && rows.is_none())).all(indexed)
}

pub struct ForeignKeyCheck<'a, Covered> {
    catalog: AdmittedCatalog<'a>,
    covered: Covered,
    plans: CheckPlans<'a>,
    words: ForeignKeyWords,
}

impl<'a, Covered: Fn(&ForeignKey) -> bool + Send + Sync> ForeignKeyCheck<'a, Covered> {
    pub fn bind(
        catalog: AdmittedCatalog<'a>,
        covered: Covered,
        plans: CheckPlans<'a>,
        policies: &AnalysisPolicies,
    ) -> Self {
        let words = policies.foreign_key_words(catalog.server.engine());
        Self { catalog, plans, covered, words }
    }
}

impl<'a, Covered: Fn(&ForeignKey) -> bool + Send + Sync> Diagnosis for ForeignKeyCheck<'a, Covered> {
    type Case<'s> = IndexCase<UnindexedFk<'a>>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let profile = self.catalog.require_scan(scan)?;
        let base = self.catalog.base;
        let fields = base.fields();
        let enforced: Vec<_> = observed_keys(&fields.foreign_keys, &fields.constraints, |schema, table| {
            base.table_match(Some(schema), table) == Some(culprit_model::catalog::TableMatch::Ambiguous)
        })
        .collect();
        let unindexed = self.catalog.review.unindexed_keys(enforced.iter().copied(), &self.covered, |key| {
            base.table(&key.schema, &key.table).map(|row| (row.partition_of.is_some(), row.rows))
        });
        let on_large_tables = unindexed.iter().filter_map(|key| Some((key, key.large_table()?)));
        let mut keys: Vec<_> = on_large_tables
            .map(|(key, rows)| {
                unindexed_key(&self.catalog, key, rows, profile, self.plans, self.words.opt_in.is_some())
            })
            .collect();
        keys.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| b.score.total_cmp(&a.score)));
        let mut cases: Vec<_> = keys.into_iter().map(|key| UnindexedFk::Key(Box::new(key))).collect();
        cases
            .extend(unindexed_fk_pattern(&self.catalog, &unindexed, enforced.len(), profile).map(UnindexedFk::Pattern));
        if self.catalog.available {
            let rows = |mismatch: &TypeMismatch<'_>| base.table(mismatch.child_table.0, mismatch.child_table.1)?.rows;
            let mismatches = largest_first(fk_type_mismatches(base, profile, &enforced), rows);
            cases.extend(mismatches.into_iter().map(UnindexedFk::TypeMismatch));
            let texts = largest_first(uuid_text_indexed_columns(base, profile), |column| Some(column.rows));
            cases.extend(texts.into_iter().map(UnindexedFk::UuidText));
        }
        Ok(cases.into_iter().map(decision).collect())
    }

    /// A schema that never indexed its keys, or chose one wrong type for all of them, has one habit and not hundreds of
    /// problems.
    fn list(&self, case: &Self::Case<'_>) -> Option<WorstCases> {
        let of = match case.value {
            UnindexedFk::Key(_) => "without-index",
            UnindexedFk::TypeMismatch(_) => "type-mismatch",
            UnindexedFk::UuidText(_) => "uuid-text",
            UnindexedFk::Pattern(_) => return None,
        };
        Some(WorstCases { most: MOST_LISTED, of })
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        case.verdict
    }
    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        case.words(|case| word_fk(case, self.words, wording.profile().check_words()))
    }
}
impl<'a, Covered: Fn(&ForeignKey) -> bool + Send + Sync> culprit_check_kit::Check for ForeignKeyCheck<'a, Covered> {
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }
    fn run(&self, scan: &Scan<'_>) -> Result<culprit_check_kit::Findings> {
        culprit_check_kit::run_diagnosis(self, scan)
    }
}

/// What the unindexed-fk check concludes about one subject.
pub enum UnindexedFk<'s> {
    /// A foreign key on a table large enough for a finding of its own, that no index serves.
    Key(Box<UnindexedKey<'s>>),
    /// Many foreign keys without an index, mostly on small tables: the habit, not the table.
    Pattern(UnindexedPattern<'s>),
    /// A foreign key whose column's type differs from its parent's.
    TypeMismatch(TypeMismatch<'s>),
    /// An indexed or key column that stores UUIDs as text.
    UuidText(UuidText<'s>),
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::UnindexedForeignKey,
        Category::Indexes,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::IndexCatalog, Requirement::ForeignKeys],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.unindexed_fk.info.title"),
            description: culprit_model::t!("check.unindexed_fk.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.capabilities = &[Capability::TableStats];
    declaration.refine_role = Some(FindingRole::UnindexedForeignKey);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
});

fn decision<'s>(case: UnindexedFk<'s>) -> Decision<IndexCase<UnindexedFk<'s>>> {
    match &case {
        UnindexedFk::Key(key) => unindexed_key_decision(key),
        UnindexedFk::Pattern(pattern) => pattern_decision(pattern),
        UnindexedFk::TypeMismatch(mismatch) => type_mismatch_finding_decision(mismatch),
        UnindexedFk::UuidText(uuid) => uuid_text_finding_decision(uuid),
    }
    .finish(case)
}

fn word_fk(case: &UnindexedFk<'_>, wording: ForeignKeyWords, check_words: &culprit_model::CheckWords) -> Words {
    match case {
        UnindexedFk::Key(key) => word_key(key, wording, check_words),
        UnindexedFk::Pattern(pattern) => word_pattern(pattern, wording),
        UnindexedFk::TypeMismatch(mismatch) => word_type_mismatch(mismatch),
        UnindexedFk::UuidText(uuid) => word_uuid_text(uuid),
    }
}

/// Child tables smaller than this get no finding of their own: reading one in full is cheap today.
pub const FK_OWN_FINDING_ROWS: f64 = 10_000.0;

/// A child table this big, read in full for each parent row deleted this many times a day, is Medium: about half a
/// second a read of a million rows makes it a minute a day, Medium's amount of time.
const FK_MEDIUM_ROWS: f64 = 1_000_000.0;
const FK_MEDIUM_PARENT_DELETES_A_DAY: f64 = 100.0;

/// Canonical type family for comparing a foreign key's child column against its referenced parent column.
/// Width-only string differences (`varchar(50)` vs `varchar(100)`) and engine aliases (`int4` vs `integer` vs
/// `serial`, `int(11)` vs `int`) map to the same canonical family so only genuine cross-type mismatches (`int` vs
/// `bigint`, `int unsigned` vs `int`, `varchar` vs `nvarchar`, `text` vs `integer`) are reported.
fn canonical_fk_type(profile: &culprit_model::Profile, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(affinity) = profile.fk_type_affinity(&lower) {
        return Some(affinity.into());
    }
    let mut stripped = String::with_capacity(lower.len());
    let mut depth = 0usize;
    for ch in lower.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => stripped.push(ch),
            _ => {}
        }
    }
    let mut unsigned = false;
    let mut collation: Option<String> = None;
    let mut charset: Option<String> = None;
    let raw_words: Vec<&str> = stripped.split_whitespace().collect();
    let mut words = Vec::with_capacity(raw_words.len());
    let mut i = 0;
    while i < raw_words.len() {
        match raw_words[i] {
            "unsigned" => {
                unsigned = true;
                i += 1;
            }
            "signed" | "zerofill" => {
                i += 1;
            }
            "collate" if i + 1 < raw_words.len() => {
                collation = Some(raw_words[i + 1].to_string());
                i += 2;
            }
            "character" if raw_words.get(i + 1) == Some(&"set") && i + 2 < raw_words.len() => {
                charset = Some(raw_words[i + 2].to_string());
                i += 3;
            }
            "charset" if i + 1 < raw_words.len() => {
                charset = Some(raw_words[i + 1].to_string());
                i += 2;
            }
            other => {
                words.push(other);
                i += 1;
            }
        }
    }
    let base = words.join(" ");
    if base.is_empty() {
        return None;
    }
    let family = match base.as_str() {
        "int1" | "tinyint" => "tinyint",
        "int2" | "smallint" | "smallserial" | "serial2" => "smallint",
        "int3" | "mediumint" => "mediumint",
        "int" | "integer" | "int4" | "serial" | "serial4" => "int",
        "int8" | "bigint" | "bigserial" | "serial8" => "bigint",
        "dec" | "decimal" | "numeric" => "numeric",
        "float4" | "real" => "real",
        "float8" | "double precision" | "double" | "float" => "float",
        "bool" | "boolean" => "boolean",
        "character varying" | "varchar" | "character" | "char" | "bpchar" | "text" | "citext"
            if profile.character_types_share_fk_text_family() =>
        {
            "text"
        }
        "varchar" | "char" | "text" => "varchar",
        "nvarchar" | "nchar" | "ntext" | "national character varying" | "national character" => "nvarchar",
        "varbinary" | "binary" | "image" => "varbinary",
        "timestamp with time zone" | "timestamptz" => "timestamptz",
        "timestamp without time zone" | "timestamp" => "timestamp",
        other => other,
    };
    let mut out = if unsigned { format!("{family} unsigned") } else { family.to_string() };
    if let Some(cs) = charset {
        out.push_str(&format!(" charset {cs}"));
    }
    if let Some(coll) = collation {
        out.push_str(&format!(" collate {coll}"));
    }
    Some(out)
}

/// A foreign key column whose type differs from the parent column's it references.
pub struct TypeMismatch<'s> {
    fk: &'s ForeignKey,
    child_table: (&'s str, &'s str),
    parent_table: (&'s str, &'s str),
    child: &'s ColumnInfo,
    parent: &'s ColumnInfo,
}

/// Foreign keys whose child and parent columns have incompatible data types (`int` vs `bigint`, `int unsigned` vs
/// `int`, `varchar` vs `nvarchar`).
fn fk_type_mismatches<'a>(
    base: &'a SnapshotBase,
    profile: &culprit_model::Profile,
    enforced: &[&'a ForeignKey],
) -> Vec<TypeMismatch<'a>> {
    if base.fields().columns.is_empty() {
        return Vec::new();
    }
    let case_ambiguous = profile.grammar().catalog_identifier_case_may_be_ambiguous;
    let is_partition = |fk: &ForeignKey| base.table(&fk.schema, &fk.table).is_some_and(|t| t.partition_of.is_some());
    let find_col = |schema: &str, table: &str, col: &str| {
        let mut matches = base.fields().columns.iter().filter(|c| {
            if case_ambiguous {
                c.schema.eq_ignore_ascii_case(schema)
                    && c.table.eq_ignore_ascii_case(table)
                    && c.name.eq_ignore_ascii_case(col)
            } else {
                c.schema == schema && c.table == table && c.name == col
            }
        });
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    };
    let mut out: Vec<TypeMismatch> = Vec::new();
    for fk in enforced.iter().copied().filter(|fk| !is_partition(fk)) {
        for (c_name, p_name) in fk.columns.iter().zip(&fk.ref_columns) {
            let (Some(c_col), Some(p_col)) =
                (find_col(&fk.schema, &fk.table, c_name), find_col(&fk.ref_schema, &fk.ref_table, p_name))
            else {
                continue;
            };
            let (Some(c_canon), Some(p_canon)) =
                (canonical_fk_type(profile, &c_col.data_type), canonical_fk_type(profile, &p_col.data_type))
            else {
                continue;
            };
            if c_canon == p_canon {
                continue;
            }
            let child_table = base
                .table(&fk.schema, &fk.table)
                .map(|t| (t.schema.as_str(), t.name.as_str()))
                .unwrap_or((c_col.schema.as_str(), c_col.table.as_str()));
            let parent_table = base
                .table(&fk.ref_schema, &fk.ref_table)
                .map(|t| (t.schema.as_str(), t.name.as_str()))
                .unwrap_or((p_col.schema.as_str(), p_col.table.as_str()));
            // One finding a child column, whichever keys it is in.
            if out.iter().any(|m| {
                m.child_table == child_table
                    && (m.child.name == c_col.name
                        || (case_ambiguous && m.child.name.eq_ignore_ascii_case(&c_col.name)))
            }) {
                continue;
            }
            out.push(TypeMismatch { fk, child_table, parent_table, child: c_col, parent: p_col });
        }
    }
    out
}

fn type_mismatch_finding_decision(m: &TypeMismatch<'_>) -> IndexDecision {
    let (fk, c_col, p_col) = (m.fk, m.child, m.parent);
    let (child_schema, child_name) = m.child_table;
    let (parent_schema, parent_name) = m.parent_table;
    let child = format!("{}.{}", fk.schema, fk.table);
    let id_key = format!("type-mismatch:{child}({})", c_col.name);
    let mut decision = IndexDecision::new(&id_key, subject(SubjectKind::Table, &child));
    decision.facts.catalog_refs = vec![
        CatalogObjectRef::Table { schema: child_schema.into(), table: child_name.into() },
        CatalogObjectRef::ForeignKey { schema: child_schema.into(), table: child_name.into(), name: fk.name.clone() },
        CatalogObjectRef::Column { schema: child_schema.into(), table: child_name.into(), column: c_col.name.clone() },
        CatalogObjectRef::Table { schema: parent_schema.into(), table: parent_name.into() },
        CatalogObjectRef::Column {
            schema: parent_schema.into(),
            table: parent_name.into(),
            column: p_col.name.clone(),
        },
    ];
    decision.confidence = Confidence::High;
    decision.metrics.push(IndexMetric::said_text(
        key!("check.unindexed_fk.metric.child_column"),
        format!("{}.{} ({})", fk.table, c_col.name, c_col.data_type),
    ));
    decision.metrics.push(IndexMetric::said_text(
        key!("check.unindexed_fk.metric.parent_column"),
        format!("{}.{} ({})", fk.ref_table, p_col.name, p_col.data_type),
    ));
    decision.metrics.push(IndexMetric::said_name(key!("check.unindexed_fk.metric.foreign_key"), fk.name.clone()));
    decision
}

fn word_type_mismatch(m: &TypeMismatch<'_>) -> Words {
    let (fk, c_col, p_col) = (m.fk, m.child, m.parent);
    let child = format!("{}.{}", fk.schema, fk.table);
    let parent = format!("{}.{}", fk.ref_schema, fk.ref_table);
    let mut words = Words {
        title: t!(
            "check.unindexed_fk.title.type_mismatch",
            table = &fk.table,
            column = &c_col.name,
            column_type = &c_col.data_type,
            parent_table = &fk.ref_table,
            parent_column = &p_col.name,
            parent_type = &p_col.data_type,
            foreign_key = &fk.name
        ),
        ..Words::default()
    };
    words.summary = [
        t!(
            "check.unindexed_fk.summary.type_mismatch",
            foreign_key = &fk.name,
            child = &child,
            column = &c_col.name,
            column_type = &c_col.data_type,
            parent = &parent,
            parent_column = &p_col.name,
            parent_type = &p_col.data_type
        ),
        t!("check.unindexed_fk.summary.type_mismatch_cost"),
    ]
    .join(" ");
    set_label(
        &mut words,
        t!("check.unindexed_fk.impact.type_mismatch", column_type = &c_col.data_type, parent_type = &p_col.data_type),
    );
    words.fix = Some(Fix {
        summary: t!(
            "check.unindexed_fk.fix.type_mismatch",
            child = &child,
            column = &c_col.name,
            parent = &parent,
            parent_column = &p_col.name
        ),
        sql: None,
        cost: Some(t!("check.unindexed_fk.fix_cost.type_mismatch")),
    });
    words.verify = vec![t!(
        "check.unindexed_fk.verify.type_mismatch",
        table = &fk.table,
        column = &c_col.name,
        parent_table = &fk.ref_table,
        parent_column = &p_col.name
    )];
    words
}

/// An indexed or foreign-key column of a large table that stores UUIDs as text.
pub struct UuidText<'s> {
    table: &'s TableStat,
    column: &'s ColumnInfo,
    rows: f64,
    /// The engine's own 16-byte type for them.
    native: culprit_model::UuidStorage,
}

/// Indexed or foreign-key columns on large tables (`>= 100k` rows) that store UUIDs/GUIDs in character/text types
/// (`varchar(36)`, `char(36)`, `text`) instead of the engine's native 16-byte representation (`uuid`,
/// `uniqueidentifier`, `binary(16)`).
fn uuid_text_indexed_columns<'a>(base: &'a SnapshotBase, profile: &culprit_model::Profile) -> Vec<UuidText<'a>> {
    if !profile.enforces_integer_column_bounds() || base.fields().columns.is_empty() {
        return Vec::new();
    }
    let Some(native) = profile.uuid_storage() else { return Vec::new() };
    let case_ambiguous = profile.grammar().catalog_identifier_case_may_be_ambiguous;
    let mut out = Vec::new();
    for table in &base.fields().tables {
        if table.partition_of.is_some() {
            continue;
        }
        let unique_table = !case_ambiguous
            || base
                .fields()
                .tables
                .iter()
                .filter(|other| {
                    other.schema.eq_ignore_ascii_case(&table.schema) && other.name.eq_ignore_ascii_case(&table.name)
                })
                .count()
                == 1;
        if !unique_table {
            continue;
        }
        let Some(rows) = table.rows.filter(|r| *r >= 100_000.0) else {
            continue;
        };
        let same_table = |schema: &str, name: &str| {
            if case_ambiguous {
                schema.eq_ignore_ascii_case(&table.schema) && name.eq_ignore_ascii_case(&table.name)
            } else {
                schema == table.schema && name == table.name
            }
        };
        let is_indexed_or_fk = |col_name: &str| {
            base.indexes_on(&table.schema, &table.name)
                .any(|idx| idx.key_names().iter().any(|k| k.eq_ignore_ascii_case(col_name)))
                || base.fields().foreign_keys.iter().any(|fk| {
                    same_table(&fk.schema, &fk.table) && fk.columns.iter().any(|c| c.eq_ignore_ascii_case(col_name))
                })
        };
        for column in base
            .fields()
            .columns
            .iter()
            .filter(|c| same_table(&c.schema, &c.table) && is_uuid_text_column(c) && is_indexed_or_fk(&c.name))
        {
            out.push(UuidText { table, column, rows, native });
        }
    }
    out
}

fn uuid_text_finding_decision(u: &UuidText<'_>) -> IndexDecision {
    let (table, col, rows) = (u.table, u.column, u.rows);
    let native_type = u.native.data_type;
    let qual = table.qualified();
    let id_key = format!("uuid-text:{qual}({})", col.name);
    let mut decision = IndexDecision::new(&id_key, subject(SubjectKind::Table, &qual));
    decision.facts.catalog_refs = vec![
        CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() },
        CatalogObjectRef::Column { schema: table.schema.clone(), table: table.name.clone(), column: col.name.clone() },
    ];
    decision.confidence = Confidence::High;
    decision.metrics.push(IndexMetric::said(key!("common.metric.rows_in_table"), rows, Unit::Rows));
    decision.metrics.push(IndexMetric::said_text(
        key!("check.unindexed_fk.metric.column"),
        format!("{}.{} ({})", table.name, col.name, col.data_type),
    ));
    decision
        .metrics
        .push(IndexMetric::said_text(key!("check.unindexed_fk.metric.recommended_type"), native_type.to_string()));
    decision
}

fn word_uuid_text(u: &UuidText<'_>) -> Words {
    let (table, col, rows) = (u.table, u.column, u.rows);
    let native_type = u.native.data_type;
    let qual = table.qualified();
    let mut words = Words::default();
    set_label(
        &mut words,
        t!("check.unindexed_fk.impact.uuid_text", column_type = &col.data_type, native = native_type),
    );
    words.title = t!(
        "check.unindexed_fk.title.uuid_text",
        table = &table.name,
        column = &col.name,
        column_type = &col.data_type,
        native = native_type,
        rows = format::count(rows)
    );
    words.summary = [
        t!(
            "check.unindexed_fk.summary.uuid_text",
            table = &qual,
            column = &col.name,
            rows = format::count(rows),
            column_type = &col.data_type
        ),
        culprit_model::i18n::t(u.native.cost, &[]),
    ]
    .join(" ");
    words.fix = Some(Fix {
        summary: t!(
            "check.unindexed_fk.fix.uuid_text",
            table = &qual,
            column = &col.name,
            column_type = &col.data_type,
            native = native_type
        ),
        sql: None,
        cost: Some(t!("check.unindexed_fk.fix_cost.uuid_text")),
    });
    words.verify =
        vec![t!("check.unindexed_fk.verify.uuid_text", table = &qual, column = &col.name, native = native_type)];
    words
}

fn is_uuid_text_column(col: &ColumnInfo) -> bool {
    let dt = col.data_type.trim().to_ascii_lowercase();
    let name = col.name.trim().to_ascii_lowercase();
    let named_uuid = name == "uuid" || name.ends_with("_uuid") || name == "guid" || name.ends_with("_guid");
    let default_uuid = col.default.as_deref().is_some_and(|d| {
        let lower = d.to_ascii_lowercase();
        lower.contains("uuid") || lower.contains("newid")
    });
    let is_char_36 = matches!(
        dt.as_str(),
        "char(36)" | "varchar(36)" | "character(36)" | "character varying(36)" | "nchar(36)" | "nvarchar(36)"
    );
    let is_unbounded_or_wide_text = matches!(dt.as_str(), "text" | "varchar" | "character varying" | "nvarchar");
    (is_char_36 && (named_uuid || default_uuid)) || (is_unbounded_or_wide_text && named_uuid)
}

/// A foreign key no index serves, on a table large enough for a finding of its own, and what its finding concludes.
pub struct UnindexedKey<'s> {
    period: CounterPeriod,
    between_scans: BetweenScans,
    create_sql: Option<culprit_model::AdviceSql>,
    write_cost: Option<IndexWriteCost>,
    index_name: String,
    deletes_per_day: bool,
    fk: &'s ForeignKey,
    child_table: (&'s str, &'s str),
    parent_table: (&'s str, &'s str),
    rows: f64,
    /// The parent's deletes, each a full read of this table, where they come to an amount ([`FK_MEDIUM_PARENT_DELETES_A_DAY`]
    /// a day), and the days the counters cover.
    deletes: Option<(f64, f64)>,
    /// PostgreSQL: the parent's updates that weren't HOT, and the share that were.
    parent_cold: Option<(f64, f64)>,
    /// The statements the plans show reading this table by the key without an index, and their share of database time.
    slowed: Vec<&'s QueryStat>,
    impact: Option<QueryImpact>,
    /// The statements listed with it: those slowed, otherwise those that use the key.
    listed: Vec<&'s QueryStat>,
    /// The parent deleted nothing over a week of counters: the index would mostly serve joins.
    quiet_parent: Option<QuietParent<'s>>,
    /// The parent's rows, where so few that each key matches a large share of this table.
    lookup_parent_rows: Option<f64>,
    /// An index led by the key that its filter keeps from serving it.
    filtered_index: Option<&'s IndexStat>,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

fn unindexed_key<'s>(
    catalog: &AdmittedCatalog<'s>,
    missing: &MissingLookup<'s>,
    rows: f64,
    profile: &'static culprit_model::Profile,
    plans: CheckPlans<'_>,
    opt_in: bool,
) -> UnindexedKey<'s> {
    let base = catalog.base;
    let fk = missing.key;
    let mut touching = catalog.review.key_reads(
        fk,
        &base.fields().server.database,
        base.fields().tables.iter().map(|table| (table.schema.as_str(), table.name.as_str())),
        base.queries(),
        plans,
    );
    touching.retain(|read| !catalog.history(read.query));
    let child_table = base
        .table(&fk.schema, &fk.table)
        .map(|t| (t.schema.as_str(), t.name.as_str()))
        .unwrap_or((fk.schema.as_str(), fk.table.as_str()));
    let parent = base.table(&fk.ref_schema, &fk.ref_table);
    let counter = catalog.reading.of_table(parent, base.fields().taken_at.as_str());
    let parent_table =
        parent.map(|t| (t.schema.as_str(), t.name.as_str())).unwrap_or((fk.ref_schema.as_str(), fk.ref_table.as_str()));
    let quiet_parent = parent_quiet(parent.map(|row| (row.deletes, row.updates)), fk, catalog.usage().covers_week());
    let parent_deletes = parent.and_then(|t| t.deletes).filter(|d| *d > 0.0);
    let deletes_a_day = parent_deletes.and_then(|d| counter.days.map(|days| d / days));
    let measured = deletes_a_day.is_some_and(|d| d >= FK_MEDIUM_PARENT_DELETES_A_DAY);
    let cascading = matches!(fk.delete_rule.as_deref(), Some("CASCADE" | "SET NULL" | "SET DEFAULT"));
    let parent_cold = profile
        .tracks_heap_hot_updates()
        .then(|| {
            let pt = parent?;
            let updates = pt.updates.filter(|u| u.is_finite() && *u >= 10_000.0)?;
            let hot = pt.storage.as_ref()?.hot_updates.filter(|h| h.is_finite() && *h >= 0.0 && *h <= updates)?;
            let ratio = hot / updates;
            (ratio < 0.5).then_some((updates - hot, ratio))
        })
        .flatten();
    let parent_cold_measured =
        parent_cold.is_some_and(|(cold, _)| counter.days.map(|days| cold / days).is_some_and(|d| d >= 10_000.0));
    // A cascade is urgent when the parent is seen deleting rows, never because its deletes weren't counted.
    let mut severity = if ((rows >= FK_MEDIUM_ROWS && (measured || parent_cold_measured))
        || (rows >= 100_000.0 && cascading && parent_deletes.is_some()))
        && !opt_in
    {
        Severity::Medium
    } else {
        Severity::Low
    };
    let mut score = severity_score(severity) + (rows.log10() - 4.0).max(0.0) * 2.0;
    // The statements the missing index slows are this finding's (refine folds their heavy-query findings into it), so
    // their database time is its weight too, graded by the same amount rule. Only those whose plan shows it: naming the
    // key in the text isn't enough, since another index can serve the statement or the column can be another table's.
    let slowed: Vec<_> = touching.iter().filter(|read| read.plan_reads_child).map(|read| read.query).collect();
    let is_missed = touching.iter().any(|read| read.misses_index);
    let impact = catalog.impact(&slowed).filter(|i| i.share >= 0.01);
    if let Some(impact) = &impact {
        score = (impact.share.clamp(0.0, 1.0).sqrt() * 100.0).max(score);
        severity = severity.max(severity_for_impact(base.fields().workload.as_ref(), &slowed, impact));
    }
    // The statements it claims: those the plans show slowed when there are any (the share and the headline count these),
    // otherwise the ones that name the key with no captured plan to say otherwise, as evidence of the relation in use.
    let listed = if slowed.is_empty() { touching.into_iter().map(|read| read.query).collect() } else { slowed.clone() };
    UnindexedKey {
        period: counter.period,
        between_scans: BetweenScans::new(
            base.fields().workload.as_ref().filter(|work| !work.is_windowed()).map(|work| work.source_message()),
        ),
        create_sql: create_sql(catalog, fk),
        write_cost: catalog.write_cost(&fk.schema, &fk.table),
        index_name: generated_index_name(fk, profile),
        deletes_per_day: counter.say_per_day,
        fk,
        child_table,
        parent_table,
        rows,
        deletes: parent_deletes.filter(|_| measured).zip(counter.days),
        parent_cold,
        slowed,
        impact,
        listed,
        // Something has to show that the index is missed. A parent whose deletes nobody counted shows no more than one
        // that deleted nothing.
        confidence: if parent_deletes.is_some() || is_missed { Confidence::High } else { Confidence::Low },
        quiet_parent,
        lookup_parent_rows: lookup_parent_rows(parent),
        filtered_index: missing.filtered_index(base),
        severity,
        score,
    }
}

fn create_sql(catalog: &AdmittedCatalog<'_>, key: &ForeignKey) -> Option<culprit_model::AdviceSql> {
    catalog.target(&key.schema, &key.table).create(catalog.server, &key.columns, &[], None)
}

fn unindexed_key_decision(k: &UnindexedKey<'_>) -> IndexDecision {
    let fk = k.fk;
    let (child_schema, child_name) = k.child_table;
    let (parent_schema, parent_name) = k.parent_table;
    let child = format!("{}.{}", fk.schema, fk.table);
    let key = culprit_check_kit::index_columns_subject_key(&child, &fk.columns);
    let mut decision = IndexDecision::new(key, subject(SubjectKind::Table, &child));
    decision.facts.index_keys = fk.columns.clone();
    decision.facts.catalog_refs = vec![
        CatalogObjectRef::Table { schema: child_schema.into(), table: child_name.into() },
        CatalogObjectRef::ForeignKey { schema: child_schema.into(), table: child_name.into(), name: fk.name.clone() },
    ];
    for col in &fk.columns {
        decision.facts.catalog_refs.push(CatalogObjectRef::Column {
            schema: child_schema.into(),
            table: child_name.into(),
            column: col.clone(),
        });
    }
    if let Some(filtered) = k.filtered_index {
        decision.facts.catalog_refs.push(CatalogObjectRef::Index {
            schema: filtered.schema.clone(),
            table: filtered.table.clone(),
            index: filtered.name.clone(),
        });
    }
    if k.deletes.is_some() || k.parent_cold.is_some() || k.quiet_parent.is_some() || k.lookup_parent_rows.is_some() {
        decision
            .facts
            .catalog_refs
            .push(CatalogObjectRef::Table { schema: parent_schema.into(), table: parent_name.into() });
    }
    decision.severity = k.severity;
    decision.confidence = k.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(k.score);
    if let Some(impact) = &k.impact {
        decision.set_query_impact(impact.share, impact.per_day_ms);
        decision.evidence.impact.score = ScoreBasis::Explicit(k.score);
    }
    decision.facts.advice.disappears_after_rescan = true;
    decision.facts.advice.running_totals_explained = !k.slowed.is_empty() && k.between_scans.applies();
    decision.metrics.push(IndexMetric::said(key!("common.metric.rows_in_table"), k.rows, Unit::Rows));
    decision.metrics.push(IndexMetric::said_name(key!("check.unindexed_fk.metric.foreign_key"), fk.name.clone()));
    if let Some(rule) = fk.delete_rule.as_deref() {
        decision
            .metrics
            .push(IndexMetric::said_text(key!("check.unindexed_fk.metric.on_delete"), format!("ON DELETE {rule}")));
    }
    let references = k.listed.iter().map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None });
    decision.evidence.queries = first_few(5, references);
    decision.facts.fix_kind = k.create_sql.is_some().then_some(FixActionKind::CreateIndex);
    decision.facts.index_advice = Some(IndexAdviceRole::Add);
    decision
}

fn word_key(k: &UnindexedKey<'_>, wording: ForeignKeyWords, check_words: &culprit_model::CheckWords) -> Words {
    let fk = k.fk;
    let child = format!("{}.{}", fk.schema, fk.table);
    let parent = format!("{}.{}", fk.ref_schema, fk.ref_table);
    let cols = format::list(&fk.columns);
    let mut words = Words {
        title: t!("check.unindexed_fk.title", table = &fk.table, columns = &cols, parent_table = &fk.ref_table),
        ..Words::default()
    };
    let mut summary = vec![
        t!("check.unindexed_fk.summary.check", parent = &parent, child = &child, rows = format::count(k.rows)),
        t!("check.unindexed_fk.summary.joins", table = &fk.table, parent_table = &fk.ref_table),
    ];
    if let Some(rule @ ("CASCADE" | "SET NULL" | "SET DEFAULT")) = fk.delete_rule.as_deref() {
        summary.push(t!(
            "check.unindexed_fk.summary.cascade",
            rule = rule,
            parent = &parent,
            child = &child,
            action = if rule == "CASCADE" { "delete" } else { "update" }
        ));
    }
    if let Some((cold, hot_ratio)) = k.parent_cold {
        summary.extend(check_words.parent_cold_updates.map(|word| word(&parent, cold, hot_ratio, &child)));
    }
    if let Some((deletes, days)) = k.deletes {
        summary.push(t!(
            "check.unindexed_fk.summary.deletes",
            parent = &parent,
            how_many = k.period.how_many(deletes, days, key!("common.noun.row"), k.deletes_per_day),
            child = &child
        ));
    }
    if let Some(opt_in) = wording.opt_in {
        words.caveats.push(opt_in(1));
    }
    set_label(&mut words, t!("check.unindexed_fk.impact", rows = format::count(k.rows)));
    if let Some(impact) = &k.impact {
        words.impact_label = format::database_time_share(impact.share);
        words.impact_label_key = key!("support.impact.share").into();
        summary.push(t!("check.unindexed_fk.summary.share", share = format::percent(impact.share)));
    }
    if let Some(quiet) = &k.quiet_parent {
        summary.push(quiet_parent_sentence(quiet, k.period.say()));
    }
    words.summary = summary.join(" ");
    if let Some(parent_rows) = k.lookup_parent_rows {
        words.caveats.push(t!(
            "check.unindexed_fk.caveat.lookup_parent",
            parent = &parent,
            parent_rows = format::count(parent_rows),
            per_key = format::count(k.rows / parent_rows),
            child = &child
        ));
    }
    words.fix = Some(Fix {
        summary: t!("check.unindexed_fk.fix", n = fk.columns.len(), child = &child),
        sql: k.create_sql.clone().map(Into::into),
        cost: k.write_cost.as_ref().map(IndexWriteCost::for_new_index),
    });
    words.verify = fk_verify(
        &k.between_scans,
        fk,
        k.slowed.first().map(|query| query.id.as_str()),
        k.slowed.len(),
        &k.index_name,
        wording,
    );
    if let Some(i) = k.filtered_index {
        words.caveats.push(filtered_caveat(i, &parent));
    }
    words
}

pub fn fk_verify(
    between_scans: &BetweenScans,
    fk: &ForeignKey,
    first: Option<&str>,
    n: usize,
    name: &str,
    wording: ForeignKeyWords,
) -> Vec<String> {
    let child = format!("{}.{}", fk.schema, fk.table);
    let parent = format!("{}.{}", fk.ref_schema, fk.ref_table);
    let mut out = Vec::new();
    if let Some(first) = first {
        out.push(match wording.explain {
            Some(explain) => explain(n, first, &child, name),
            None => t!("check.unindexed_fk.verify.explain", n = n, query = first, child = &child, index = name),
        });
    }
    out.push(t!("check.unindexed_fk.verify.rescan", parent = &parent, child = &child));
    // What the statements behind the share show: their time a run, which on running totals only two scans show.
    if n > 0 {
        out.push(
            between_scans
                .verify(
                    &t!("check.unindexed_fk.verify.queries", n = n),
                    &t!("check.unindexed_fk.verify.cheaper", n = n),
                )
                .unwrap_or_else(|| t!("check.unindexed_fk.verify.workload", n = n)),
        );
    }
    out
}

/// A parent table that has deleted nothing (and maybe updated nothing) over a week of counters.
pub struct QuietParent<'s> {
    schema: &'s str,
    table: &'s str,
    /// It updated nothing either.
    unchanged: bool,
}

/// Whether a key's parent table has deleted nothing, when PostgreSQL or MySQL counted its deletes for at least a week
/// ([`watched_long_enough`]): the check that needs the index runs only when a parent row is deleted or its key changes,
/// so then the index is for joins, not for the check. `None` when it deleted rows, or nobody knows.
pub fn parent_quiet<'s>(
    parent: Option<(Option<f64>, Option<f64>)>,
    fk: &'s ForeignKey,
    watched_a_week: bool,
) -> Option<QuietParent<'s>> {
    let (deletes, updates) = parent?;
    if deletes != Some(0.0) || !watched_a_week {
        return None;
    }
    Some(QuietParent { schema: &fk.ref_schema, table: &fk.ref_table, unchanged: updates == Some(0.0) })
}

pub fn quiet_parent_sentence(quiet: &QuietParent<'_>, since: String) -> String {
    t!(
        "check.unindexed_fk.summary.quiet_parent",
        parent = format!("{}.{}", quiet.schema, quiet.table),
        since = since,
        unchanged = if quiet.unchanged { "yes" } else { "no" }
    )
}

/// A parent table so small (a lookup table) that each of its keys matches a large share of the child's rows: an index
/// on the key makes a parent delete cheap, but a read of one key's rows would still scan. Its rows.
fn lookup_parent_rows(parent: Option<&TableStat>) -> Option<f64> {
    let parent_rows = parent?.rows.filter(|r| *r >= 1.0)?;
    (parent_rows <= 1.0 / culprit_model::plan::INDEX_KEEPS_AT_MOST).then_some(parent_rows)
}

fn filtered_caveat(i: &IndexStat, parent: &str) -> String {
    t!(
        "check.unindexed_fk.caveat.filtered",
        index = &i.name,
        filter = i.filter.as_deref().unwrap_or_default(),
        parent = parent
    )
}

/// Many foreign keys unindexed, mostly on tables too small for a finding of their own.
pub struct UnindexedPattern<'s> {
    database: &'s str,
    scripts: Option<culprit_model::AdviceSql>,
    concurrently: bool,
    /// The keys the database checks, and those no index serves.
    total: usize,
    unindexed: usize,
    /// Those on tables under [`FK_OWN_FINDING_ROWS`] rows, with their rows, largest first.
    small: Vec<(&'s ForeignKey, f64)>,
    /// Those on larger tables (each a finding of its own), and on tables of unknown size.
    big: usize,
    unknown: usize,
    /// The filtered indexes that lead with a key but can't serve it.
    filtered: Vec<&'s IndexStat>,
}

/// One finding for the habit rather than the table: many foreign keys unindexed, mostly on tables too small for a
/// finding of their own. A schema helper or ORM that declares keys without indexes is the usual cause, and fixing it
/// there covers the keys still to come.
fn unindexed_fk_pattern<'s>(
    catalog: &AdmittedCatalog<'s>,
    unindexed: &[MissingLookup<'s>],
    total: usize,
    profile: &culprit_model::Profile,
) -> Option<UnindexedPattern<'s>> {
    let base = catalog.base;
    let small: Vec<_> = unindexed.iter().filter_map(MissingLookup::small_table).collect();
    if small.len() < 3 || (unindexed.len() as f64) < total as f64 * 0.25 {
        return None;
    }
    Some(UnindexedPattern {
        database: &base.fields().server.database,
        scripts: profile.dialect().advice_syntax().and_then(|syntax| {
            culprit_model::AdviceSql::join_batches(small.iter().filter_map(|(fk, _)| create_sql(catalog, fk)), syntax)
        }),
        concurrently: profile.online_index_ddl() == culprit_model::OnlineIndexDdlKind::Concurrently,
        total,
        unindexed: unindexed.len(),
        small,
        big: unindexed.iter().filter(|missing| missing.large_table().is_some()).count(),
        unknown: unindexed.iter().filter(|missing| missing.rows.is_none()).count(),
        filtered: unindexed.iter().filter_map(|missing| missing.filtered_index(base)).collect(),
    })
}

fn pattern_decision(p: &UnindexedPattern<'_>) -> IndexDecision {
    let mut decision = IndexDecision::new("schema", subject(SubjectKind::Database, p.database));
    decision.facts.index_advice = Some(IndexAdviceRole::Add);
    for (fk, _) in &p.small {
        decision.facts.catalog_refs.push(CatalogObjectRef::ForeignKey {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            name: fk.name.clone(),
        });
        decision
            .facts
            .catalog_refs
            .push(CatalogObjectRef::Table { schema: fk.schema.clone(), table: fk.table.clone() });
    }
    decision.confidence = Confidence::High;
    decision.evidence.impact.score =
        ScoreBasis::Explicit(severity_score(Severity::Low) + (p.small.len() as f64).log2().min(4.0));
    decision.metrics.push(IndexMetric::said(
        key!("check.unindexed_fk.metric.unindexed"),
        p.unindexed as f64,
        Unit::Count,
    ));
    decision.metrics.push(IndexMetric::said(
        key!("check.unindexed_fk.metric.foreign_keys"),
        p.total as f64,
        Unit::Count,
    ));
    if !p.filtered.is_empty() {
        decision.metrics.push(IndexMetric::said(
            key!("check.unindexed_fk.metric.filtered"),
            p.filtered.len() as f64,
            Unit::Count,
        ));
    }
    decision.facts.fix_kind = p.scripts.is_some().then_some(FixActionKind::CreateIndex);
    decision
}

fn word_pattern(p: &UnindexedPattern<'_>, wording: ForeignKeyWords) -> Words {
    let under = format::count(FK_OWN_FINDING_ROWS);
    let (total, unindexed) = (format::digits(p.total.to_string()), format::digits(p.unindexed.to_string()));
    let mut words = Words {
        title: if p.unindexed == p.total {
            t!("check.unindexed_fk.title.pattern_all", total = &total)
        } else {
            t!("check.unindexed_fk.title.pattern", unindexed = &unindexed, total = &total)
        },
        ..Words::default()
    };
    let names = first_few(
        4,
        p.small.iter().map(|(fk, rows)| {
            t!(
                "check.unindexed_fk.pattern.key",
                key = format!("{}({})", fk.table, fk.columns.join(", ")),
                rows = format::count(*rows)
            )
        }),
    );
    let elsewhere = [
        (p.big > 0).then(|| t!("check.unindexed_fk.pattern.big", n = p.big)),
        (p.unknown > 0).then(|| t!("check.unindexed_fk.pattern.unknown", n = p.unknown)),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let small = format::digits(p.small.len().to_string());
    let listed = if p.small.len() <= 4 { "all" } else { "largest" };
    let mut summary = vec![
        if elsewhere.is_empty() {
            t!(
                "check.unindexed_fk.summary.pattern_all_small",
                count = &small,
                under = &under,
                listed = listed,
                names = format::list(&names)
            )
        } else {
            t!(
                "check.unindexed_fk.summary.pattern_small",
                count = &small,
                under = &under,
                elsewhere = format::list(&elsewhere),
                listed = listed,
                names = format::list(&names)
            )
        },
        t!("check.unindexed_fk.summary.pattern_check"),
    ];
    match p.filtered.as_slice() {
        [] => {}
        [one] => summary.push(t!("check.unindexed_fk.summary.pattern_filtered_one", index = &one.name)),
        many => summary
            .push(t!("check.unindexed_fk.summary.pattern_filtered", count = format::digits(many.len().to_string()))),
    }
    summary.push(t!("check.unindexed_fk.summary.pattern_habit"));
    words.summary = summary.join(" ");
    set_label(&mut words, t!("check.unindexed_fk.impact.pattern", unindexed = &unindexed, total = &total));
    if let Some(opt_in) = wording.opt_in {
        words.caveats.push(opt_in(p.unindexed));
    }
    let mut fix = vec![t!("check.unindexed_fk.fix.pattern")];
    if p.concurrently
        && let Some(note) = wording.concurrent_create
    {
        fix.push(note());
    }
    words.fix = Some(Fix {
        summary: fix.join(" "),
        sql: p.scripts.clone().map(Into::into),
        cost: Some(t!("check.unindexed_fk.fix_cost.pattern")),
    });
    words.verify = vec![t!("check.unindexed_fk.verify.pattern")];
    words.caveats.push(t!("check.unindexed_fk.caveat.pattern_never_deleted"));
    words
}

/// A partial key is evidence for a caveat even if it is disabled. Neither
/// partial coverage nor a disabled lookup proves all matching children are served.
enum KeyAccess {
    Covered,
    Filtered,
    Unavailable,
}

impl SearchIndex<'_> {
    fn key_access(&self, key: &ForeignKey) -> KeyAccess {
        if !self.leads_foreign_key(key) {
            return KeyAccess::Unavailable;
        }
        if self.index.filter.as_deref().is_some_and(|filter| !only_excludes_null_keys(filter, &key.columns)) {
            return KeyAccess::Filtered;
        }
        if self.index.is_disabled { KeyAccess::Unavailable } else { KeyAccess::Covered }
    }

    pub fn serves_foreign_key(&self, key: &ForeignKey) -> bool {
        matches!(self.key_access(key), KeyAccess::Covered)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct MissingLookup<'a> {
    pub(crate) key: &'a ForeignKey,
    rows: Option<f64>,
    filtered: Option<usize>,
}

impl<'a> MissingLookup<'a> {
    fn filtered_index(&self, base: &'a SnapshotBase) -> Option<&'a IndexStat> {
        self.filtered.map(|position| &base.fields().indexes[position])
    }

    pub(crate) fn large_table(&self) -> Option<f64> {
        self.rows.filter(|rows| *rows >= FK_OWN_FINDING_ROWS)
    }

    pub(crate) fn small_table(&self) -> Option<(&'a ForeignKey, f64)> {
        self.rows.filter(|rows| *rows < FK_OWN_FINDING_ROWS).map(|rows| (self.key, rows))
    }

    fn prefix_of(&self, other: &Self) -> bool {
        let (key, other) = (self.key, other.key);
        key.schema.eq_ignore_ascii_case(&other.schema)
            && key.table.eq_ignore_ascii_case(&other.table)
            && key.columns.len() <= other.columns.len()
            && key.columns.iter().zip(&other.columns).all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
}

impl CatalogReview<'_> {
    fn missing_lookup<'a>(&self, key: &'a ForeignKey) -> Option<MissingLookup<'a>> {
        let mut filtered = None;
        for (position, index) in self.rows.iter().enumerate() {
            match index.key_access(key) {
                KeyAccess::Covered => return None,
                KeyAccess::Filtered => {
                    filtered.get_or_insert(position);
                }
                KeyAccess::Unavailable => {}
            }
        }
        Some(MissingLookup { key, rows: None, filtered })
    }

    /// Judge absence only on a complete table catalog. Omit partitions and
    /// keep the first equivalent key unless a longer key covers its prefix.
    pub(crate) fn unindexed_keys<'a>(
        &self,
        keys: impl Iterator<Item = &'a ForeignKey>,
        catalog_for_key: impl Fn(&ForeignKey) -> bool,
        table: impl Fn(&ForeignKey) -> Option<(bool, Option<f64>)>,
    ) -> Vec<MissingLookup<'a>> {
        let candidates: Vec<_> = keys
            .filter_map(|key| {
                let mut missing = self.missing_lookup(key)?;
                if !catalog_for_key(key) {
                    return None;
                }
                if let Some((partition, rows)) = table(key) {
                    if partition {
                        return None;
                    }
                    missing.rows = rows;
                }
                Some(missing)
            })
            .collect();
        let mut out: Vec<MissingLookup> = Vec::new();
        for candidate in &candidates {
            let longer = candidates
                .iter()
                .any(|other| other.key.columns.len() > candidate.key.columns.len() && candidate.prefix_of(other));
            if !longer && !out.iter().any(|other| candidate.prefix_of(other)) {
                out.push(*candidate);
            }
        }
        out.sort_by(|a, b| {
            b.rows.unwrap_or(-1.0).total_cmp(&a.rows.unwrap_or(-1.0)).then_with(|| {
                (&a.key.schema, &a.key.table, &a.key.name).cmp(&(&b.key.schema, &b.key.table, &b.key.name))
            })
        });
        out
    }
}

pub fn generated_index_name(key: &ForeignKey, profile: &culprit_model::Profile) -> String {
    let name = culprit_check_kit::index_findings::index_name(&key.table, &key.columns);
    if profile.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() }
}

pub fn unindexed_fk_finding_id(key: &ForeignKey) -> Option<culprit_model::FindingId> {
    let table = format!("{}.{}", key.schema, key.table);
    culprit_model::FindingId::new(&DECLARATION.id, &culprit_check_kit::index_columns_subject_key(&table, &key.columns))
        .ok()
}

/// `([customer_id] IS NOT NULL)`, `(a IS NOT NULL AND b IS NOT NULL)`: a filter whose every condition is one of the key
/// columns being NOT NULL.
fn only_excludes_null_keys(filter: &str, columns: &[String]) -> bool {
    let plain: String = filter
        .chars()
        .filter(|c| !matches!(c, '[' | ']' | '"' | '`' | '(' | ')'))
        .collect::<String>()
        .to_ascii_lowercase();
    let words: Vec<&str> = plain.split_whitespace().collect();
    words.split(|w| *w == "and").all(|condition| match condition {
        [column, "is", "not", "null"] => {
            let name = column.rsplit('.').next().unwrap_or(column);
            columns.iter().any(|c| c.eq_ignore_ascii_case(name))
        }
        _ => false,
    })
}

impl CatalogReview<'_> {
    /// Bind the native or portable statement directly. No external position
    /// can select a different row when advice and checks share this evidence.
    pub fn key_reads<'a, 't, P: RefinePlan, C, V, W>(
        &self,
        key: &ForeignKey,
        database: &str,
        relations: impl Iterator<Item = (&'t str, &'t str)>,
        statements: &'a [QueryStat<P, C, V, W>],
        plans: CheckPlans<'_>,
    ) -> Vec<KeyRead<'a, QueryStat<P, C, V, W>>> {
        let target = TableTarget::from_catalog(database, &key.schema, &key.table, relations);
        let indexes = self.rows.iter().map(|row| row.index).filter(|index| {
            index.schema.eq_ignore_ascii_case(&key.schema) && index.table.eq_ignore_ascii_case(&key.table)
        });
        let mut by_name = std::collections::HashMap::new();
        for index in indexes {
            let non_unique = !index.is_unique && !index.is_primary_key;
            by_name
                .entry(index.name.to_ascii_lowercase())
                .and_modify(|eligible| *eligible = false)
                .or_insert(non_unique);
        }
        statements
            .iter()
            .filter_map(|query| {
                let text = &query.text;
                let plan = match &query.plan {
                    Some(plan) => Some(plan.admitted_input(Some(plans))?),
                    None => None,
                };
                let grammar = match plan {
                    Some(input) if !input.policy().is_monitoring_text(text) => input.policy().grammar(),
                    None if !self.profile.is_monitoring_text(text) => self.profile.grammar(),
                    _ => return None,
                };
                if !culprit_check_kit::index_findings::uses_foreign_key_in(grammar, text, key) {
                    return None;
                }
                let misses_index = match plan {
                    Some(input) => reads_whole(&target, text, input, &key.columns, |name| {
                        by_name.get(&name.to_ascii_lowercase()) == Some(&true)
                    })?,
                    None if target.mentioned_in(text, grammar) => false,
                    None => return None,
                };
                Some(KeyRead { query, plan_reads_child: plan.is_some(), misses_index })
            })
            .collect()
    }
}

/// A plan must show a selective full read, a seek past this key on a nonunique
/// index when local filters are omitted, or an automatic index on this key.
/// `false` for a read that may not need one: another index serves it, or nobody knows how much of the table it kept.
fn reads_whole(
    target: &culprit_check_kit::statement_handle::TableTarget,
    query_text: &str,
    input: culprit_plans::insights::PlanInput<'_>,
    columns: &[String],
    is_non_unique_index: impl Fn(&str) -> bool,
) -> Option<bool> {
    let plan = input.wire();
    let names = |text: &str, valued: bool| {
        let text = text.to_ascii_lowercase();
        columns.iter().any(|c| {
            let c = c.to_ascii_lowercase();
            text.match_indices(&c).any(|(at, _)| {
                let word = |ch: Option<char>| ch.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
                let rest = &text[at + c.len()..];
                if word(text[..at].chars().last()) || word(rest.chars().next()) {
                    return false;
                }
                !valued || {
                    let rest = rest.trim_start_matches(['"', '`', ']']).trim_start();
                    rest.strip_prefix('=').is_some_and(|v| {
                        v.trim_start()
                            .starts_with(|ch: char| matches!(ch, '?' | '$' | '\'' | ':' | '@') || ch.is_ascii_digit())
                    }) || rest.starts_with("in (")
                }
            })
        })
    };
    let omits_filter_predicates = input.policy().plan_omits_filter_predicates();
    let scans_by_key = |n: &culprit_model::plan::PlanNode| {
        let names_key = if omits_filter_predicates {
            names(query_text, true)
        } else {
            [n.predicate.as_deref(), n.seek_predicate.as_deref()].into_iter().flatten().any(|f| names(f, false))
        };
        let kept = n.kept_share();
        let is_worth_it = kept.is_none_or(|kept| kept <= culprit_model::plan::INDEX_KEEPS_AT_MOST);
        // SQLite's plans never say how many rows a read keeps. That it reads the whole table by the key is all they show.
        let is_shown = kept.is_some() || n.facts().estimated_rows_unavailable;
        (n.kind == culprit_model::plan::NodeKind::Scan && names_key && is_worth_it).then_some(is_shown)
    };
    let searches_past_key = |n: &culprit_model::plan::PlanNode| {
        omits_filter_predicates
            && n.kind == culprit_model::plan::NodeKind::Seek
            && n.names.index.as_ref().is_some_and(|name| is_non_unique_index(name.as_str()))
            && !n.seek_predicate.as_deref().is_some_and(|s| names(s, false))
            && names(query_text, true)
    };
    let grammar = input.policy().grammar();
    let reads = plan.nodes().into_iter().filter_map(|n| {
        if !n.names.relation.as_ref().is_some_and(|name| target.matches_relation_for_grammar(name, grammar)) {
            return None;
        }
        if n.facts().automatic_index.is_some() {
            let (_, keys) = n.automatic_index_target()?;
            let is_on_key =
                keys.len() >= columns.len() && keys.iter().zip(columns).all(|(k, c)| k.eq_ignore_ascii_case(c));
            return is_on_key.then_some(true);
        }
        scans_by_key(n).or_else(|| searches_past_key(n).then_some(false))
    });
    reads.max()
}

#[cfg(test)]
mod tests;
