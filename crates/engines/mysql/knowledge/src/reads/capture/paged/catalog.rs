//! The schema of a database. Only the tables, the indexes and the counters of sequences are read without a question.
use super::{Recipe as Source, catalog_budget, sequences_budget, statements::statements};
use crate::{
    own_scans::ServerAnalysis,
    paged_capture::MysqlSnapshotKind,
    reads::{
        Approval, DeclaredRecipe, OnStandby, ReadId, Recipe, Repeats, SnapshotRead,
        capture::{
            profile::Approved,
            recipes::{
                ONLY_A_SCAN,
                rights::{FOREIGN_KEYS, ROUTINES, TABLES, TRIGGERS},
            },
        },
        native::catalog::Kind,
    },
};
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_protocol::{CollectionBudget, RecipePurpose, saved_scan::ScanUse};

pub struct Tables;

impl DeclaredRecipe for Tables {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.tables"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: TABLES,
        limit: catalog_budget,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let table = |name: &str, rows: u64, has_pk: &str| {
            [
                ("name", name.into()),
                ("row_estimate", rows.into()),
                ("data_bytes", 1_589_248u64.into()),
                ("index_bytes", 0u64.into()),
                ("engine", "InnoDB".into()),
                ("table_type", "BASE TABLE".into()),
                ("has_pk", has_pk.into()),
            ]
        };
        let names = ["customers", "orders"].map(|name| [("name", name.into())]);
        crate::reads::Recording::of_both(|server| {
            server
                .says(" AS has_pk", [table("customers", 4_711, "1"), table("orders", 0, "0")])
                .says(crate::catalog::TABLE_NAMES, names.clone())
        })
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "table", "properties": { "name": "customers", "has_pk": "1" } })
    }
}

impl SnapshotRead for Tables {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Tables);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Tables)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct Indexes;

impl DeclaredRecipe for Indexes {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.indexes"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: TABLES,
        limit: catalog_budget,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let column = |index: &str, seq: &str, name: &str, estimate: u64| {
            [
                ("table_name", "orders".into()),
                ("index_name", index.into()),
                ("non_unique", if index == "PRIMARY" { "0" } else { "1" }.into()),
                ("seq", seq.into()),
                ("column_name", name.into()),
                ("collation", "A".into()),
                ("sub_part", crate::reads::session::Value::Null),
                ("index_type", "BTREE".into()),
                ("visible", "YES".into()),
                ("cardinality", estimate.into()),
            ]
        };
        let columns = [
            column("PRIMARY", "1", "id", 4_711),
            column("by_customer", "1", "customer", 811),
            column("by_customer", "2", "created", 4_699),
        ];
        crate::reads::Recording::of_both(|server| {
            server
                .says(" AS index_name", columns.clone())
                .says(crate::catalog::TABLE_NAMES, [[("name", "orders".into())]])
        })
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "index", "properties": { "table_name": "orders", "index_name": "by_customer" } })
    }
}

impl SnapshotRead for Indexes {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Indexes);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Indexes)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct Columns;

impl DeclaredRecipe for Columns {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.columns"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(ONLY_A_SCAN),
        on_standby: OnStandby::Answers,
        rights: TABLES,
        limit: CollectionBudget::clone,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let column = |name: &str, ordinal: &str, data_type: &str, extra: &str| {
            [
                ("table_name", "orders".into()),
                ("name", name.into()),
                ("data_type", data_type.into()),
                ("nullable", "NO".into()),
                ("default_value", crate::reads::session::Value::Null),
                ("extra", extra.into()),
                ("ordinal", ordinal.into()),
                ("collation_name", crate::reads::session::Value::Null),
            ]
        };
        let columns = [column("id", "1", "bigint unsigned", "auto_increment"), column("customer", "2", "bigint", "")];
        crate::reads::Recording::of_both(|server| server.says(" AS collation_name", columns.clone()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "column", "properties": { "name": "customer", "ordinal": "2", "data_type": "bigint" } })
    }
}

impl SnapshotRead for Columns {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Columns);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Columns)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct ForeignKeys;

impl DeclaredRecipe for ForeignKeys {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.foreign-keys"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(ONLY_A_SCAN),
        on_standby: OnStandby::Answers,
        rights: FOREIGN_KEYS,
        limit: CollectionBudget::clone,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let column = |ordinal: &str, name: &str, parent: &str| {
            [
                ("name", "of_a_customer".into()),
                ("table_name", "orders".into()),
                ("column_name", name.into()),
                ("ref_schema", "shop".into()),
                ("ref_table", "customers".into()),
                ("ref_column", parent.into()),
                ("delete_rule", "CASCADE".into()),
                ("update_rule", "RESTRICT".into()),
                ("ordinal", ordinal.into()),
            ]
        };
        let columns = [column("1", "country", "country"), column("2", "customer", "id")];
        crate::reads::Recording::of_both(|server| server.says(" AS ref_column", columns.clone()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "object_type": "foreign-key-column",
            "properties": { "column_name": "customer", "ref_table": "customers", "delete_rule": "CASCADE" }
        })
    }
}

impl SnapshotRead for ForeignKeys {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::ForeignKeys);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::ForeignKeys)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct CheckConstraints;

impl DeclaredRecipe for CheckConstraints {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.check-constraints"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(ONLY_A_SCAN),
        on_standby: OnStandby::Answers,
        rights: TABLES,
        limit: CollectionBudget::clone,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let constraint = |name: &str| [("table_name", "orders".into()), ("name", name.into())];
        let constraints = ["has_a_total", "has_items"].map(constraint);
        crate::reads::Recording::of_both(|server| {
            let view =
                if server.server.version.contains("MariaDB") { "CHECK_CONSTRAINTS" } else { "TABLE_CONSTRAINTS" };
            server.says(view, constraints.clone())
        })
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "check-constraint", "properties": { "table_name": "orders", "name": "has_a_total" } })
    }
}

impl SnapshotRead for CheckConstraints {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Checks);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Checks)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct Objects;

impl DeclaredRecipe for Objects {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.objects"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(ONLY_A_SCAN),
        on_standby: OnStandby::Answers,
        rights: ROUTINES,
        limit: CollectionBudget::clone,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let routine = |name: &str, kind: &str, data_type: &str| {
            [
                ("name", name.into()),
                ("routine_type", kind.into()),
                ("data_type", data_type.into()),
                ("security_type", "DEFINER".into()),
                ("is_deterministic", "NO".into()),
                ("sql_data_access", "READS SQL DATA".into()),
            ]
        };
        let routines = [routine("close_month", "PROCEDURE", ""), routine("total_of", "FUNCTION", "decimal")];
        crate::reads::Recording::of_both(|server| server.says("information_schema.ROUTINES", routines.clone()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "routine", "properties": { "name": "total_of", "data_type": "decimal" } })
    }
}

impl SnapshotRead for Objects {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Objects);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Objects)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);
}

pub struct Triggers;

impl DeclaredRecipe for Triggers {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.triggers"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(ONLY_A_SCAN),
        on_standby: OnStandby::Answers,
        rights: TRIGGERS,
        limit: CollectionBudget::clone,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let trigger = |name: &str, event: &str| {
            [
                ("name", name.into()),
                ("table_name", "orders".into()),
                ("event", event.into()),
                ("timing", "AFTER".into()),
                ("action_order", "1".into()),
            ]
        };
        let triggers = [trigger("counts_orders", "INSERT"), trigger("forgets_orders", "DELETE")];
        crate::reads::Recording::of_both(|server| server.says("information_schema.TRIGGERS", triggers.clone()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "trigger", "properties": { "name": "forgets_orders", "event": "DELETE" } })
    }
}

impl SnapshotRead for Triggers {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Triggers);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Triggers)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct Partitions;

impl DeclaredRecipe for Partitions {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.partitions"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(ONLY_A_SCAN),
        on_standby: OnStandby::Answers,
        rights: TABLES,
        limit: CollectionBudget::clone,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let partition = |name: &str, ordinal: &str, rows: u64| {
            [
                ("table_name", "orders".into()),
                ("name", name.into()),
                ("subpartition_name", crate::reads::session::Value::Null),
                ("method", "RANGE".into()),
                ("subpartition_method", crate::reads::session::Value::Null),
                ("ordinal", ordinal.into()),
                ("row_estimate", rows.into()),
                ("data_bytes", 1_589_248u64.into()),
                ("index_bytes", 16_384u64.into()),
            ]
        };
        let partitions = [partition("of_2025", "1", 4_711), partition("of_2026", "2", 811)];
        crate::reads::Recording::of_both(|server| server.says(" AS subpartition_method", partitions.clone()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "partition", "properties": { "name": "of_2026", "method": "RANGE", "ordinal": "2" } })
    }
}

impl SnapshotRead for Partitions {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Partitions);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Partitions)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct Statistics;

impl DeclaredRecipe for Statistics {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.statistics"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(ONLY_A_SCAN),
        on_standby: OnStandby::Answers,
        rights: TABLES,
        limit: CollectionBudget::clone,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let column = |table: &str, estimate: u64| {
            [
                ("table_name", table.into()),
                ("index_name", "PRIMARY".into()),
                ("non_unique", "0".into()),
                ("seq", "1".into()),
                ("column_name", "id".into()),
                ("collation", "A".into()),
                ("sub_part", crate::reads::session::Value::Null),
                ("index_type", "BTREE".into()),
                ("visible", "YES".into()),
                ("cardinality", estimate.into()),
            ]
        };
        let histogram = [
            ("schema_name", "shop".into()),
            ("table_name", "orders".into()),
            ("column_name", "state".into()),
            ("kind", "equi-height".into()),
            ("buckets", 100u64.into()),
        ];
        crate::reads::Recording::of_both(|server| {
            server
                .says(" AS index_name", [column("customers", 811), column("orders", 4_699)])
                .says(" AS buckets", [histogram.clone()])
        })
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "column-histogram", "properties": { "column_name": "state", "kind": "equi-height" } })
    }
}

impl SnapshotRead for Statistics {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Statistics);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Statistics), Source::Catalog(Kind::Histograms)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct Sequences;

impl DeclaredRecipe for Sequences {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.sequences"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: TABLES,
        limit: sequences_budget,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let column = |name: &str, table: &str, next: &str| {
            [
                ("name", name.into()),
                ("table_name", table.into()),
                ("next_value", next.into()),
                ("column_type", "int unsigned".into()),
                ("step", "1".into()),
                ("unopened", crate::reads::session::Value::Null),
            ]
        };
        let columns = [
            column("shop.customers.id", "shop.customers", "4711"),
            column("shop.orders.id", "shop.orders", "4294967200"),
        ];
        let names = ["customers", "orders"].map(|name| [("name", name.into())]);
        crate::reads::Recording::of_both(|server| {
            server.says(" AS next_value", columns.clone()).says(crate::catalog::TABLE_NAMES, names.clone())
        })
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "catalog": { "object_type": "auto-increment", "properties": { "name": "shop.orders.id" } },
            "counters": { "counters": [{ "native_name": "next_value", "value": { "value": "4294967200" } }] }
        })
    }
}

impl SnapshotRead for Sequences {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Sequences);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Sequences)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}
