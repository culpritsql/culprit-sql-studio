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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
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
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({})
    }
}

impl SnapshotRead for Sequences {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Catalog(Kind::Sequences);
    const RECIPES: &'static [Source] = &[Source::Catalog(Kind::Sequences)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}
