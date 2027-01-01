//! The statements that ran on a database: their counters at each poll, and the text of each one that somebody asks for.
use super::{Recipe as Source, ordinary_budget, statements::statements};
use crate::{
    own_scans::ServerAnalysis,
    paged_capture::MysqlSnapshotKind,
    reads::{
        Approval, DeclaredRecipe, OnStandby, ReadId, Recipe, Repeats, SnapshotRead,
        capture::{
            profile::Approved,
            recipes::{NOT_MEASURED, rights::INSTRUMENTS},
        },
    },
};
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_protocol::{CollectionBudget, RecipePurpose, saved_scan::ScanUse};

pub struct StatementCounters;

impl DeclaredRecipe for StatementCounters {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.statement-counters"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: ordinary_budget,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "key": { "kind": "errors" }, "total": { "kind": "integer", "value": "969" } })
    }
}

impl SnapshotRead for StatementCounters {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::StatementCounters;
    const RECIPES: &'static [Source] = &[Source::Statements];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

pub struct StatementDefinitions;

impl DeclaredRecipe for StatementDefinitions {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.statement-definitions"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: CollectionBudget::clone,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![crate::reads::Recording::on("8.4.6"), crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "fact": { "kind": "statement", "data": { "identity": { "query_id": "0123456789abcdef0123456789abcdef" } } }
        })
    }
}

impl SnapshotRead for StatementDefinitions {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::StatementDefinitions;
    const RECIPES: &'static [Source] = &[Source::Definitions];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);
}
