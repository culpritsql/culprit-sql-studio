//! What a server counts about itself, who has an old transaction open, and what a replica says about its channels.
use super::{Recipe as Source, ordinary_budget, statements::statements};
use crate::{
    own_scans::ServerAnalysis,
    paged_capture::MysqlSnapshotKind,
    reads::{
        Approval, DeclaredRecipe, OnStandby, ReadId, Recipe, Repeats, SnapshotRead,
        capture::{
            profile::Approved,
            recipes::{
                NOT_MEASURED,
                rights::{COUNTERS, PROCESS, REPLICATION},
            },
        },
        native::operational::Kind,
    },
};
use culprit_protocol::{CollectionBudget, RecipePurpose, saved_scan::ScanUse};

pub struct Operational;

impl DeclaredRecipe for Operational {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.operational"),
        version: 7,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: COUNTERS,
        limit: ordinary_budget,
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

impl SnapshotRead for Operational {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Operational;
    const RECIPES: &'static [Source] = &[
        Source::Operational(Kind::Status),
        Source::Operational(Kind::Clients),
        Source::Operational(Kind::InnoDb),
        Source::Operational(Kind::ReadViews),
        Source::Operational(Kind::Waits),
        Source::Operational(Kind::Files),
        Source::Operational(Kind::Tables),
    ];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Read(ServerAnalysis::Counters);
}

pub struct Cleanup;

impl DeclaredRecipe for Cleanup {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.cleanup"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        rights: PROCESS,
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

impl SnapshotRead for Cleanup {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Cleanup;
    const RECIPES: &'static [Source] = &[Source::Operational(Kind::Transactions)];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Read(ServerAnalysis::OldestTransaction);
}

pub struct Replication;

impl DeclaredRecipe for Replication {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.replication"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: REPLICATION,
        limit: ordinary_budget,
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

impl SnapshotRead for Replication {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Replication;
    const RECIPES: &'static [Source] = &[Source::Replication];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Read(ServerAnalysis::Channel);
}
