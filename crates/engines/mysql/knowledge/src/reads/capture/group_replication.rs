//! What a MySQL server says about its replication group and about itself as a member.
use crate::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    group_replication::{
        CONTEXT_SQL, MYSQL_GROUP_MAX_MEMBERS, MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE,
        MYSQL_GROUP_STATISTICS_SOURCE,
    },
    instance::{PLATFORM_SQL, process_started_sql},
    operations::{GROUP_LAYOUT, GroupKind, GroupLayout},
    own_scans::ServerAnalysis,
    read_request::A_SERVER,
    reads::{
        Approval, Captures, CapturesOf, DeclaredRecipe, FillsDataset, Flavor, OnStandby, OwnRead, ReadId, Recipe,
        Records, Repeats,
        capture::{instance::InstanceQuery, profile::Approved, recipes::rights::INSTRUMENTS},
        native::{self, group_replication as group, instance::Platform},
        session::QueryRead,
    },
};
use culprit_model::{ObservationBounds, Result, SharedResourceIdentity};
use culprit_protocol::{
    CollectionBudget, CollectionStop, RecipePurpose, RetainedPointFamily, recipes::RecipeSubject, saved_scan::ScanUse,
};

pub struct GroupReplication;

impl DeclaredRecipe for GroupReplication {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.group-replication"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::EverySeconds(300),
        approval: Approval::Measured(Approved::MYSQL),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: bounded_budget,
        statements: |_| {
            let started = process_started_sql(Flavor::Mysql);
            let mut statements = vec![PLATFORM_SQL.into(), CONTEXT_SQL.into(), started, GROUP_LAYOUT.into()];
            let layout = GroupLayout::from_columns(GroupLayout::known())?;
            statements.extend(GroupKind::ALL.map(|kind| layout.query(kind)));
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![crate::reads::Recording::on("8.4.6")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "view_id": "view-1", "local_rollback": "459" })
    }
}

impl OwnRead for GroupReplication {
    const SUBJECTS: &'static [RecipeSubject] = A_SERVER;
    const SOURCES: &'static [&'static str] = &[MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE];
}

impl FillsDataset for GroupReplication {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        name: MYSQL_GROUP_REPLICATION_SOURCE,
        records: Records::WhatItFound,
        history: Some(RetainedPointFamily::ReplicationGroup),
    };
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Read(ServerAnalysis::Group);
}

pub fn budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 23,
        max_snapshot_rows: 256,
        page_rows: 64,
        page_bytes: 256 * 1024,
        total_bytes: 1024 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::default()
    }
}

fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}

impl InstanceQuery for GroupReplication {
    type Context = (group::Context, String);

    fn is_offered(platform: &Platform) -> bool {
        group::supported(platform.flavor, &platform.version)
    }

    fn row_limit(budget: &CollectionBudget) -> usize {
        MYSQL_GROUP_MAX_MEMBERS.min(budget.max_snapshot_rows as usize / 2)
    }

    async fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        limit: usize,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let (context, from) = group::context(reader).await?;
        if *expected != context.instance.resource {
            return Err(CollectionStop::SourceChanged.error());
        }
        let observed = group::read(reader, &context, limit).await?;
        // One statement said both which server this is and that it has no group. Nothing could have changed in between.
        let until = if context.metadata.names_a_group() {
            let (after, until) = group::context(reader).await?;
            if !context.same_source(&after) {
                return Err(CollectionStop::SourceChanged.error());
            }
            until
        } else {
            from.clone()
        };
        let owner = InstanceCapture {
            member: context.instance.resource.clone(),
            process_epoch: native::local_context::process_epoch(context.instance.started_second),
            observed_from: from,
            observed_until: until.clone(),
        };
        let metadata = context.metadata.clone();

        Ok((
            FrozenCapture::GroupReplication { owner, metadata, points: observed.rows, coverage: observed.coverage },
            (context, until),
        ))
    }
    async fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> Result<bool> {
        let (before, until) = before;
        if !before.metadata.names_a_group() {
            return Ok(true);
        }
        let (after, at) = group::context(reader).await?;
        Ok(before.same_source(&after) && ObservationBounds::new(until, &at).is_some())
    }
}
