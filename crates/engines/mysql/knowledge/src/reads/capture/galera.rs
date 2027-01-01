//! What a MariaDB server says about itself as a node of a cluster.
use crate::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    galera::{CONTEXT_SQL, GaleraRead, MARIADB_GALERA_SOURCE},
    instance::{PLATFORM_SQL, process_started_sql},
    own_scans::ServerAnalysis,
    read_request::A_SERVER,
    reads::{
        Approval, Captures, CapturesOf, DeclaredRecipe, FillsDataset, Flavor, OnStandby, OwnRead, ReadId, Recipe,
        Records, Repeats,
        capture::{instance::InstanceQuery, profile::Approved, recipes::rights::OPEN},
        native::{self, galera, instance::Platform},
        session::QueryRead,
    },
};
use culprit_model::{
    ErrorCode, ObservationBounds, Result, SharedResourceIdentity, SourceFailure, StateSourceCoverage,
    coverage::{SourcePart, WhyPartial},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, RecipePurpose, RetainedPointFamily, recipes::RecipeSubject, saved_scan::ScanUse,
};

pub struct Galera;

impl DeclaredRecipe for Galera {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mariadb.galera"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        // A node that has lost its cluster stops everybody's work at once.
        repeats: Repeats::EverySeconds(60),
        approval: Approval::Measured(Approved::MARIADB),
        on_standby: OnStandby::Answers,
        rights: OPEN,
        limit: bounded_budget,
        statements: |_| {
            let started = process_started_sql(Flavor::Mariadb);
            Ok(vec![PLATFORM_SQL.into(), CONTEXT_SQL.into(), started, GaleraRead::Selected.query()])
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![crate::reads::Recording::on("11.8.9-MariaDB")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "component_status": "Primary", "certification_failures": "459" })
    }
}

impl OwnRead for Galera {
    const SUBJECTS: &'static [RecipeSubject] = A_SERVER;
    const SOURCES: &'static [&'static str] = &[MARIADB_GALERA_SOURCE];
}

impl FillsDataset for Galera {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        name: MARIADB_GALERA_SOURCE,
        records: Records::WhatItFound,
        history: Some(RetainedPointFamily::ReplicationGroup),
    };
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Read(ServerAnalysis::Node);
}

// Existing seven setup statements + three native three-query contexts + one fixed SHOW status query.
pub fn budget() -> CollectionBudget {
    CollectionBudget {
        max_queries: 17,
        max_snapshot_rows: 1,
        page_rows: 1,
        page_bytes: 32 * 1024,
        total_bytes: 32 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::default()
    }
}

fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}

impl InstanceQuery for Galera {
    type Context = (galera::Context, String);

    fn is_offered(platform: &Platform) -> bool {
        galera::supported(platform.flavor, &platform.version)
    }

    fn row_limit(budget: &CollectionBudget) -> usize {
        budget.max_snapshot_rows as usize
    }

    async fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        _limit: usize,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let context = galera::context(reader).await?;
        if *expected != context.instance.resource {
            return Err(CollectionStop::SourceChanged.error());
        }
        let status = if context.metadata.enabled == Some(true) {
            Some(match galera::capture_status(reader).await {
                Ok(status) => Ok(status),
                Err(error) if error.code == ErrorCode::PermissionDenied && error.detail.is_none() => Err(error),
                Err(error) => return Err(error),
            })
        } else {
            None
        };
        let after = galera::context(reader).await?;
        let from = context.metadata.observed_at.clone();
        let until = after.metadata.observed_at.clone();
        if !context.same_source(&after) || ObservationBounds::new(&from, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let (point, coverage) = match status {
            None => (
                None,
                match context.metadata.enabled {
                    Some(false) => StateSourceCoverage::not_applicable(MARIADB_GALERA_SOURCE.into()),
                    _ => unavailable(ErrorCode::Unsupported),
                },
            ),
            Some(Err(error)) if error.code == ErrorCode::PermissionDenied && error.detail.is_none() => {
                (None, unavailable(SourceFailure::of(&error, OPEN)))
            }
            Some(Err(error)) => return Err(error),
            Some(Ok(status)) if status.is_empty() => (None, unavailable(ErrorCode::Unsupported)),
            Some(Ok(status)) => {
                let point = status.point(&from, &until, context.node_name.clone())?;
                (
                    Some(Box::new(point)),
                    StateSourceCoverage::collected(MARIADB_GALERA_SOURCE.into(), 1)
                        .with_part((!status.complete()).then_some(SourcePart::Because(WhyPartial::LeftOut))),
                )
            }
        };
        let owner = InstanceCapture {
            member: context.instance.resource.clone(),
            process_epoch: native::local_context::process_epoch(context.instance.started_second),
            observed_from: from,
            observed_until: until.clone(),
        };
        let metadata = context.metadata.clone();

        Ok((FrozenCapture::Galera { owner, metadata, point, coverage }, (context, until)))
    }
    async fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> Result<bool> {
        let (before, until) = before;

        let after = galera::context(reader).await?;
        Ok(before.same_source(&after) && ObservationBounds::new(until, &after.metadata.observed_at).is_some())
    }
}
fn unavailable(failure: impl Into<SourceFailure>) -> StateSourceCoverage {
    StateSourceCoverage::unavailable(MARIADB_GALERA_SOURCE.into(), failure, None)
}
