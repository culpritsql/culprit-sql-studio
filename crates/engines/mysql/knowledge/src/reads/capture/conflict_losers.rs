//! A member that had to give up changes is asked which accounts they were of.
use crate::{
    conflict_losers::{CONFLICT_LOSERS_SOURCE, ConflictLoser, ConflictRequest, ConflictTrace, MAX_LOSERS},
    frozen_capture::{FrozenCapture, InstanceCapture},
    invalid,
    own_scans::ServerAnalysis,
    read_request::A_SERVER,
    reads::{
        Approval, Captures, CapturesOf, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, Recipe, Records,
        Repeats,
        capture::{
            database::DatabaseQuery,
            profile::{Approved, CaptureHost},
            recipes::rights::INSTRUMENTS,
            resources::unsupported,
        },
        native::{self, instance, local_context},
        session::{QUERIES_WITH_VALUES, QueryRead, SESSION_SETUP_QUERIES, Value},
    },
};
use culprit_model::{
    Result, SharedResourceIdentity, StateSourceCoverage, catalog_key,
    coverage::SourcePart,
    derived_diagnosis::EvidenceUse,
    error::{SourceRefusal, SwitchOn},
};
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

/// One member, and the time in which it had to give up changes.
pub struct ConflictLosersRead {
    pub server: SharedResourceIdentity,
    pub asked: ConflictRequest,
}

impl DeclaredRecipe for ConflictLosersRead {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.conflict-losers"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: |requested| {
            requested.intersection(&CollectionBudget {
                max_queries: QUERIES,
                max_snapshot_rows: MAX_LOSERS as u32,
                page_rows: 1,
                page_bytes: 64 * 1024,
                total_bytes: 256 * 1024,
                // The server goes over all its sessions for each login, so many logins need long.
                statement_timeout_ms: 500,
                total_timeout_ms: 5_000,
                ..CollectionBudget::ordinary_read()
            })
        },
        statements: |server| {
            let mut statements = server.identity();
            statements.push(ConflictTrace::of(server.flavor).query().into());
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![
            crate::reads::Recording::in_trouble("8.4.6", "ReplicationMemberChange"),
            crate::reads::Recording::in_trouble("11.8.9-MariaDB", "ReplicationMemberChange"),
        ]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "losers": [{ "login": "import", "host": "10.0.0.7" }] })
    }
}

impl OwnRead for ConflictLosersRead {
    const SUBJECTS: &'static [RecipeSubject] = A_SERVER;
    const SOURCES: &'static [&'static str] = &[CONFLICT_LOSERS_SOURCE];
}

impl FillsDataset for ConflictLosersRead {
    const CAPTURES: Captures<Self> =
        Captures { of: CapturesOf::THIS, name: CONFLICT_LOSERS_SOURCE, records: Records::ItsIncident, history: None };
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

/// Which server answers, which member it is and when it started. That is read before, after and at the end.
const IDENTITY_QUERIES: u32 = 3;
const QUERIES: u32 = SESSION_SETUP_QUERIES + 3 * IDENTITY_QUERIES + QUERIES_WITH_VALUES;

fn no_errors() -> SourceRefusal {
    let words = catalog_key!("provider.mysql.switched_off.login_errors");
    SourceRefusal::switched_off_until("performance_schema", SwitchOn::new(words, None, "performance_schema=ON"))
}

impl ConflictLosersRead {
    async fn identify(&self, reader: &mut impl QueryRead) -> Result<(instance::Identity, String)> {
        let platform = instance::platform(reader).await?;
        if !platform.performance_schema {
            return Err(no_errors().into_error());
        }
        let member = instance::configuration_query(platform.flavor, &platform.version).ok_or_else(unsupported)?;
        let member = native::one(reader, member, vec![]).await?;
        let found = platform.identify(reader, &member).await?;
        if found.resource != self.server || ConflictTrace::of(platform.flavor) != self.asked.trace {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok((found, platform.observed_at))
    }
}

impl DatabaseQuery for ConflictLosersRead {
    type Context = instance::Identity;

    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        _: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let (before, from) = self.identify(reader).await?;
        let most = MAX_LOSERS.min(budget.max_snapshot_rows as usize);
        let rows = Value::UInt(most as u64 + 1);
        let values = match self.asked.trace {
            ConflictTrace::RefusedByTheGroup => vec![Value::UInt(self.asked.from_second()?), rows],
            ConflictTrace::FailedCommits => vec![rows],
        };
        let rows = reader.read(self.asked.trace.query(), values, most + 1).await?;
        let mut losers = rows.iter().map(ConflictLoser::from_native).collect::<Result<Vec<_>>>()?;
        let is_complete = losers.len() <= most;
        losers.truncate(most);
        let (after, until) = self.identify(reader).await?;
        if before != after {
            return Err(CollectionStop::SourceChanged.error());
        }
        let started_at = local_context::started_at(before.started_second).ok_or_else(invalid)?.into_string();
        let found = Box::new(self.asked.clone().answer(from.clone(), started_at, losers)?);
        let coverage = StateSourceCoverage::collected(CONFLICT_LOSERS_SOURCE.into(), 1)
            .with_part((!is_complete).then_some(SourcePart::FirstRows { of: None }));
        let owner = InstanceCapture {
            member: before.resource.clone(),
            process_epoch: local_context::process_epoch(before.started_second),
            observed_from: from,
            observed_until: until,
        };
        Ok((FrozenCapture::ConflictLosers { owner, found, coverage }, before))
    }

    async fn verify(&self, reader: &mut impl QueryRead, _: &impl CaptureHost, before: &Self::Context) -> Result<bool> {
        Ok(self.identify(reader).await?.0 == *before)
    }
}
