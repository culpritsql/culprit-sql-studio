//! The server that keeps the list of a group is asked what it logged about a member that is missing from it.
use crate::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    member_log::{MAX_MEMBER_LOG_ENTRIES, MEMBER_LOG_SOURCE, MemberLogRequest, query},
    own_scans::ServerAnalysis,
    read_request::A_SERVER,
    reads::{
        Approval, Captures, CapturesOf, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, Proof, ReadId, Recipe,
        Records, Repeats,
        capture::{
            database::DatabaseQuery,
            profile::{Approved, CaptureHost},
            recipes::rights::INSTRUMENTS,
        },
        native::{
            error_log::context::{self, Context},
            local_context, member_log,
        },
        session::QueryRead,
    },
};
use culprit_model::{
    Result, SharedResourceIdentity, StateSourceCoverage, coverage::SourcePart, derived_diagnosis::EvidenceUse,
};
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

/// One server, and the member that its list lacks.
pub struct MemberLog {
    pub server: SharedResourceIdentity,
    pub asked: MemberLogRequest,
}

impl DeclaredRecipe for MemberLog {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.group-member-log"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(Approved::MYSQL_ERROR_LOG),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: |requested| {
            requested.intersection(&CollectionBudget {
                max_queries: 24,
                max_snapshot_rows: MAX_MEMBER_LOG_ENTRIES as u32,
                page_rows: 1,
                page_bytes: 64 * 1024,
                total_bytes: 256 * 1024,
                statement_timeout_ms: 1_000,
                total_timeout_ms: 5_000,
                ..CollectionBudget::ordinary_read()
            })
        },
        statements: |server| {
            let mut statements = Context::statements(server);
            statements.push(query());
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![crate::reads::Recording::in_trouble("8.4.6", "GroupMemberGone")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "address": "db-2:3306", "entries": [{ "event": "removed" }] })
    }
}

impl OwnRead for MemberLog {
    const SUBJECTS: &'static [RecipeSubject] = A_SERVER;
    const SOURCES: &'static [&'static str] = &[MEMBER_LOG_SOURCE];
}

impl FillsDataset for MemberLog {
    const CAPTURES: Captures<Self> =
        Captures { of: CapturesOf::THIS, name: MEMBER_LOG_SOURCE, records: Records::ItsIncident, history: None };
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

impl MemberLog {
    async fn identify(&self, reader: &mut impl QueryRead) -> Result<(Context, String)> {
        let (server, at) = context::read(reader).await?;
        if server.instance.resource != self.server {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok((server, at))
    }
}

impl DatabaseQuery for MemberLog {
    type Context = Context;

    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        _: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let (before, from) = self.identify(reader).await?;
        let found = member_log::read(reader, &self.asked, budget.max_snapshot_rows as usize).await?;
        let (after, until) = self.identify(reader).await?;
        if before != after {
            return Err(CollectionStop::SourceChanged.error());
        }
        let coverage = StateSourceCoverage::collected(MEMBER_LOG_SOURCE.into(), 1)
            .with_part((!found.complete).then_some(SourcePart::FirstRows { of: None }));
        let log = Box::new(self.asked.clone().answer(from.clone(), found.entries)?);
        let owner = InstanceCapture {
            member: before.instance.resource.clone(),
            process_epoch: local_context::process_epoch(before.instance.started_second),
            observed_from: from,
            observed_until: until,
        };
        Ok((FrozenCapture::MemberLog { owner, log, coverage }, before))
    }

    async fn verify(&self, reader: &mut impl QueryRead, _: &impl CaptureHost, before: &Self::Context) -> Result<bool> {
        Ok(self.identify(reader).await?.0 == *before)
    }
}
