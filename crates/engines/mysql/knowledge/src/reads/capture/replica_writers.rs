//! A replica that has stopped is asked which logins have changed rows on it.
use crate::{
    frozen_capture::FrozenCapture,
    grants::SHOW_GRANTS_SQL,
    instance::connection_context_sql,
    invalid,
    own_scans::ServerAnalysis,
    read_request::A_DATABASE,
    reads::{
        Approval, Captures, CapturesOf, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, ReadRow, Recipe,
        Records, Repeats,
        capture::{
            database::DatabaseQuery,
            profile::{Approved, CaptureHost},
            recipes::rights::INSTRUMENTS,
        },
        native::{
            local_context,
            metadata::{self, Metadata},
        },
        session::{QUERIES_WITH_VALUES, QueryRead, SESSION_SETUP_QUERIES, Value},
    },
    replica_writers::{
        MAX_WRITERS, REPLICA_WRITERS_SOURCE, ReplicaClientWrites, ReplicaWriters, WHO_MAY_WRITE_SQL, logins_query,
    },
};
use culprit_model::{
    Result, StateSourceCoverage, catalog_key,
    coverage::SourcePart,
    derived_diagnosis::EvidenceUse,
    error::{SourceRefusal, SwitchOn},
};
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

pub struct ReplicaWritersRead;

impl DeclaredRecipe for ReplicaWritersRead {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.replica-writers"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: |requested| {
            requested.intersection(&CollectionBudget {
                max_queries: QUERIES,
                max_snapshot_rows: MAX_WRITERS as u32,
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
            Ok(vec![
                connection_context_sql(),
                server.started_member(),
                SHOW_GRANTS_SQL.into(),
                logins_query(server.flavor).into(),
                WHO_MAY_WRITE_SQL.into(),
            ])
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![crate::reads::Recording::in_trouble("8.4.6", "ChannelStopped")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "logins": ["import"], "may_write": "everybody" })
    }
}

impl OwnRead for ReplicaWritersRead {
    const SUBJECTS: &'static [RecipeSubject] = A_DATABASE;
    const SOURCES: &'static [&'static str] = &[REPLICA_WRITERS_SOURCE];
}

impl FillsDataset for ReplicaWritersRead {
    const CAPTURES: Captures<Self> =
        Captures { of: CapturesOf::THIS, name: REPLICA_WRITERS_SOURCE, records: Records::ItsIncident, history: None };
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

/// Its own two questions stand between one about the server and two more that prove it's still the same.
const QUERIES: u32 = SESSION_SETUP_QUERIES
    + metadata::IDENTITY_QUERIES
    + QUERIES_WITH_VALUES
    + 1
    + 2 * metadata::CLOSING_IDENTITY_QUERIES;

/// Without it the server counts nothing for its logins. MariaDB ships with it switched off.
fn no_counts() -> SourceRefusal {
    let words = catalog_key!("provider.mysql.switched_off.login_counts");
    SourceRefusal::switched_off_until("performance_schema", SwitchOn::new(words, None, "performance_schema=ON"))
}

impl DatabaseQuery for ReplicaWritersRead {
    type Context = Metadata;

    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let before = metadata::process(reader, host.target(), None).await?;
        if !before.connection.performance_schema {
            return Err(no_counts().into_error());
        }
        let most = MAX_WRITERS.min(budget.max_snapshot_rows as usize);
        let asked = logins_query(before.connection.flavor);
        let rows = reader.read(asked, vec![Value::UInt(most as u64 + 1)], most + 1).await?;
        let mut logins =
            rows.iter().map(|row| row.native_text("login")?.ok_or_else(invalid)).collect::<Result<Vec<_>>>()?;
        let is_complete = logins.len() <= most;
        logins.truncate(most);
        let may_write = ReplicaClientWrites::from_native(&reader.read(WHO_MAY_WRITE_SQL, vec![], 2).await?)?;
        let after = metadata::process(reader, host.target(), Some(&before)).await?;
        let execution = before.activity_context(&after)?;
        let started_at = before.started_second.and_then(local_context::started_at).ok_or_else(invalid)?;
        let observed_at = execution.observed_from.clone();
        let found = ReplicaWriters { observed_at, started_at: started_at.into_string(), logins, may_write };
        if !found.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let coverage = StateSourceCoverage::collected(REPLICA_WRITERS_SOURCE.into(), 1)
            .with_part((!is_complete).then_some(SourcePart::FirstRows { of: None }));
        Ok((FrozenCapture::ReplicaWriters { execution, found: Box::new(found), coverage }, before))
    }

    async fn verify(&self, reader: &mut impl QueryRead, host: &impl CaptureHost, before: &Metadata) -> Result<bool> {
        let after = metadata::process(reader, host.target(), Some(before)).await?;
        Ok(before.same_activity_source(&after))
    }
}
