//! A read of a whole database or server, and its final owner check, share a single held session.
use crate::{
    capture_dataset::MysqlCaptureDataset,
    frozen_capture::FrozenCapture,
    grants::SHOW_GRANTS_SQL,
    instance::connection_context_sql,
    jobs as scheduler,
    own_scans::ServerAnalysis,
    read_request::A_DATABASE,
    reads::{
        Approval, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, SharedRead,
        capture::{
            profile::CaptureHost,
            recipes::{NOT_MEASURED, rights::EVENTS},
        },
        native::scheduled_events as events,
        session::QueryRead,
    },
};
use culprit_model::{Result, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose, TelemetryCollection, recipes::RecipeSubject, saved_scan::ScanUse,
};
use std::future::Future;

pub trait DatabaseQuery: DeclaredRecipe {
    type Context: Send + Sync;
    fn observe(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> impl Future<Output = Result<(FrozenCapture, Self::Context)>> + Send;
    fn verify(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        before: &Self::Context,
    ) -> impl Future<Output = Result<bool>> + Send;
}

pub struct ScheduledEvents;

impl DeclaredRecipe for ScheduledEvents {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.jobs"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        rights: EVENTS,
        limit: scheduler::event_budget,
        statements: |server| {
            Ok(vec![
                connection_context_sql(),
                scheduler::configuration_query(server.flavor),
                SHOW_GRANTS_SQL.into(),
                server.started(),
                scheduler::layout_query(),
                scheduler::events_query(server.flavor),
            ])
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        crate::reads::Recording::of_both(|server| {
            let layout = scheduler::COLUMNS.iter().map(|(name, date)| {
                let data_type = if *date { "datetime" } else { "varchar" };
                [("column_name", (*name).into()), ("data_type", data_type.into())]
            });
            server.says(scheduler::layout_query(), layout)
        })
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "close_the_day", "status": "enabled" })
    }
}

impl OwnRead for ScheduledEvents {
    const SUBJECTS: &'static [RecipeSubject] = A_DATABASE;
    const SOURCES: &'static [&'static str] = &[scheduler::SOURCE];
}

impl SharedRead for ScheduledEvents {
    const COLLECTS: TelemetryCollection<DatasetFields<MysqlCaptureDataset>> =
        TelemetryCollection::Snapshot(DatasetFields::Jobs);
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Report);
}

impl DatabaseQuery for ScheduledEvents {
    type Context = (events::Context, String);
    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let captured = events::capture(reader, host.target(), budget).await?;
        let context = (captured.context, captured.snapshot.context.observed_until.clone());
        Ok((FrozenCapture::ScheduledEvents(Box::new(captured.snapshot)), context))
    }
    async fn verify(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        before: &Self::Context,
    ) -> Result<bool> {
        let (before, until) = before;
        let after = events::Context::read(reader, host.target(), Some(before)).await?;
        Ok(before.verifies(&after, until))
    }
}
