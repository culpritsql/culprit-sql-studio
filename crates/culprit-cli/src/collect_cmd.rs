mod qualification;
use crate::output::{Format, Out};
use clap::{Args, Subcommand};
use culprit_core::telemetry::CollectionRequest;
use culprit_model::{error::Result, identity::SharedResourceKind};
use culprit_protocol::{CollectionBudget, CollectionStatus};
use culprit_workspace::Workspace;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

#[derive(Subcommand)]
pub(crate) enum CollectCommand {
    #[command(subcommand,about=culprit_model::t!("recipe_qualification.cli.about"))]
    Qualification(qualification::QualificationCommand),
    #[command(subcommand,about=culprit_model::t!("evidence.cli.about"))]
    Evidence(crate::evidence_cmd::EvidenceCommand),
    #[command(about=culprit_model::t!("collection.cli.collections"))]
    Collections { connection: String },
    #[command(about=culprit_model::t!("collection.cli.resources"))]
    Resources(ResourcesArgs),
    #[command(about=culprit_model::t!("delivery.cli.schema"))]
    Schema(SchemaArgs),
    #[command(about=culprit_model::t!("query_helpers.cli.about"))]
    Queries(crate::query_assets_cmd::QueryAssetsArgs),
    #[command(subcommand,about=culprit_model::t!("service.cli.about"))]
    Service(crate::service_cmd::ServiceCommand),
    #[command(subcommand,about=culprit_model::t!("notify.cli.about"))]
    Notify(crate::notify_cmd::NotifyCommand),
    #[command(about=culprit_model::t!("onboarding.cli.about"))]
    SyncInventory(Box<crate::sync_inventory_cmd::SyncInventoryArgs>),
    #[command(about=culprit_model::t!("collection.cli.once"))]
    Once(OnceArgs),
    #[command(subcommand,about=culprit_model::t!("outbox.cli.about"))]
    Outbox(crate::outbox_cmd::OutboxCommand),
    #[command(subcommand,about=culprit_model::t!("collection.admission.about"))]
    Admission(crate::admission_cmd::AdmissionCommand),
    #[command(about=culprit_model::t!("activity.cli.about"))]
    Activity(crate::activity_cmd::ActivityArgs),
    #[command(about=culprit_model::t!("fleet.cli.about"))]
    Fleet(crate::fleet_cmd::FleetArgs),
    #[command(about=culprit_model::t!("fleet.gaps.about"))]
    Gaps(crate::gaps_cmd::GapsArgs),
}

#[derive(Args)]
pub(crate) struct OnceArgs {
    connection: String,
    #[arg(long,value_name="FILE",help=culprit_model::t!("collection.cli.resource"))]
    resource: Option<PathBuf>,
    #[arg(long, value_name="COLLECTION", help=culprit_model::t!("collection.cli.collection"))]
    collection: Option<String>,
    #[arg(long,value_name="FILE",conflicts_with_all=["collection","from","until"],help=culprit_model::t!("collection.cli.selection"))]
    selection: Option<PathBuf>,
    #[arg(long,requires="until",required_unless_present_any=["collection","selection"],required_if_eq_any=[("collection","query-history"),("collection","resource-history"),("collection","deadlock-history")],help=culprit_model::t!("collection.cli.from"))]
    from: Option<String>,
    #[arg(long,requires="from",required_unless_present_any=["collection","selection"],required_if_eq_any=[("collection","query-history"),("collection","resource-history"),("collection","deadlock-history")],help=culprit_model::t!("collection.cli.until"))]
    until: Option<String>,
    #[arg(long,required_unless_present="outbox",conflicts_with="outbox",help=culprit_model::t!("collection.cli.output"))]
    output: Option<PathBuf>,
    #[arg(long,help=culprit_model::t!("outbox.cli.destination"))]
    outbox: Option<PathBuf>,
    #[command(flatten)]
    budget: BudgetArgs,
    #[command(flatten)]
    identity: AzureIdentityArgs,
}

fn resource_kinds() -> impl clap::builder::TypedValueParser<Value = SharedResourceKind> {
    crate::arguments::choices([
        ("instance", SharedResourceKind::Instance),
        ("pool", SharedResourceKind::Pool),
        ("cluster", SharedResourceKind::Cluster),
        ("node", SharedResourceKind::Node),
    ])
}

#[derive(Args)]
pub(crate) struct ResourcesArgs {
    connection: String,
    #[arg(long, value_parser = resource_kinds(), help = culprit_model::t!("collection.cli.resource_kind"))]
    kind: SharedResourceKind,
    #[command(flatten)]
    budget: BudgetArgs,
    #[command(flatten)]
    identity: AzureIdentityArgs,
}

impl ResourcesArgs {
    async fn run(self, out: &Out, roster: std::sync::Arc<culprit_model::Roster>) -> Result<u8> {
        let request = culprit_protocol::ResourceDiscoveryRequest {
            kind: self.kind,
            budget: self.budget.budget(CollectionBudget::default()),
        };
        request.budget.validate()?;
        let workspace = self.identity.configure(Workspace::open(roster)?)?;
        let connections = workspace.connections();
        let connection = connections.select(&self.connection)?;
        let resources = workspace.discover_resources(&connection, &request).await?;
        out.value(
            &serde_json::to_value(resources)
                .map_err(|_| culprit_model::error::Error::internal(culprit_model::t!("collection.manifest_failed")))?,
        );
        Ok(0)
    }
}

fn requested_subject(path: Option<&std::path::Path>) -> Result<culprit_protocol::CollectionSubject> {
    use culprit_model::identity::SharedResourceIdentity;
    use culprit_protocol::CollectionSubject;
    const MAX_RESOURCE_IDENTITY_BYTES: u64 = 64 * 1024;
    let Some(path) = path else { return Ok(CollectionSubject::Database) };
    let invalid = || culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_subject"));
    let resource: SharedResourceIdentity = native_json(path, MAX_RESOURCE_IDENTITY_BYTES, invalid)?;
    let subject = CollectionSubject::Shared { resource };
    subject.validate()?;
    Ok(subject)
}

fn requested_selection(path: &std::path::Path) -> Result<culprit_core::telemetry::CollectionSelection> {
    const MAX_SELECTION_BYTES: u64 = 1024 * 1024;
    native_json(path, MAX_SELECTION_BYTES, || {
        culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_selection"))
    })
}

fn native_json<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
    max_bytes: u64,
    invalid: impl Fn() -> culprit_model::error::Error,
) -> Result<T> {
    let bytes = culprit_admission::durable_fs::read_regular_bounded(path, max_bytes).map_err(|_| invalid())?;
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

#[derive(Args)]
pub(crate) struct AzureIdentityArgs {
    #[arg(long,value_name="FILE",help=culprit_model::t!("collection.cli.azure_identity"))]
    azure_identity: Option<PathBuf>,
}
impl AzureIdentityArgs {
    pub(crate) fn configure(&self, workspace: Workspace) -> Result<Workspace> {
        match &self.azure_identity {
            Some(path) => workspace.with_azure_identity_file(path),
            None => Ok(workspace),
        }
    }
}

#[derive(Args)]
pub(crate) struct BudgetArgs {
    #[arg(long,default_value_t=CollectionBudget::default().page_rows,help=culprit_model::t!("collection.cli.page_rows"))]
    page_rows: u32,
    #[arg(long,default_value_t=CollectionBudget::default().page_bytes,help=culprit_model::t!("collection.cli.page_bytes"))]
    page_bytes: u32,
    #[arg(long,default_value_t=CollectionBudget::default().total_bytes,help=culprit_model::t!("collection.cli.max_bytes"))]
    max_bytes: u32,
    #[arg(long,default_value_t=CollectionBudget::default().max_sql_bytes,help=culprit_model::t!("collection.cli.max_sql_bytes"))]
    max_sql_bytes: u32,
    #[arg(long,default_value_t=CollectionBudget::default().max_plan_bytes,help=culprit_model::t!("collection.cli.max_plan_bytes"))]
    max_plan_bytes: u32,
    #[arg(long,default_value_t=CollectionBudget::default().max_pages,help=culprit_model::t!("collection.cli.max_pages"))]
    max_pages: u32,
    #[arg(long,default_value_t=CollectionBudget::default().max_queries,help=culprit_model::t!("collection.cli.max_queries"))]
    max_queries: u32,
    #[arg(long,default_value_t=CollectionBudget::default().statement_timeout_ms,help=culprit_model::t!("collection.cli.statement_timeout"))]
    statement_timeout_ms: u32,
    #[arg(long,default_value_t=CollectionBudget::default().total_timeout_ms,help=culprit_model::t!("collection.cli.timeout"))]
    timeout_ms: u32,
    #[arg(long,help=culprit_model::t!("activity.cli.max_rows",sessions=culprit_protocol::activity::MOST_SESSIONS,rows=CollectionBudget::default().max_snapshot_rows))]
    max_snapshot_rows: Option<u32>,
}
impl BudgetArgs {
    /// `standard` says how many rows the read takes if nobody chose a number.
    pub(crate) fn budget(&self, standard: CollectionBudget) -> CollectionBudget {
        CollectionBudget {
            page_rows: self.page_rows,
            max_snapshot_rows: self.max_snapshot_rows.unwrap_or(standard.max_snapshot_rows),
            page_bytes: self.page_bytes,
            total_bytes: self.max_bytes,
            max_sql_bytes: self.max_sql_bytes,
            max_plan_bytes: self.max_plan_bytes,
            max_pages: self.max_pages,
            max_queries: self.max_queries,
            statement_timeout_ms: self.statement_timeout_ms,
            total_timeout_ms: self.timeout_ms,
        }
    }
}
#[derive(Args)]
pub(crate) struct ActivityTuning {
    #[arg(long,default_value_t=culprit_protocol::collector_fleet::ActivityPolicy::default().blocked_after_ms/1000,help=culprit_model::t!("activity.cli.blocked"))]
    blocked_seconds: u32,
    #[arg(long,help=culprit_model::t!("activity.cli.running"))]
    running_seconds: Option<u32>,
}
impl ActivityTuning {
    pub(crate) fn policy(&self) -> Result<culprit_protocol::collector_fleet::ActivityPolicy> {
        let milliseconds = |seconds: u32| {
            seconds
                .checked_mul(1000)
                .ok_or_else(|| culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_budget")))
        };
        let policy = culprit_protocol::collector_fleet::ActivityPolicy {
            blocked_after_ms: milliseconds(self.blocked_seconds)?,
            running_after_ms: self.running_seconds.map(milliseconds).transpose()?,
        };
        policy.validate()?;
        Ok(policy)
    }
}

impl OnceArgs {
    fn request(&self, recipes: &[culprit_core::telemetry::RecipeDescriptor]) -> Result<CollectionRequest> {
        use culprit_core::telemetry::CollectionSelection;
        let selection = if let Some(path) = &self.selection {
            requested_selection(path)?
        } else {
            match self.collection.as_deref().unwrap_or("query-history") {
                name @ ("query-history" | "resource-history" | "deadlock-history") => {
                    let invalid =
                        || culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_interval"));
                    let from = self.from.clone().ok_or_else(invalid)?;
                    let until = self.until.clone().ok_or_else(invalid)?;
                    match name {
                        "query-history" => CollectionSelection::QueryHistory { from, until },
                        "resource-history" => CollectionSelection::ResourceHistory { from, until },
                        _ => CollectionSelection::DeadlockHistory { from, until, after: None },
                    }
                }
                "activity" => {
                    if self.from.is_some() || self.until.is_some() {
                        return Err(culprit_model::error::Error::invalid(culprit_model::t!("activity.cli.no_window")));
                    }
                    CollectionSelection::plain_activity()
                }
                name => {
                    if self.from.is_some() || self.until.is_some() {
                        return Err(culprit_model::error::Error::invalid(culprit_model::t!(
                            "collection.snapshot_no_window"
                        )));
                    }
                    SnapshotNames::from_recipes(recipes)?.resolve(name)?
                }
            }
        };
        let request = CollectionRequest {
            subject: requested_subject(self.resource.as_deref())?,
            budget: self.budget.budget(selection.collection().standard_budget()),
            selection,
        };
        request.validate()?;
        Ok(request)
    }
}

mod collections;
use collections::SnapshotNames;

pub(crate) fn run(
    command: CollectCommand,
    out: &Out,
    roster: std::sync::Arc<culprit_model::Roster>,
) -> crate::CommandTask<'_> {
    match command {
        CollectCommand::Qualification(command) => crate::command_task(|| qualification::run(command, out, roster)),
        CollectCommand::Evidence(command) => crate::command_task(|| crate::evidence_cmd::run(command, out, roster)),
        CollectCommand::Collections { connection } => crate::command_task(|| async move {
            let recipes = Workspace::open(roster)?.connections().telemetry_recipes(&connection)?;
            out.value(&serde_json::json!(collections::names(&recipes)?));
            Ok(0)
        }),
        CollectCommand::Resources(args) => crate::command_task(|| args.run(out, roster)),
        CollectCommand::Schema(args) => crate::command_task(|| async { schema(args, out) }),
        CollectCommand::Queries(args) => crate::command_task(|| crate::query_assets_cmd::run(args, out, roster)),
        CollectCommand::Service(command) => crate::command_task(|| crate::service_cmd::run(command, out, roster)),
        CollectCommand::Outbox(command) => crate::command_task(|| crate::outbox_cmd::run(command, out, roster)),
        CollectCommand::Once(args) => crate::command_task(|| async move {
            let ws = args.identity.configure(Workspace::open(roster)?)?;
            once(&ws, args, out).await
        }),
        CollectCommand::Activity(args) => crate::command_task(|| async move {
            let ws = args.identity.configure(Workspace::open(roster)?)?;
            crate::activity_cmd::run(&ws, args, out).await
        }),
        CollectCommand::Fleet(args) => crate::command_task(|| async move {
            let ws = args.identity.configure(Workspace::open(roster)?)?;
            crate::fleet_cmd::run(&ws, args, out).await
        }),
        CollectCommand::Gaps(args) => crate::command_task(|| async move { crate::gaps_cmd::run(&args, out) }),
        CollectCommand::Admission(command) => {
            crate::command_task(
                || async move { crate::admission_cmd::run(&Workspace::open(roster)?, command, out).await },
            )
        }
        CollectCommand::Notify(command) => crate::command_task(|| crate::notify_cmd::run(command, out, roster)),
        CollectCommand::SyncInventory(args) => {
            crate::command_task(|| async move { crate::sync_inventory_cmd::run(*args, out, roster).await })
        }
    }
}
pub(crate) async fn once(ws: &Workspace, args: OnceArgs, out: &Out) -> Result<u8> {
    let connections = ws.connections();
    let connection = connections.select(&args.connection)?;
    let request = args.request(&connection.telemetry_recipes()?)?;
    let cancellation = CancellationToken::new();
    let directory = args
        .output
        .as_deref()
        .or(args.outbox.as_deref())
        .ok_or_else(|| culprit_model::error::Error::invalid(culprit_model::t!("outbox.cli.destination")))?;
    let mut outbox = args
        .outbox
        .as_deref()
        .map(|path| culprit_native_collector::collector::outbox::Outbox::open(ws.shared_roster(), path))
        .transpose()?;
    let collecting = async {
        match &mut outbox {
            Some(outbox) => ws.collect_into_outbox(&connection, request, outbox, &cancellation).await,
            None => ws.collect_once(&connection, request, directory, &cancellation).await,
        }
    };
    let result = crate::collection_shutdown::run(&cancellation, collecting).await?;
    let complete = matches!(result.status, CollectionStatus::Complete);
    if out.format() == Format::Json {
        out.value(
            &serde_json::to_value(&result)
                .map_err(|_| culprit_model::error::Error::internal(culprit_model::t!("collection.manifest_failed")))?,
        );
    } else if complete {
        out.done(&culprit_model::t!("collection.cli.complete", directory = directory.display().to_string()));
    } else {
        out.line(culprit_model::t!(
            "collection.cli.incomplete",
            manifest = if args.outbox.is_some() {
                directory.join("captures").join(&result.capture.observation_id).join("manifest.json")
            } else {
                directory.join("manifest.json")
            }
            .display()
            .to_string()
        ));
    }
    Ok(if complete { 0 } else { 2 })
}
#[derive(Args)]
pub(crate) struct SchemaArgs {
    #[arg(long,
        value_parser = clap::builder::PossibleValuesParser::new(culprit_native_collector::collector_service::installed_store_kinds()),
        default_value = culprit_native_collector::collector_service::installed_store_kinds().next(),
        help = culprit_model::t!("delivery.cli.store"))]
    store: String,
    #[arg(long, requires="store", help=culprit_model::t!("delivery.cli.replicated"))]
    replicated: bool,
}
pub(crate) fn schema(args: SchemaArgs, out: &Out) -> Result<u8> {
    let kind = culprit_model::StoreKind::parse(&args.store)?;
    let (value, script) = culprit_native_collector::collector_service::deployment_assets(&kind, args.replicated)?;
    if out.format() == Format::Json {
        out.value(&value);
    } else {
        out.bytes(script.as_bytes())?;
    }
    Ok(0)
}

#[cfg(test)]
fn test_recipes() -> &'static [culprit_core::telemetry::RecipeDescriptor] {
    static RECIPES: std::sync::OnceLock<Vec<culprit_core::telemetry::RecipeDescriptor>> = std::sync::OnceLock::new();
    RECIPES.get_or_init(|| {
        culprit_portable_roster::builtin_roster()
            .engines()
            .filter_map(|engine| culprit_workspace::registry::registration(engine.id()).ok())
            .flat_map(|registration| registration.telemetry_recipes().to_vec())
            .collect()
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod group_replication_tests;

#[cfg(test)]
mod galera_tests;
