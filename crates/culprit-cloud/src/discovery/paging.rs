//! Inventory is consumed in bounded pages. Only matched rows survive the current provider page.
use culprit_core::Secret;
use std::{collections::BTreeSet, future::Future, time::Duration};

use culprit_core::{error::FailureClass, locate_error, t};
use serde_json::{Value, json};
use tokio::{sync::Semaphore, time::Instant};

use super::*;

/// Rows asked of each inventory page: the AWS CLI's `--page-size` and `--max-items`, Resource Graph's `$top`. A search
/// holds one page and its matches, never the whole inventory.
const PAGE_SIZE: usize = 50;
/// Requests one search may send across all its pages and regions; running out is reported, never an empty result.
const MAX_REQUESTS: usize = 256;
/// AWS regions one search may cover.
const MAX_REGIONS: usize = 100;
/// The longest continuation token accepted from a cloud; a longer, malformed or repeated one stops the search.
const MAX_CURSOR: usize = 16 * 1024;
/// One whole search, every page and region included.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(60);
/// One page request, within what is left of the search's deadline.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Searches that may run at once.
static SEARCHES: Semaphore = Semaphore::const_new(2);

trait AwsTransport: Send + Sync {
    fn aws(&self, args: &[String]) -> impl Future<Output = Result<Value>> + Send;
}
trait AzureTransport: Send + Sync {
    fn graph(&self, query: &str, token: Option<&str>) -> impl Future<Output = Result<Value>> + Send;
    fn token(&self) -> impl Future<Output = Result<Secret>> + Send;
    fn arm(&self, url: &str, token: &Secret) -> impl Future<Output = Result<Value>> + Send;
}
impl AwsTransport for AwsCloud {
    async fn aws(&self, args: &[String]) -> Result<Value> {
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        serde_json::from_slice(&self.commands.run(&args).await?)
            .map_err(|_| Error::new(ErrorCode::QueryFailed, t!("engine.discover.aws_bad_json")))
    }
}
impl AzureTransport for AzureCloud {
    async fn graph(&self, query: &str, token: Option<&str>) -> Result<Value> {
        let mut body = json!({"query": query, "options": {"$top": PAGE_SIZE, "resultFormat": "objectArray"}});
        if let Some(token) = token {
            body["options"]["$skipToken"] = token.into();
        }
        let output = self
            .commands
            .output(
                &["rest", "--method", "post", "--url", RESOURCE_GRAPH, "--body", &body.to_string(), "--output", "json"],
                &[],
            )
            .await?;
        if !output.status.success() {
            return Err(Error::new(ErrorCode::QueryFailed, t!("engine.discover.graph_failed"))
                .with_hint(t!("engine.discover.graph_failed_hint")));
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|_| Error::new(ErrorCode::QueryFailed, t!("engine.discover.graph_bad_json")))
    }
    async fn token(&self) -> Result<Secret> {
        self.tokens.bearer_token("https://management.azure.com/").await
    }
    async fn arm(&self, url: &str, token: &Secret) -> Result<Value> {
        let (reply, failure) = self.http.get_bearer_observed(url, token, MAX_OUTPUT).await?;
        if reply.status != 200 {
            return Err(locate_error!(Error::new(ErrorCode::QueryFailed, t!("engine.discover.arm_failed")))
                .with_hint(t!("engine.discover.arm_failed_hint"))
                .with_class(FailureClass::Http(failure)));
        }
        Ok(reply.json)
    }
}
const MAX_OUTPUT: u64 = 2 * 1024 * 1024;

struct Search<'a> {
    terms: &'a [String],
    scope: DiscoveryScope<'a>,
    result: DiscoveryResult,
    seen: BTreeSet<(Engine, String, String, Option<u16>, String)>,
    requests: usize,
    deadline: Instant,
    success: bool,
    first_error: Option<Error>,
    full: bool,
}

impl<'a> Search<'a> {
    fn new(terms: &'a [String], deadline: Instant, scope: DiscoveryScope<'a>) -> Self {
        Self {
            terms,
            scope,
            result: DiscoveryResult::default(),
            seen: BTreeSet::new(),
            requests: 0,
            deadline,
            success: false,
            first_error: None,
            full: false,
        }
    }

    fn exhausted(&self) -> bool {
        self.requests >= MAX_REQUESTS || Instant::now() >= self.deadline
    }

    async fn request<T>(&mut self, future: impl Future<Output = Result<T>>) -> Result<T> {
        if self.exhausted() {
            return Err(Error::new(ErrorCode::Timeout, t!("engine.discover.budget_reached")));
        }
        self.requests += 1;
        tokio::time::timeout_at(self.deadline.min(Instant::now() + REQUEST_TIMEOUT), future)
            .await
            .map_err(|_| Error::new(ErrorCode::Timeout, t!("engine.discover.timed_out")))?
    }

    fn accept(&mut self, rows: impl IntoIterator<Item = DiscoveredDatabase>) -> bool {
        for row in rows {
            if !self.matches(&row.server, Some(&row.database)) {
                continue;
            }
            let key =
                (row.engine, row.subscription.clone(), row.host.to_ascii_lowercase(), row.port, row.database.clone());
            if !self.seen.insert(key) {
                continue;
            }
            if self.result.items.len() == DISCOVERY_LIMIT {
                self.result.has_more = true;
                self.full = true;
                return true;
            }
            self.result.items.push(row);
        }
        false
    }

    fn matches(&self, server: &str, database: Option<&str>) -> bool {
        self.terms.iter().all(|term| matches_term(server, term) || database.is_none_or(|name| matches_term(name, term)))
    }

    fn rds_profile(
        &mut self,
        engine: Engine,
        server: &str,
        database: Option<&str>,
        host: &str,
    ) -> Option<&'static Profile> {
        let profile = discovery_profile(engine, self.scope.roster());
        if self.scope.requires_complete_coverage()
            && profile.is_none()
            && !host.trim().is_empty()
            && self.matches(server, database)
        {
            self.result.has_more = true;
        }
        profile
    }

    fn warning(&mut self, error: Error) -> Result<()> {
        if error.code == ErrorCode::AuthFailed {
            return Err(error);
        }
        self.result.has_more = true;
        let message: String = error.message.chars().take(300).collect();
        if self.result.warnings.len() < 3 && !self.result.warnings.contains(&message) {
            self.result.warnings.push(message);
        }
        self.first_error.get_or_insert(error);
        Ok(())
    }

    fn finish(mut self) -> Result<DiscoveryResult> {
        if self.exhausted() && !self.full {
            self.warning(Error::new(ErrorCode::Timeout, t!("engine.discover.budget_more")))?;
        }
        if !self.success
            && let Some(error) = self.first_error
        {
            return Err(error);
        }
        self.result
            .items
            .sort_by(|a, b| a.database.cmp(&b.database).then(a.server.cmp(&b.server)).then(a.host.cmp(&b.host)));
        assign_aliases(&mut self.result.items, self.scope.roster());
        Ok(self.result)
    }
}

#[derive(Default)]
struct Cursor {
    current: Option<String>,
    seen: BTreeSet<String>,
}
impl Cursor {
    fn advance(&mut self, value: Option<String>) -> Result<bool> {
        let Some(value) = value else {
            self.current = None;
            return Ok(false);
        };
        if value.len() > MAX_CURSOR || value.chars().any(char::is_control) || !self.seen.insert(value.clone()) {
            return Err(Error::new(ErrorCode::QueryFailed, t!("engine.discover.bad_continuation")));
        }
        self.current = Some(value);
        Ok(true)
    }
}

fn cursor(value: &Value, field: &str) -> Result<Option<String>> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(Error::new(ErrorCode::QueryFailed, t!("engine.discover.unreadable_continuation"))),
    }
}

fn entries<'a>(value: &'a Value, field: &str) -> Result<&'a [Value]> {
    value
        .get(field)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| Error::new(ErrorCode::QueryFailed, t!("engine.discover.unreadable_page")))
}

fn graph_entries(value: &Value) -> Result<&[Value]> {
    let rows = entries(value, "data")?;
    if rows.len() > PAGE_SIZE {
        return Err(Error::new(ErrorCode::QueryFailed, t!("engine.discover.azure_page_too_large")));
    }
    Ok(rows)
}

fn graph_cursor(value: &Value) -> Result<Option<String>> {
    let token = cursor(value, "$skipToken")?;
    let truncated = value.get("resultTruncated").is_some_and(|v| v == true || v == "true");
    if truncated && token.is_none() {
        return Err(Error::new(ErrorCode::QueryFailed, t!("engine.discover.azure_truncated")));
    }
    Ok(token)
}

pub(super) async fn resource_graph<T: serde::de::DeserializeOwned>(client: &AzureCloud, query: &str) -> Result<Vec<T>> {
    let value = client.graph(query, None).await?;
    graph_entries(&value)?
        .iter()
        .cloned()
        .map(|row| {
            serde_json::from_value(row)
                .map_err(|_| Error::new(ErrorCode::QueryFailed, t!("engine.discover.unreadable_resource")))
        })
        .collect()
}

pub(super) async fn azure(client: &AzureCloud, terms: &[String], scope: DiscoveryScope<'_>) -> Result<DiscoveryResult> {
    validate_terms(terms)?;
    let deadline = Instant::now() + SEARCH_TIMEOUT;
    let _permit = tokio::time::timeout_at(deadline, SEARCHES.acquire())
        .await
        .map_err(|_| Error::new(ErrorCode::Timeout, t!("engine.discover.busy")))?
        .map_err(|_| Error::internal(t!("engine.discover.unavailable")))?;
    azure_with(client, terms, deadline, scope).await
}

async fn azure_with(
    transport: &impl AzureTransport,
    terms: &[String],
    deadline: Instant,
    scope: DiscoveryScope<'_>,
) -> Result<DiscoveryResult> {
    let mut search = Search::new(terms, deadline, scope);
    if let Err(error) = azure_sql(transport, &mut search).await {
        search.warning(error)?;
    }
    if !search.full
        && !search.exhausted()
        && let Err(error) = azure_flexible(transport, &mut search).await
    {
        search.warning(error)?;
    }
    search.finish()
}

async fn azure_sql(transport: &impl AzureTransport, search: &mut Search<'_>) -> Result<()> {
    const RESOURCE_TYPE: &str = "microsoft.sql/servers";
    let owner = match search.scope.roster() {
        Some(roster) => azure_owner(roster, RESOURCE_TYPE).map(|engine| (engine.id(), engine.spec())),
        None => Some((Engine::Mssql, Engine::Mssql.spec())),
    };
    if owner.is_none() && !search.scope.requires_complete_coverage() {
        return Ok(());
    }
    let query = query_for_type(search.terms, RESOURCE_TYPE);
    let mut page = Cursor::default();
    loop {
        let value = search.request(transport.graph(&query, page.current.as_deref())).await?;
        let data = graph_entries(&value)?;
        search.success = true;
        for row in data {
            let row: Row = serde_json::from_value(row.clone())
                .map_err(|_| Error::new(ErrorCode::QueryFailed, t!("engine.discover.unreadable_sql_database")))?;
            let Some((engine, profile)) = owner else {
                if search.matches(&row.server, Some(&row.database)) {
                    search.result.has_more = true;
                }
                continue;
            };
            let host = row
                .fqdn
                .filter(|host| !host.is_empty())
                .unwrap_or_else(|| format!("{}.database.windows.net", row.server));
            if search.accept([DiscoveredDatabase {
                alias: String::new(),
                cloud: Cloud::Azure,
                engine,
                environment: infer_environment(&format!("{} {}", row.database, row.server)),
                server: row.server,
                host,
                database: row.database,
                location: row.location,
                subscription: row.subscription,
                resource_group: row.resource_group,
                port: profile.default_port(),
                user: None,
                region: None,
                auth: AuthKind::Entra,
                saved_as: None,
                review: None,
                candidate_id: None,
            }]) {
                return Ok(());
            }
        }
        if !page.advance(graph_cursor(&value)?)? {
            return Ok(());
        }
    }
}

/// Continuations may only read the same ARM collection on the same host. Bearer tokens never follow arbitrary URLs.
fn arm_next(initial: &str, next: String) -> Result<String> {
    let next = if next.starts_with("/subscriptions/") { format!("{MANAGEMENT}{next}") } else { next };
    if next.len() > MAX_CURSOR
        || next.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\' || c == '#')
        || !next.starts_with("https://management.azure.com/")
        || !next
            .split('?')
            .next()
            .unwrap_or_default()
            .eq_ignore_ascii_case(initial.split('?').next().unwrap_or_default())
    {
        return Err(Error::new(ErrorCode::PermissionDenied, t!("engine.discover.foreign_continuation")));
    }
    Ok(next)
}

async fn mysql_entra(
    transport: &impl AzureTransport,
    search: &mut Search<'_>,
    url: &str,
    bearer: &Secret,
) -> Result<bool> {
    let mut next = url.to_string();
    let mut page = Cursor::default();
    loop {
        let value = search.request(transport.arm(&next, bearer)).await?;
        if !entries(&value, "value")?.is_empty() {
            return Ok(true);
        }
        let token = cursor(&value, "nextLink")?.map(|link| arm_next(url, link)).transpose()?;
        if !page.advance(token)? {
            return Ok(false);
        }
        next.clone_from(page.current.as_ref().expect("advanced"));
    }
}

async fn flexible_children(
    transport: &impl AzureTransport,
    search: &mut Search<'_>,
    server: &FlexibleServer,
    (engine, profile): (Engine, &Profile),
    bearer: &Secret,
) -> Result<()> {
    let kind = profile.connection.azure_resource_type.expect("flexible servers declare their resource type");
    let url = flexible_server_url(&server.id, "databases", engine, kind)
        .ok_or_else(|| Error::new(ErrorCode::QueryFailed, t!("engine.discover.bad_flexible_id")))?;
    let entra = if engine == Engine::Postgres {
        server.entra.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("enabled"))
    } else if let Some(admins) = flexible_server_url(&server.id, "administrators", engine, kind) {
        match mysql_entra(transport, search, &admins, bearer).await {
            Ok(enabled) => enabled,
            Err(error) => {
                search.warning(error)?;
                false
            }
        }
    } else {
        false
    };
    let mut next = url.clone();
    let mut page = Cursor::default();
    let mut application_database = false;
    loop {
        let value = search.request(transport.arm(&next, bearer)).await?;
        let names = entries(&value, "value")?;
        for name in names {
            let database = name
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::new(ErrorCode::QueryFailed, t!("engine.discover.unreadable_database_name")))?;
            if system_database(engine, profile, database) || (engine == Engine::Postgres && database == "postgres") {
                continue;
            }
            application_database = true;
            if search.accept([flexible_database(server, engine, profile, database.into(), entra)]) {
                return Ok(());
            }
        }
        let token = cursor(&value, "nextLink")?.map(|link| arm_next(&url, link)).transpose()?;
        if !page.advance(token)? {
            break;
        }
        next.clone_from(page.current.as_ref().expect("advanced"));
    }
    if !application_database {
        search.accept([flexible_database(server, engine, profile, profile.default_database().into(), entra)]);
    }
    Ok(())
}

async fn azure_flexible(transport: &impl AzureTransport, search: &mut Search<'_>) -> Result<()> {
    let query = match search.scope {
        DiscoveryScope::Preview(roster) => {
            let kinds = roster
                .engines()
                .filter_map(|engine| engine.spec().connection.azure_resource_type)
                .filter(|kind| kind.to_ascii_lowercase().ends_with("/flexibleservers"))
                .map(|kind| format!("'{}'", kind.to_ascii_lowercase()))
                .collect::<Vec<_>>();
            if kinds.is_empty() {
                return Ok(());
            }
            flexible_query(&kinds.join(", "))
        }
        DiscoveryScope::Saved | DiscoveryScope::Inventory(_) => {
            flexible_query("'microsoft.dbforpostgresql/flexibleservers', 'microsoft.dbformysql/flexibleservers'")
        }
    };
    let mut page = Cursor::default();
    let mut bearer = None;
    loop {
        let value = search.request(transport.graph(&query, page.current.as_deref())).await?;
        let servers = graph_entries(&value)?;
        search.success = true;
        for server in servers {
            let server: FlexibleServer = serde_json::from_value(server.clone())
                .map_err(|_| Error::new(ErrorCode::QueryFailed, t!("engine.discover.unreadable_flexible_server")))?;
            let owner = match search.scope.roster() {
                Some(roster) => azure_owner(roster, &server.kind).map(|engine| (engine.id(), engine.spec())),
                None => flexible_engine(&server.kind).map(|engine| (engine, engine.spec())),
            };
            let Some((engine, profile)) = owner else {
                if search.scope.requires_complete_coverage() && flexible_engine(&server.kind).is_some() {
                    // The server may have a matching database even if its own name does not match.
                    search.result.has_more = true;
                }
                continue;
            };
            if !server.kind.to_ascii_lowercase().ends_with("/flexibleservers") {
                continue;
            }
            if server.state.as_deref().is_some_and(|v| !v.eq_ignore_ascii_case("ready")) {
                search.warning(Error::new(ErrorCode::QueryFailed, t!("engine.discover.servers_not_ready")))?;
                let entra = engine == Engine::Postgres
                    && server.entra.as_deref().is_some_and(|value| value.eq_ignore_ascii_case("enabled"));
                search.accept([flexible_database(&server, engine, profile, profile.default_database().into(), entra)]);
            } else {
                if bearer.is_none() {
                    bearer = Some(search.request(transport.token()).await?);
                }
                let before = search.result.items.len();
                if let Err(error) = flexible_children(
                    transport,
                    search,
                    &server,
                    (engine, profile),
                    bearer.as_ref().expect("token acquired"),
                )
                .await
                {
                    search.warning(error)?;
                    if search.result.items.len() == before {
                        let entra = engine == Engine::Postgres
                            && server.entra.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("enabled"));
                        search.accept([flexible_database(
                            &server,
                            engine,
                            profile,
                            profile.default_database().into(),
                            entra,
                        )]);
                    }
                }
            }
            if search.full || search.exhausted() {
                return Ok(());
            }
        }
        if !page.advance(graph_cursor(&value)?)? {
            return Ok(());
        }
    }
}

pub(super) async fn aws_rds(
    client: &AwsCloud,
    regions: &[String],
    terms: &[String],
    scope: DiscoveryScope<'_>,
) -> Result<DiscoveryResult> {
    validate_terms(terms)?;
    if regions.len() > MAX_REGIONS || regions.iter().any(|region| !aws::valid_region(region)) {
        return Err(Error::invalid(t!("engine.discover.bad_regions")));
    }
    let deadline = Instant::now() + SEARCH_TIMEOUT;
    let _permit = tokio::time::timeout_at(deadline, SEARCHES.acquire())
        .await
        .map_err(|_| Error::new(ErrorCode::Timeout, t!("engine.discover.busy")))?
        .map_err(|_| Error::internal(t!("engine.discover.unavailable")))?;
    aws_with(client, regions, terms, deadline, scope).await
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).into()).collect()
}

async fn enabled_regions(transport: &impl AwsTransport, search: &mut Search<'_>) -> Result<Vec<String>> {
    let list = search
        .request(transport.aws(&args(&[
            "account",
            "list-regions",
            "--region-opt-status-contains",
            "ENABLED",
            "ENABLED_BY_DEFAULT",
            "--region",
            "us-east-1",
            "--max-items",
            "100",
            "--page-size",
            "50",
            "--output",
            "json",
        ])))
        .await;
    let value = match list {
        Ok(value) => value,
        Err(error) if error.code == ErrorCode::AuthFailed => return Err(error),
        Err(_) => {
            search
                .request(transport.aws(&args(&[
                    "ec2",
                    "describe-regions",
                    "--region",
                    "us-east-1",
                    "--no-paginate",
                    "--output",
                    "json",
                ])))
                .await?
        }
    };
    let mut regions: Vec<_> = entries(&value, "Regions")?
        .iter()
        .filter_map(|row| row.get("RegionName").and_then(Value::as_str))
        .filter(|name| aws::valid_region(name))
        .take(MAX_REGIONS)
        .map(str::to_string)
        .collect();
    if cursor(&value, "NextToken")?.is_some() || entries(&value, "Regions")?.len() > MAX_REGIONS {
        search.warning(Error::new(ErrorCode::QueryFailed, t!("engine.discover.regions_incomplete")))?;
    }
    if regions.is_empty() {
        return Err(Error::new(ErrorCode::QueryFailed, t!("engine.discover.no_regions")));
    }
    regions.sort();
    regions.dedup();
    Ok(regions)
}

fn rds_args(operation: &str, region: &str, token: Option<&str>) -> Vec<String> {
    let size = PAGE_SIZE.to_string();
    let mut out =
        args(&["rds", operation, "--region", region, "--page-size", &size, "--max-items", &size, "--output", "json"]);
    if let Some(token) = token {
        out.push(format!("--starting-token={token}"));
    }
    out
}

async fn aws_with(
    transport: &impl AwsTransport,
    regions: &[String],
    terms: &[String],
    deadline: Instant,
    scope: DiscoveryScope<'_>,
) -> Result<DiscoveryResult> {
    let mut search = Search::new(terms, deadline, scope);
    let identity = search.request(transport.aws(&args(&["sts", "get-caller-identity", "--output", "json"]))).await?;
    let account = identity
        .get("Account")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(ErrorCode::QueryFailed, t!("engine.discover.no_account")))?;
    let mut regions =
        if regions.is_empty() { enabled_regions(transport, &mut search).await? } else { regions.to_vec() };
    regions.sort();
    regions.dedup();
    for region in regions {
        for (operation, field) in [("describe-db-instances", "DBInstances"), ("describe-db-clusters", "DBClusters")] {
            let mut page = Cursor::default();
            loop {
                let response =
                    search.request(transport.aws(&rds_args(operation, &region, page.current.as_deref()))).await;
                let step = response.and_then(|value| {
                    if entries(&value, field)?.len() > PAGE_SIZE {
                        return Err(Error::new(ErrorCode::QueryFailed, t!("engine.discover.aws_page_too_large")));
                    }
                    search.success = true;
                    let (instances, clusters) =
                        if field == "DBInstances" { (&value, &Value::Null) } else { (&Value::Null, &value) };
                    let rows = rds_rows(&region, account, instances, clusters, |engine, server, database, host| {
                        search.rds_profile(engine, server, database, host)
                    });
                    if search.accept(rows) {
                        return Ok(false);
                    }
                    page.advance(cursor(&value, "NextToken")?)
                });
                match step {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => {
                        search.warning(error)?;
                        break;
                    }
                }
            }
            if search.full || search.exhausted() {
                return search.finish();
            }
        }
    }
    search.finish()
}

#[cfg(test)]
mod tests;
