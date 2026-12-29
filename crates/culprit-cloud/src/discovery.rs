//! Find databases the signed-in cloud CLI can see: Azure SQL and Azure Database for PostgreSQL / MySQL flexible servers
//! through Azure Resource Graph and Resource Manager, Amazon RDS and Aurora through `aws rds describe-*`. Only resource
//! metadata is read; nothing secret is involved.

use std::collections::{BTreeMap, BTreeSet};

use culprit_model::connection_security::ConnectionReview;
use culprit_model::profile::{AzureDiscovery, FlexibleEntraSource, FlexibleServerDiscovery};
use culprit_model::{
    AuthKind, EngineId, Environment,
    error::{Error, ErrorCode, Result},
    t,
};
use culprit_model::{Engine, Profile, Roster};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{AwsCloud, AzureCloud};
use culprit_model::cloud::aws;

mod paging;
use paging::AzureTransport;

const RESOURCE_GRAPH: &str =
    "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01";
/// Matches a search returns. Finding one more is how it knows `has_more`; it never counts the rest.
pub const DISCOVERY_LIMIT: usize = 20;
const MANAGEMENT: &str = "https://management.azure.com";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Cloud {
    #[default]
    Azure,
    Aws,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct DiscoveredDatabase {
    pub alias: String,
    #[serde(default)]
    pub cloud: Cloud,
    pub engine: EngineId,
    pub environment: Environment,
    /// Azure SQL or flexible server name, or RDS instance / Aurora cluster identifier.
    pub server: String,
    pub host: String,
    /// Empty when the engine connects without a default database (MySQL).
    pub database: String,
    pub location: String,
    /// Azure subscription id or AWS account id.
    pub subscription: String,
    pub resource_group: String,
    #[serde(default)]
    pub port: Option<u16>,
    /// The master user name (RDS); not a secret.
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    /// How the saved connection will sign in: Entra ID (Azure), AWS IAM, or a password set once.
    #[serde(default)]
    pub auth: AuthKind,
    /// The saved connection that already points at this database, if any.
    pub saved_as: Option<String>,
    /// The Workspace's review of what it will save.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub review: Option<ConnectionReview>,
    /// Opaque selection identifier issued for the desktop's current discovery preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub candidate_id: Option<String>,
}

/// A bounded discovery result. More matching resources may exist when collection stopped early.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default)]
pub struct DiscoveryResult {
    pub items: Vec<DiscoveredDatabase>,
    pub has_more: bool,
    pub warnings: Vec<String>,
}

/// Discovery reserved for inventory planning. Raw rows have no public accessor.
pub struct InventoryDiscovery(pub(crate) DiscoveryResult);

/// Nonblank targets with their owners admitted before any target policy is read.
pub struct InventoryTargets<'a> {
    pub items: Vec<(&'a DiscoveredDatabase, Engine)>,
    pub aws_owner: Option<String>,
}

#[derive(Clone, Copy)]
pub(crate) enum DiscoveryScope<'a> {
    Preview(&'a Roster),
    Inventory(&'a Roster),
}

impl<'a> DiscoveryScope<'a> {
    fn roster(self) -> &'a Roster {
        match self {
            Self::Preview(roster) | Self::Inventory(roster) => roster,
        }
    }

    fn requires_complete_coverage(self) -> bool {
        matches!(self, Self::Inventory(_))
    }
}

impl InventoryDiscovery {
    pub fn admit_targets(&self, roster: &Roster) -> Result<InventoryTargets<'_>> {
        self.0.admit_inventory_targets(roster)
    }
}

impl DiscoveryResult {
    pub fn require_complete_inventory(&self) -> Result<()> {
        if self.has_more || !self.warnings.is_empty() {
            let refused = Error::invalid(t!("onboarding.discovery_incomplete"));
            return Err(if self.warnings.is_empty() { refused } else { refused.with_hint(self.warnings.join("\n")) });
        }
        Ok(())
    }

    pub fn admit_inventory_targets(&self, roster: &Roster) -> Result<InventoryTargets<'_>> {
        self.require_complete_inventory()?;
        let items = self
            .items
            .iter()
            .filter(|row| !row.host.trim().is_empty())
            .map(|row| Ok((row, roster.require(&row.engine)?)))
            .collect::<Result<Vec<_>>>()?;

        let accounts: std::collections::BTreeSet<_> = items
            .iter()
            .map(|(row, _)| *row)
            .filter(|row| row.cloud == Cloud::Aws)
            .map(|row| row.subscription.as_str())
            .filter(|account| account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit()))
            .collect();
        let aws_owner = if accounts.len() == 1 { accounts.into_iter().next().map(str::to_owned) } else { None };
        Ok(InventoryTargets { items, aws_owner })
    }
}

#[derive(Deserialize)]
struct Row {
    server: String,
    database: String,
    location: String,
    #[serde(rename = "resourceGroup")]
    resource_group: String,
    #[serde(rename = "subscriptionId")]
    subscription: String,
    fqdn: Option<String>,
}

/// Every term must appear in the database or server name. Terms are restricted to identifier characters because they are embedded in a KQL query.
pub fn validate_terms(terms: &[String]) -> Result<()> {
    let ok = terms.len() <= 16
        && terms.iter().all(|t| {
            !t.is_empty()
                && t.len() <= 64
                && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        });
    if ok {
        return Ok(());
    }
    Err(Error::invalid(t!("engine.discover.bad_terms")))
}

fn query_for_type(terms: &[String], resource_type: &str) -> String {
    let filters: String =
        terms.iter().map(|t| format!("| where name contains '{t}' or server contains '{t}' ")).collect();
    format!(
        "resources \
         | where type =~ '{resource_type}/databases' and name !~ 'master' \
         | extend server = tostring(split(id, '/')[8]), serverId = tolower(substring(id, 0, indexof(tolower(id), '/databases/'))) \
         {filters}\
         | join kind=leftouter (resources | where type =~ '{resource_type}' \
             | project serverId = tolower(id), fqdn = tostring(properties.fullyQualifiedDomainName)) on serverId \
         | project id, server, database = name, location, resourceGroup, subscriptionId, fqdn \
         | order by database asc, server asc, id asc"
    )
}

/// One bounded Resource Graph page for exact resource lookups. Inventory discovery follows continuation tokens.
pub(crate) async fn resource_graph<T: serde::de::DeserializeOwned>(client: &AzureCloud, query: &str) -> Result<Vec<T>> {
    paging::resource_graph(client, query).await
}

/// Reads the settings that Resource Manager keeps beside one resource, with one sign-in for all of them.
pub(crate) struct ResourceSettings<'a> {
    client: &'a AzureCloud,
    token: culprit_model::Secret,
    id: &'a str,
    resource_type: &'a str,
}

impl<'a> ResourceSettings<'a> {
    pub(crate) async fn of(client: &'a AzureCloud, id: &'a str, resource_type: &'a str) -> Result<Self> {
        Ok(Self { client, token: client.token().await?, id, resource_type })
    }

    pub(crate) async fn read<T: serde::de::DeserializeOwned>(&self, child: &str, version: &str) -> Result<T> {
        let unreadable = || Error::new(ErrorCode::QueryFailed, t!("engine.discover.unreadable_resource"));
        let url = resource_url(self.id, child, self.resource_type, version).ok_or_else(unreadable)?;
        serde_json::from_value(self.client.arm(&url, &self.token).await?).map_err(|_| unreadable())
    }
}

pub(crate) async fn azure_in(
    client: &AzureCloud,
    terms: &[String],
    scope: DiscoveryScope<'_>,
) -> Result<DiscoveryResult> {
    paging::azure(client, terms, scope).await
}

#[derive(Deserialize)]
struct FlexibleServer {
    id: String,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    location: String,
    #[serde(rename = "resourceGroup")]
    resource_group: String,
    #[serde(rename = "subscriptionId")]
    subscription: String,
    fqdn: Option<String>,
    /// PostgreSQL: `Enabled` when Microsoft Entra ID sign-in is on.
    entra: Option<String>,
    admin: Option<String>,
    state: Option<String>,
}

fn flexible_query(kinds: &str) -> String {
    format!(
        "resources \
     | where type in~ ({kinds}) \
     | project id, name, type, location, resourceGroup, subscriptionId, \
         fqdn = tostring(properties.fullyQualifiedDomainName), \
         entra = tostring(properties.authConfig.activeDirectoryAuth), \
         admin = tostring(properties.administratorLogin), state = tostring(properties.state) \
     | order by name asc, id asc"
    )
}

fn system_database(profile: &Profile, service: FlexibleServerDiscovery, name: &str) -> bool {
    profile.system_databases().iter().chain(service.hidden_databases).any(|system| name.eq_ignore_ascii_case(system))
        || (service.skip_default && name == profile.default_database())
}

/// Resource ids from Resource Graph become Resource Manager URLs. Anything but the plain id of such a resource, or a child
/// that would lead away from it, is refused.
fn resource_url(id: &str, child: &str, resource_type: &str, version: &str) -> Option<String> {
    let provider = format!("/providers/{}/", resource_type.to_ascii_lowercase());
    let is_plain = |path: &str| {
        !path.contains("..")
            && path.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '(' | ')'))
    };
    let plain = id.starts_with("/subscriptions/")
        && is_plain(id)
        && is_plain(child)
        && id.to_ascii_lowercase().contains(&provider)
        && !version.is_empty()
        && version.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    plain.then(|| format!("{MANAGEMENT}{id}/{child}?api-version={version}"))
}

fn flexible_database(
    server: &FlexibleServer,
    profile: &Profile,
    service: AzureDiscovery,
    database: String,
    entra: bool,
) -> Result<DiscoveredDatabase> {
    let host = server
        .fqdn
        .clone()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| format!("{}.{}", server.name, service.host_suffix));
    let auth = authentication(Cloud::Azure, profile, &host, entra)?;
    Ok(DiscoveredDatabase {
        alias: String::new(),
        cloud: Cloud::Azure,
        engine: profile.id.clone(),
        environment: infer_environment(&format!("{database} {}", server.name)),
        server: server.name.clone(),
        host,
        database,
        location: server.location.clone(),
        subscription: server.subscription.clone(),
        resource_group: server.resource_group.clone(),
        port: profile.default_port(),
        user: if auth == AuthKind::ENTRA { None } else { server.admin.clone().filter(|a| !a.is_empty()) },
        region: None,
        auth,
        saved_as: None,
        review: None,
        candidate_id: None,
    })
}

#[derive(Debug)]
struct AmbiguousOwner;

/// A cloud service identifier is not an engine id. Two installed engines can
/// recognize the same service, in which case neither can claim this endpoint.
fn unique_owner(
    roster: &Roster,
    claims: impl Fn(&Profile) -> bool,
) -> std::result::Result<Option<Engine>, AmbiguousOwner> {
    let mut owners = roster.engines().filter(|owner| claims(owner.spec()));
    let first = owners.next();
    if owners.next().is_some() { Err(AmbiguousOwner) } else { Ok(first) }
}

fn azure_owner(roster: &Roster, resource_type: &str) -> std::result::Result<Option<Engine>, AmbiguousOwner> {
    unique_owner(roster, |profile| {
        profile.azure_discovery().is_some_and(|azure| azure.resource_type.eq_ignore_ascii_case(resource_type))
    })
}

/// Coverage includes excluded built-ins for inventory only. Selection always
/// uses the operation's own roster, even when another build knows the same tag.
fn azure_kinds(scope: DiscoveryScope<'_>, flexible: bool) -> BTreeSet<String> {
    let installed = scope.roster().engines().filter_map(|engine| engine.spec().azure_discovery());
    let inventory = scope
        .requires_complete_coverage()
        .then(culprit_portable_roster::inventory_services)
        .into_iter()
        .flatten()
        .filter_map(|service| service.azure.ok());
    installed
        .chain(inventory)
        .filter(|azure| azure.flexible.is_some() == flexible)
        .map(|azure| azure.resource_type.to_ascii_lowercase())
        .filter(|kind| {
            !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.'))
        })
        .collect()
}

fn discovery_profile(id: &EngineId, roster: &Roster) -> Option<&'static Profile> {
    roster.resolve(id).ok().map(|engine| engine.spec())
}

/// `shop` matches `shop-alp-db` but not `tenant_t_kjrshopbj3g236fv8_db`: plain terms match whole name segments, terms with separators match anywhere.
fn matches_term(name: &str, term: &str) -> bool {
    let term = term.to_ascii_lowercase();
    if term.contains(|c: char| !c.is_ascii_alphanumeric()) {
        return name.to_ascii_lowercase().contains(&term);
    }
    tokens(name).contains(&term)
}

fn tokens(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn infer_environment(text: &str) -> Environment {
    let t = tokens(text);
    let has = |words: &[&str]| t.iter().any(|x| words.contains(&x.as_str()));
    if has(&["prd", "prod", "production"]) {
        return Environment::Production;
    }
    if has(&["stg", "staging", "alp", "alpha", "uat", "preprod"]) {
        return Environment::Staging;
    }
    Environment::Development
}

/// `shop-alp-db` becomes `shop-alpha-db`; a database that also lives on a failover server gets `-failover`. On AWS the
/// instance or cluster identifier names the database better than its DBName, which is often just `postgres`.
fn alias_for(d: &DiscoveredDatabase, profile: Option<&Profile>) -> String {
    let default = d.database.is_empty() || profile.is_some_and(|profile| d.database == profile.default_database());
    let name = match d.cloud {
        Cloud::Azure if !default => &d.database,
        _ => &d.server,
    };
    let base: Vec<String> = tokens(name)
        .into_iter()
        .map(|t| match t.as_str() {
            "alp" => "alpha".to_string(),
            "prd" => "prod".to_string(),
            _ => t,
        })
        .collect();
    let mut alias = base.join("-");
    if d.server.to_ascii_lowercase().contains("failover") {
        alias.push_str("-failover");
    }
    alias.chars().take(64).collect()
}

fn assign_aliases(list: &mut [DiscoveredDatabase], roster: &Roster) {
    for d in list.iter_mut() {
        d.alias = alias_for(d, discovery_profile(&d.engine, roster));
    }
    let clashes: Vec<bool> =
        (0..list.len()).map(|i| list.iter().enumerate().any(|(j, o)| j != i && o.alias == list[i].alias)).collect();
    for (d, clash) in list.iter_mut().zip(clashes) {
        if !clash {
            continue;
        }
        let suffix = match (d.cloud, d.region.as_deref()) {
            (Cloud::Aws, Some(region)) => aws::region_short(region),
            _ => tokens(&d.server).join("-"),
        };
        d.alias = format!("{}-{}", d.alias, suffix).chars().take(64).collect();
    }
}

pub(crate) async fn aws_rds_in(
    client: &AwsCloud,
    regions: &[String],
    terms: &[String],
    scope: DiscoveryScope<'_>,
) -> Result<DiscoveryResult> {
    paging::aws_rds(client, regions, terms, scope).await
}

fn rds_owner(roster: &Roster, tag: &str) -> std::result::Result<Option<Engine>, AmbiguousOwner> {
    unique_owner(roster, |profile| profile.connection.cloud_discovery.is_some_and(|service| service.matches_rds(tag)))
}

fn tags(resource: &serde_json::Value) -> BTreeMap<String, String> {
    resource
        .get("TagList")
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
        .filter_map(|t| Some((t.get("Key")?.as_str()?.to_ascii_lowercase(), t.get("Value")?.as_str()?.to_string())))
        .collect()
}

/// An environment tag (`Environment`, `env`, `stage`) wins over what the names suggest.
fn rds_environment(names: &str, tags: &BTreeMap<String, String>) -> Environment {
    let tagged = ["environment", "env", "stage"].iter().find_map(|k| tags.get(*k));
    match tagged {
        Some(value) => match infer_environment(value) {
            Environment::Development
                if !matches!(value.to_ascii_lowercase().as_str(), "dev" | "development" | "test") =>
            {
                infer_environment(names)
            }
            environment => environment,
        },
        None => infer_environment(names),
    }
}

fn str_of<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str()).filter(|s| !s.is_empty())
}

/// Resolve both a discovery recommendation and a reviewed target from the same
/// admitted profile. A remote token flag alone never authorizes a credential.
pub fn authentication(cloud: Cloud, profile: &Profile, host: &str, token_enabled: bool) -> Result<AuthKind> {
    let service = profile.connection.cloud_discovery.ok_or(culprit_model::EngineRefusal::InvalidSource)?;
    let refused = |key| Error::invalid(culprit_model::TextSpec { key, args: &[] }.render());
    let auth = match cloud {
        Cloud::Azure => {
            let azure = service.azure.map_err(refused)?;
            let token_host = culprit_model::authentication_endpoint::entra_host_allowed_for_suffixes(
                host,
                profile.entra_allowed_host_suffixes(),
            );
            if azure.flexible.is_none() {
                if !token_host {
                    return Err(Error::invalid(t!("engine.credentials.auth_unavailable")));
                }
                AuthKind::ENTRA
            } else if token_enabled && token_host && profile.supports_auth_kind(AuthKind::ENTRA.as_str()) {
                AuthKind::ENTRA
            } else {
                AuthKind::PASSWORD
            }
        }
        Cloud::Aws => {
            service.rds.map_err(refused)?;
            if token_enabled
                && profile.supports_auth_kind(AuthKind::AWS_IAM.as_str())
                && culprit_model::authentication_endpoint::aws_iam_host_allowed(host)
            {
                AuthKind::AWS_IAM
            } else {
                AuthKind::PASSWORD
            }
        }
    };
    profile.require_auth_kind(auth.as_str(), &t!("engine.credentials.auth_unavailable"))?;
    Ok(auth)
}

/// What one page of AWS's answer lists.
#[derive(Default)]
struct RdsRows {
    found: Vec<DiscoveredDatabase>,
    /// The server and the database of each one that AWS gives no address, such as one that is still being created.
    without_address: Vec<(String, String)>,
}

/// Rows for one region's `describe-db-instances` and `describe-db-clusters` output. Aurora members are reached through their
/// cluster's writer and reader endpoints rather than one by one. `profile_for` gets no host for a database without one.
fn rds_rows(
    region: &str,
    account: &str,
    instances: &serde_json::Value,
    clusters: &serde_json::Value,
    mut profile_for: impl FnMut(&str, &str, Option<&str>, Option<&str>) -> Option<&'static Profile>,
) -> Result<RdsRows> {
    let mut out = RdsRows::default();
    let row = |server: &str,
               profile: &Profile,
               host: &str,
               port: Option<u64>,
               db: Option<&str>,
               user: Option<&str>,
               iam: bool,
               environment: Environment|
     -> Result<DiscoveredDatabase> {
        Ok(DiscoveredDatabase {
            alias: String::new(),
            cloud: Cloud::Aws,
            engine: profile.id.clone(),
            environment,
            server: server.to_string(),
            host: host.to_string(),
            database: db.unwrap_or(profile.default_database()).to_string(),
            location: region.to_string(),
            subscription: account.to_string(),
            resource_group: String::new(),
            port: port.and_then(|p| u16::try_from(p).ok()),
            user: user.map(str::to_string),
            region: Some(region.to_string()),
            auth: authentication(Cloud::Aws, profile, host, iam)?,
            saved_as: None,
            review: None,
            candidate_id: None,
        })
    };
    for i in instances.get("DBInstances").and_then(|x| x.as_array()).into_iter().flatten() {
        if str_of(i, "DBClusterIdentifier").is_some() {
            continue;
        }
        let (Some(id), Some(tag)) = (str_of(i, "DBInstanceIdentifier"), str_of(i, "Engine")) else {
            continue;
        };
        let endpoint = i.get("Endpoint");
        let host = endpoint.and_then(|endpoint| str_of(endpoint, "Address"));
        let db = str_of(i, "DBName");
        let Some(profile) = profile_for(tag, id, db, host) else { continue };
        let Some(host) = host else {
            out.without_address.push((id.into(), db.unwrap_or(profile.default_database()).into()));
            continue;
        };
        let environment = rds_environment(&format!("{id} {}", db.unwrap_or_default()), &tags(i));
        let iam = i.get("IAMDatabaseAuthenticationEnabled").and_then(|b| b.as_bool()).unwrap_or(false);
        out.found.push(row(
            id,
            profile,
            host,
            endpoint.and_then(|endpoint| endpoint.get("Port")?.as_u64()),
            db,
            str_of(i, "MasterUsername"),
            iam,
            environment,
        )?);
    }
    for c in clusters.get("DBClusters").and_then(|x| x.as_array()).into_iter().flatten() {
        let (Some(id), Some(tag)) = (str_of(c, "DBClusterIdentifier"), str_of(c, "Engine")) else {
            continue;
        };
        let db = str_of(c, "DatabaseName");
        let reader = format!("{id}-reader");
        let (writers, readers) = (str_of(c, "Endpoint"), str_of(c, "ReaderEndpoint"));
        // Not every cluster has both addresses. With one of them it can be watched.
        if writers.or(readers).is_none() {
            if let Some(profile) = profile_for(tag, id, db, None) {
                out.without_address.push((id.into(), db.unwrap_or(profile.default_database()).into()));
            }
            continue;
        }
        for (host, name) in [(writers, id), (readers, reader.as_str())] {
            let Some(host) = host else { continue };
            let Some(profile) = profile_for(tag, name, db, Some(host)) else { continue };
            let environment = rds_environment(&format!("{id} {}", db.unwrap_or_default()), &tags(c));
            let iam = c.get("IAMDatabaseAuthenticationEnabled").and_then(|b| b.as_bool()).unwrap_or(false);
            let port = c.get("Port").and_then(|p| p.as_u64());
            let user = str_of(c, "MasterUsername");
            out.found.push(row(name, profile, host, port, db, user, iam, environment)?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use culprit_model::{AuthKind, Environment, error::ErrorCode};

    use super::*;
    use culprit_portable_roster::engine_ids;

    fn db(server: &str, database: &str) -> DiscoveredDatabase {
        DiscoveredDatabase {
            alias: String::new(),
            cloud: Cloud::Azure,
            engine: engine_ids::MSSQL,
            environment: infer_environment(&format!("{database} {server}")),
            server: server.into(),
            host: format!("{server}.database.windows.net"),
            database: database.into(),
            location: "westeurope".into(),
            subscription: "s".into(),
            resource_group: "rg".into(),
            port: Some(1433),
            user: None,
            region: None,
            auth: AuthKind::ENTRA,
            saved_as: None,
            review: None,
            candidate_id: None,
        }
    }

    #[ts_rs::writer]
    #[test]
    fn export_discovery_bindings() {
        let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") else { return };
        let config = ts_rs::Config::new().with_out_dir(&directory);
        Cloud::export(&config).unwrap();
        DiscoveredDatabase::export(&config).unwrap();
        DiscoveryResult::export(&config).unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            std::path::Path::new(&directory).join("discovery.json"),
            serde_json::to_string_pretty(&serde_json::json!({"result_limit": DISCOVERY_LIMIT})).unwrap() + "\n",
        )
        .unwrap();
    }

    #[test]
    fn aliases_and_environments() {
        let mut list = vec![
            db("sql-acme-alp", "shop-alp-db"),
            db("sql-acme-prd", "shop-prd-db"),
            db("sql-acme-prd-failover", "shop-prd-db"),
        ];
        assign_aliases(&mut list, &culprit_portable_roster::builtin_roster());
        assert_eq!(list[0].alias, "shop-alpha-db");
        assert_eq!(list[0].environment, Environment::Staging);
        assert_eq!(list[1].alias, "shop-prod-db");
        assert_eq!(list[1].environment, Environment::Production);
        assert_eq!(list[2].alias, "shop-prod-db-failover");
    }

    #[test]
    fn terms_match_whole_segments() {
        assert!(matches_term("shop-alp-db", "shop"));
        assert!(matches_term("shop-alp-db", "alp"));
        assert!(!matches_term("tenant_t_kjrshopbj3g236fv8_db", "shop"));
        assert!(matches_term("sql-acme-alp", "acme-alp"));
    }

    const INSTANCES: &str = r#"{"DBInstances": [
        {"DBInstanceIdentifier": "shop-prod-db", "Engine": "postgres", "DBName": "shop", "MasterUsername": "app",
         "Endpoint": {"Address": "shop-prod-db.abc123.us-east-1.rds.amazonaws.com", "Port": 5432},
         "IAMDatabaseAuthenticationEnabled": true, "TagList": []},
        {"DBInstanceIdentifier": "events", "Engine": "mysql", "MasterUsername": "admin",
         "Endpoint": {"Address": "events.abc123.us-east-1.rds.amazonaws.com", "Port": 3306},
         "IAMDatabaseAuthenticationEnabled": false, "TagList": [{"Key": "Environment", "Value": "staging"}]},
        {"DBInstanceIdentifier": "ledger", "Engine": "oracle-ee",
         "Endpoint": {"Address": "ledger.abc123.us-east-1.rds.amazonaws.com", "Port": 1521}},
        {"DBInstanceIdentifier": "orders-instance-1", "Engine": "aurora-postgresql", "DBClusterIdentifier": "orders",
         "Endpoint": {"Address": "orders-instance-1.abc123.us-east-1.rds.amazonaws.com", "Port": 5432}},
        {"DBInstanceIdentifier": "reports", "Engine": "sqlserver-se", "MasterUsername": "admin",
         "Endpoint": {"Address": "reports.abc123.us-east-1.rds.amazonaws.com", "Port": 1433},
         "IAMDatabaseAuthenticationEnabled": true}
    ]}"#;

    const CLUSTERS: &str = r#"{"DBClusters": [
        {"DBClusterIdentifier": "orders", "Engine": "aurora-postgresql", "DatabaseName": "orders", "MasterUsername": "app",
         "Endpoint": "orders.cluster-abc123.us-east-1.rds.amazonaws.com",
         "ReaderEndpoint": "orders.cluster-ro-abc123.us-east-1.rds.amazonaws.com", "Port": 5432,
         "IAMDatabaseAuthenticationEnabled": true, "TagList": [{"Key": "env", "Value": "prod"}]}
    ]}"#;

    fn rows(region: &str) -> Vec<DiscoveredDatabase> {
        let roster = culprit_portable_roster::builtin_roster();
        rds_rows(
            region,
            "111122223333",
            &serde_json::from_str(INSTANCES).unwrap(),
            &serde_json::from_str(CLUSTERS).unwrap(),
            |tag, _, _, _| rds_owner(&roster, tag).unwrap().map(|engine| engine.spec()),
        )
        .unwrap()
        .found
    }

    #[test]
    fn rds_recommendations_follow_the_admitted_authentication_policy_for_instances_and_clusters() {
        let builtin = culprit_portable_roster::builtin_roster();
        let postgres = builtin.require(&engine_ids::POSTGRES).unwrap().spec();
        let without_iam = builtin.require(&engine_ids::MSSQL).unwrap().spec().connection;
        let restricted: &'static Profile = Box::leak(Box::new(Profile { connection: without_iam, ..*postgres }));
        let roster = Roster::new([restricted], &[]).unwrap();
        let list = rds_rows(
            "us-east-1",
            "111122223333",
            &serde_json::from_str(INSTANCES).unwrap(),
            &serde_json::from_str(CLUSTERS).unwrap(),
            |tag, _, _, _| {
                let owner = rds_owner(&builtin, tag).unwrap()?;
                discovery_profile(&owner.id(), &roster)
            },
        )
        .unwrap()
        .found;
        assert_eq!(list.len(), 3);
        for row in list {
            assert_eq!(row.engine, engine_ids::POSTGRES);
            assert_eq!(row.auth, AuthKind::PASSWORD);
            assert_eq!(authentication(Cloud::Aws, postgres, &row.host, true).unwrap(), AuthKind::AWS_IAM);
            assert_eq!(authentication(Cloud::Aws, postgres, &row.host, false).unwrap(), AuthKind::PASSWORD);
        }
        assert_eq!(authentication(Cloud::Aws, postgres, "orders.example", true).unwrap(), AuthKind::PASSWORD);
    }

    #[test]
    fn rds_instances_and_aurora_clusters_become_rows() {
        let list = rows("us-east-1");
        let names: Vec<&str> = list.iter().map(|d| d.server.as_str()).collect();
        assert_eq!(names, vec!["shop-prod-db", "events", "reports", "orders", "orders-reader"]);

        let shop = &list[0];
        assert_eq!(
            (shop.engine.clone(), shop.auth.clone(), shop.port),
            (engine_ids::POSTGRES, AuthKind::AWS_IAM, Some(5432))
        );
        assert_eq!((shop.database.as_str(), shop.user.as_deref()), ("shop", Some("app")));
        assert_eq!(shop.environment, Environment::Production);
        assert_eq!(shop.region.as_deref(), Some("us-east-1"));
        assert_eq!(shop.subscription, "111122223333");

        let events = &list[1];
        assert_eq!(
            (events.engine.clone(), events.auth.clone(), events.database.as_str()),
            (engine_ids::MYSQL, AuthKind::PASSWORD, "")
        );
        assert_eq!(events.environment, Environment::Staging, "the Environment tag wins");

        let reports = &list[2];
        assert_eq!(
            (reports.engine.clone(), reports.auth.clone(), reports.database.as_str()),
            (engine_ids::MSSQL, AuthKind::PASSWORD, "master")
        );

        let reader = &list[4];
        assert_eq!(reader.host, "orders.cluster-ro-abc123.us-east-1.rds.amazonaws.com");
        assert_eq!(reader.environment, Environment::Production, "the env tag says prod");
    }

    #[test]
    fn same_names_in_two_regions_get_region_suffixes() {
        let mut list: Vec<DiscoveredDatabase> = rows("us-east-1").into_iter().chain(rows("eu-central-1")).collect();
        assign_aliases(&mut list, &culprit_portable_roster::builtin_roster());
        let aliases: Vec<&str> = list.iter().map(|d| d.alias.as_str()).collect();
        assert!(aliases.contains(&"shop-prod-db-use1") && aliases.contains(&"shop-prod-db-euc1"), "{aliases:?}");
        assert!(aliases.contains(&"orders-reader-euc1"));
        let mut single = rows("us-east-1");
        assign_aliases(&mut single, &culprit_portable_roster::builtin_roster());
        assert_eq!(single[0].alias, "shop-prod-db");
    }

    #[tokio::test]
    async fn bad_regions_are_rejected_before_calling_aws() {
        let roster = culprit_portable_roster::builtin_roster();
        let e = aws_rds_in(
            &crate::test_support::aws(),
            &["us-east-1 --profile x".into()],
            &[],
            DiscoveryScope::Preview(&roster),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn terms_are_restricted() {
        assert!(validate_terms(&["shop".into(), "alp".into()]).is_ok());
        assert!(validate_terms(&["shop' | project secrets".into()]).is_err());
    }
}
