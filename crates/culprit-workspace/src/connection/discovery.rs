//! Convert discovered Azure and RDS resources into locally saved connection profiles and static collector targets.

use super::*;
use culprit_model::connection_security::ConnectionReview;
use culprit_model::{
    AuthKind, Roster,
    cloud::aws,
    error::{Error, Result},
    t,
};

use crate::ImportSelection;

pub(crate) struct ResolvedCloudTarget {
    pub auth: AuthKind,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub options: std::collections::BTreeMap<String, String>,
}

/// Resolve authentication, default port, and verified TLS options for a cloud-discovered database without wildcards.
pub(crate) fn resolve_cloud_target_in(
    d: &DiscoveredDatabase,
    profile: &culprit_model::Profile,
) -> Result<ResolvedCloudTarget> {
    let mut options = std::collections::BTreeMap::new();
    let default_port = profile.default_port();
    let (auth, user) = match d.cloud {
        discover::Cloud::Azure => match d.engine.as_str() {
            "mssql" => (AuthKind::ENTRA, None),
            "postgres" | "mysql" => {
                let auth = if d.auth == AuthKind::ENTRA
                    && culprit_model::authentication_endpoint::entra_host_allowed_for_suffixes(
                        &d.host,
                        profile.entra_allowed_host_suffixes(),
                    ) {
                    AuthKind::ENTRA
                } else {
                    AuthKind::PASSWORD
                };
                let user = if auth == AuthKind::ENTRA { None } else { d.user.clone() };
                (auth, user)
            }
            "yugabyte" => return Err(Error::invalid(t!("engine.connection.yugabyte_not_azure"))),
            "clickhouse" => return Err(Error::invalid(t!("provider.clickhouse.auth"))),
            "sqlite" => return Err(Error::invalid(t!("engine.connstr.sqlite_path"))),
            _ => return Err(culprit_model::EngineRefusal::unknown(d.engine.as_str()).into()),
        },
        discover::Cloud::Aws => {
            if let Some(region) = d.region.as_deref().filter(|r| aws::valid_region(r)) {
                options.insert("region".into(), region.to_string());
            }
            let auth = culprit_cloud::discovery::rds_authentication(profile, &d.host, d.auth == AuthKind::AWS_IAM);
            match d.engine.as_str() {
                "postgres" | "mysql" | "mssql" => {}
                "yugabyte" => return Err(Error::invalid(t!("engine.connection.yugabyte_not_rds"))),
                "clickhouse" => return Err(Error::invalid(t!("provider.clickhouse.auth"))),
                "sqlite" => return Err(Error::invalid(t!("engine.connstr.sqlite_path"))),
                _ => return Err(culprit_model::EngineRefusal::unknown(d.engine.as_str()).into()),
            }
            (auth, d.user.clone())
        }
    };
    let security = profile.connection_security().ok_or(culprit_model::EngineRefusal::InvalidSource)?;
    options.insert(security.mode_option, security.default_mode);
    if d.cloud == discover::Cloud::Aws {
        options.insert(security.ca_option, aws::RDS_CA.into());
    }
    Ok(ResolvedCloudTarget { auth, port: d.port.or(default_port), user, options })
}

fn prepare_discovered_in(d: &DiscoveredDatabase, roster: &Roster) -> Result<(StoredConnection, ConnectionReview)> {
    let engine = roster.require(&d.engine)?;
    let resolved = resolve_cloud_target_in(d, engine.spec())?;
    let stored = StoredConnection {
        id: String::new(),
        generation: String::new(),
        engine: d.engine.clone(),
        environment: d.environment,
        host: d.host.clone(),
        port: resolved.port,
        database: Some(d.database.clone()).filter(|db| !db.is_empty()),
        user: resolved.user,
        auth: resolved.auth,
        password_env: None,
        password_account: None,
        options: resolved.options,
        ssh: None,
        agent: None,
        query_log: None,
        no_query_log: false,
    };
    let spec = stored.spec();
    let mut review = ResolvedConnection::open(&spec, engine)?.review(false, false)?;
    if d.port.is_none() {
        review.default_port = stored.port;
    }
    Ok((stored, review))
}

impl Connections<'_> {
    /// Azure SQL and Azure Database for PostgreSQL / MySQL flexible-server databases the signed-in Azure CLI account can see,
    /// marked with the saved connection that already points at each.
    pub async fn discover_azure(&self, terms: &[String]) -> Result<DiscoveryResult> {
        self.discover(discover::Cloud::Azure, &[], terms).await
    }

    /// RDS instances and Aurora clusters the signed-in AWS CLI can see (all enabled regions when `regions` is empty).
    pub async fn discover_aws(&self, regions: &[String], terms: &[String]) -> Result<DiscoveryResult> {
        self.discover(discover::Cloud::Aws, regions, terms).await
    }

    async fn discover(&self, cloud: discover::Cloud, regions: &[String], terms: &[String]) -> Result<DiscoveryResult> {
        let request = culprit_cloud::DiscoveryRequest { terms: terms.to_vec(), regions: regions.to_vec() };
        let mut found = self.cloud.discover_in(cloud, &request, self.roster).await?;
        self.mark_saved(&mut found.items)?;
        Ok(found)
    }

    fn mark_saved(&self, found: &mut [DiscoveredDatabase]) -> Result<()> {
        let saved = self.store.list()?;
        for d in found {
            d.review = prepare_discovered_in(d, self.roster).ok().map(|(_, review)| review);
            d.saved_as = saved
                .iter()
                .find(|(_, c)| {
                    c.host.eq_ignore_ascii_case(&d.host)
                        && c.database.as_deref().unwrap_or_default().eq_ignore_ascii_case(&d.database)
                })
                .map(|(name, _)| name.clone());
        }
        Ok(())
    }

    pub fn preview_discoveries(&self, mut result: DiscoveryResult) -> Result<DiscoveryResult> {
        result.items.retain(|row| self.roster.resolve(&row.engine).is_ok());
        self.pending_discoveries.publish(&mut result.items, preview_changed, |row, id| {
            row.candidate_id = None;
            let (stored, review) = prepare_discovered_in(row, self.roster).ok()?;
            row.review = Some(review);
            row.candidate_id = Some(id);
            Some(stored)
        })?;
        Ok(result)
    }

    pub fn save_reviewed_discoveries(&self, choices: &[ImportSelection]) -> Result<Vec<ConnectionInfo>> {
        self.pending_discoveries.select(choices, preview_changed, |rows, retire| self.save_reviewed_rows(rows, retire))
    }

    /// Save a discovered database. Azure SQL: Entra ID. Azure flexible servers: Entra ID when the server allows it, otherwise
    /// the admin login with its password set later. AWS: IAM when the instance allows it, otherwise password auth with the
    /// password set later (`set_password`). Nothing secret is stored here.
    pub fn add_discovered(&self, d: &DiscoveredDatabase) -> Result<ConnectionInfo> {
        let mut saved = self.add_discoveries(std::iter::once(d))?;
        Ok(saved.pop().expect("the batch saved one row"))
    }

    pub fn add_discoveries<'a>(
        &self,
        items: impl IntoIterator<Item = &'a DiscoveredDatabase>,
    ) -> Result<Vec<ConnectionInfo>> {
        let rows = items
            .into_iter()
            .map(|candidate| {
                let (stored, _) = prepare_discovered_in(candidate, self.roster)?;
                Ok((candidate.alias.clone(), stored))
            })
            .collect::<Result<Vec<_>>>()?;
        self.save_reviewed_rows(rows, &mut || {})
    }
}

fn preview_changed() -> Error {
    Error::invalid(t!("engine.discovery.preview_changed"))
}

#[cfg(test)]
mod tests {
    use culprit_model::{AuthKind, Environment};
    use culprit_portable_roster::engine_ids;

    use super::*;
    use crate::Workspace;
    use culprit_model::connection_security::ReviewedTlsMode;

    #[test]
    fn discovered_routes_show_the_same_tls_policy_that_is_saved() {
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        for cloud in [discover::Cloud::Azure, discover::Cloud::Aws] {
            for (engine, mode_key, mode, ca_key, label_key) in [
                (
                    engine_ids::MSSQL,
                    "encrypt",
                    "true",
                    "trustServerCertificateCA",
                    "ui.connection_security.mode.required",
                ),
                (
                    engine_ids::POSTGRES,
                    "sslmode",
                    "verify-full",
                    "sslrootcert",
                    "ui.connection_security.mode.verify_identity",
                ),
                (
                    engine_ids::MYSQL,
                    "ssl-mode",
                    "VERIFY_IDENTITY",
                    "ssl-ca",
                    "ui.connection_security.mode.verify_identity",
                ),
            ] {
                let alias = format!("{cloud:?}-{engine}");
                let (host, auth) = match cloud {
                    discover::Cloud::Aws => ("orders.abc123.us-east-1.rds.amazonaws.com".into(), AuthKind::AWS_IAM),
                    discover::Cloud::Azure => {
                        let suffix = match engine.as_str() {
                            "mssql" => "database.windows.net",
                            "postgres" => "postgres.database.azure.com",
                            "mysql" => "mysql.database.azure.com",
                            _ => unreachable!(),
                        };
                        (format!("orders.{suffix}"), AuthKind::ENTRA)
                    }
                };
                let mut candidate = DiscoveredDatabase {
                    alias: alias.clone(),
                    cloud,
                    engine: engine.clone(),
                    environment: Environment::Development,
                    server: "orders".into(),
                    host,
                    database: "orders".into(),
                    location: String::new(),
                    subscription: String::new(),
                    resource_group: String::new(),
                    port: None,
                    user: Some("reader".into()),
                    region: (cloud == discover::Cloud::Aws).then(|| "us-west-2".into()),
                    auth,
                    saved_as: None,
                    review: None,
                    candidate_id: None,
                };
                ws.connections().mark_saved(std::slice::from_mut(&mut candidate)).unwrap();
                let review = candidate.review.as_ref().unwrap();
                assert_eq!(
                    review.tls_mode,
                    ReviewedTlsMode::Default { id: mode.into(), label_key: label_key.into(), local: false }
                );
                assert!(!review.source_tls_not_imported);
                assert!(!review.weaker_than_default);
                assert_eq!(review.bundled_rds_ca, cloud == discover::Cloud::Aws);
                assert_eq!(
                    review.ca_extends_default_roots,
                    cloud == discover::Cloud::Aws && engine == engine_ids::MSSQL
                );
                assert_eq!(review.aws_region.as_deref(), (cloud == discover::Cloud::Aws).then_some("us-west-2"));
                let owner = ws.roster().require(&engine).unwrap();
                assert_eq!(review.default_port, owner.spec().default_port());
                let mut request = candidate.clone();
                request.review.as_mut().unwrap().tls_mode = ReviewedTlsMode::NotApplicable;
                ws.connections().add_discoveries([&request]).unwrap();
                let stored = Store::new(ws.paths()).get(&alias).unwrap();
                let spec = stored.spec();
                let resolved = culprit_core::ResolvedConnection::open(&spec, owner).unwrap();
                let mut saved_review = resolved.review(false, false).unwrap();
                saved_review.default_port = stored.port;
                assert_eq!(review, &saved_review);
                assert_eq!(stored.options[mode_key], mode);
                #[cfg(all(feature = "connection-tls-tests", debug_assertions))]
                {
                    assert_eq!(crate::connection::native_tls_mode(&stored.spec()), mode);
                    #[cfg(feature = "auth-aws")]
                    if cloud == discover::Cloud::Aws {
                        let mut spec = stored.spec();
                        ws.connections().materialize_certificates(&mut spec).unwrap();
                        let path = std::path::Path::new(spec.option(ca_key).unwrap());
                        assert_eq!(path.file_name().unwrap(), "rds-global-bundle.pem");
                        assert_eq!(std::fs::read(path).unwrap(), culprit_auth_aws::rds_ca_bundle());
                        spec.token = Some("offline-fixture-token".into());
                        assert!(crate::connection::native_tls_uses_configured_ca(&spec));
                    }
                }
                assert_eq!(
                    stored.options.get(ca_key).map(String::as_str),
                    (cloud == discover::Cloud::Aws).then_some("rds")
                );
            }
        }
    }
}

#[cfg(test)]
mod preview_tests {
    use culprit_model::{AuthKind, Environment};

    use super::*;
    use crate::Workspace;
    use serde_json::json;

    fn rds_candidate() -> DiscoveredDatabase {
        serde_json::from_value(json!({
            "alias":"orders", "cloud":"aws", "engine":"postgres", "environment":"development",
            "server":"orders", "host":"orders.abc123.us-east-1.rds.amazonaws.com", "database":"orders",
            "location":"region", "subscription":"account", "resource_group":"group",
            "user":"reader", "region":"us-west-2", "auth":"aws-iam", "saved_as":null
        }))
        .unwrap()
    }

    #[test]
    fn discovery_policy_admits_declared_cloud_targets_without_comparing_engine_names() {
        static OTHER: culprit_model::EngineId = culprit_model::EngineId::from_static("alternate-owner");
        let roster = culprit_portable_roster::builtin_roster();
        let mut candidate = rds_candidate();
        let profile = roster.require(&candidate.engine).unwrap().spec();
        let other = culprit_model::Profile { id: &OTHER, ..*profile };
        candidate.engine = OTHER.clone();
        let resolved = resolve_cloud_target_in(&candidate, &other).unwrap();
        assert_eq!(resolved.auth, AuthKind::AWS_IAM);
        candidate.cloud = discover::Cloud::Azure;
        candidate.host = "orders.postgres.database.azure.com".into();
        candidate.auth = AuthKind::ENTRA;
        let resolved = resolve_cloud_target_in(&candidate, &other).unwrap();
        assert_eq!(resolved.auth, AuthKind::ENTRA);
        assert!(resolved.user.is_none());
        candidate.host = "orders.example".into();
        let resolved = resolve_cloud_target_in(&candidate, &other).unwrap();
        assert_eq!(resolved.auth, AuthKind::PASSWORD);
        assert_eq!(resolved.user.as_deref(), Some("reader"));
    }

    #[test]
    fn discovery_policy_never_overrides_an_unsupported_azure_target() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut candidate = rds_candidate();
        candidate.cloud = discover::Cloud::Azure;
        candidate.engine = culprit_portable_roster::engine_ids::MSSQL;
        candidate.host = "orders.database.windows.net".into();
        candidate.auth = AuthKind::ENTRA;
        let owner = roster.require(&candidate.engine).unwrap().spec();
        let unsupported = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap().spec();
        let restricted = culprit_model::Profile { connection: unsupported.connection, ..*owner };
        assert!(resolve_cloud_target_in(&candidate, &restricted).is_err());
    }

    #[test]
    fn an_iam_recommendation_is_checked_against_the_current_profile_and_endpoint() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut candidate = rds_candidate();
        let profile = roster.require(&candidate.engine).unwrap().spec();
        let restricted = culprit_model::Profile {
            connection: roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().spec().connection,
            ..*profile
        };
        let resolve = |row: &DiscoveredDatabase, profile| resolve_cloud_target_in(row, profile).unwrap().auth;
        assert_eq!(resolve(&candidate, profile), AuthKind::AWS_IAM);
        assert_eq!(resolve(&candidate, &restricted), AuthKind::PASSWORD);
        candidate.host = "orders.example".into();
        assert_eq!(resolve(&candidate, profile), AuthKind::PASSWORD);
    }

    fn rds_preview(ws: &Workspace) -> DiscoveredDatabase {
        ws.connections()
            .preview_discoveries(DiscoveryResult { items: vec![rds_candidate()], ..Default::default() })
            .unwrap()
            .items
            .pop()
            .unwrap()
    }

    fn select(row: &DiscoveredDatabase, alias: &str) -> ImportSelection {
        ImportSelection {
            candidate_id: row.candidate_id.clone().unwrap(),
            alias: alias.into(),
            environment: Environment::Staging,
        }
    }

    #[test]
    fn desktop_discovery_refuses_raw_routes_unknown_expired_and_consumed_ids() {
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let original = rds_preview(&ws);
        let id = original.candidate_id.as_ref().unwrap();
        for (field, value) in [("cloud", json!("azure")), ("host", json!("changed.example")), ("port", json!(9876))] {
            let mut raw = serde_json::to_value(&original).unwrap();
            raw[field] = value.clone();
            assert!(serde_json::from_value::<ImportSelection>(raw).is_err());
            let mut forged = json!({"candidate_id":id, "alias":"orders", "environment":"staging"});
            forged[field] = value;
            assert!(serde_json::from_value::<ImportSelection>(forged).is_err());
        }
        let forged = ImportSelection { candidate_id: "unissued".into(), ..select(&original, "forged") };
        assert!(ws.connections().save_reviewed_discoveries(&[select(&original, "legitimate"), forged]).is_err());
        assert!(ws.connections().list().unwrap().is_empty());

        let current = rds_preview(&ws);
        assert!(ws.connections().save_reviewed_discoveries(&[select(&original, "stale")]).is_err());
        ws.pending_discoveries.expire();
        assert!(ws.connections().save_reviewed_discoveries(&[select(&current, "expired")]).is_err());
        assert!(ws.connections().list().unwrap().is_empty());

        let current = rds_preview(&ws);
        assert!(ws.connections().save_reviewed_imports(&[select(&current, "wrong-preview")]).is_err());
        ws.connections().save_reviewed_discoveries(&[select(&current, "confirmed")]).unwrap();
        let stored = ws.store.get("confirmed").unwrap();
        assert_eq!((stored.host, stored.port, stored.auth), (current.host.clone(), Some(5432), AuthKind::AWS_IAM));
        assert_eq!(stored.options["sslrootcert"], "rds");
        assert_eq!(stored.options["sslmode"], "verify-full");
        assert_eq!(stored.options["region"], "us-west-2");
        assert_eq!(stored.environment, Environment::Staging);
        assert!(ws.connections().save_reviewed_discoveries(&[select(&current, "replay")]).is_err());
        assert_eq!(ws.connections().list().unwrap().len(), 1);
    }

    #[test]
    fn report_cleanup_failure_returns_a_committed_batch_and_retires_all_ids() {
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let legacy = ws.paths().reports_dir("first");
        std::fs::create_dir_all(&legacy).unwrap();
        let removed = ws.paths().removed_reports_dir();
        std::fs::create_dir_all(removed.parent().unwrap()).unwrap();
        std::fs::write(&removed, "blocks the move").unwrap();

        let mut second = rds_candidate();
        second.database = "items".into();
        let rows = ws
            .connections()
            .preview_discoveries(DiscoveryResult { items: vec![rds_candidate(), second], ..Default::default() })
            .unwrap()
            .items;
        let saved = ws
            .connections()
            .save_reviewed_discoveries(&[select(&rows[0], "first"), select(&rows[1], "second")])
            .unwrap();
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[0].save_warning, Some(crate::ConnectionSaveWarning::LegacyReportsNotMoved));
        assert_eq!(saved[1].save_warning, None);
        assert_eq!(ws.store.get("first").unwrap().database.as_deref(), Some("orders"));
        assert_eq!(ws.store.get("second").unwrap().database.as_deref(), Some("items"));
        assert!(legacy.is_dir());
        for row in &rows {
            assert!(ws.connections().save_reviewed_discoveries(&[select(row, "replay")]).is_err());
        }
    }
}
