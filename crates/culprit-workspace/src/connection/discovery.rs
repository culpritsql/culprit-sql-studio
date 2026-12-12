//! Convert discovered Azure and RDS resources into locally saved connection profiles and static collector targets.
use super::*;
use culprit_core::connection_security::ConnectionReview;
#[cfg(test)]
use culprit_core::engine_ids;

use crate::{ImportSelection, connection_preview::PendingPreview};

pub(crate) struct ResolvedCloudTarget {
    pub auth: AuthKind,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub options: std::collections::BTreeMap<String, String>,
}

/// Resolve authentication, default port, and verified TLS options for a cloud-discovered database without wildcards.
pub(crate) fn resolve_cloud_target_in(
    d: &DiscoveredDatabase,
    profile: &culprit_core::Profile,
) -> Result<ResolvedCloudTarget> {
    let mut options = std::collections::BTreeMap::new();
    let default_port = profile.default_port();
    let (auth, user) = match d.cloud {
        discover::Cloud::Azure => match d.engine.as_str() {
            "mssql" => (AuthKind::ENTRA, None),
            "postgres" | "mysql" => {
                let auth = if d.auth == AuthKind::ENTRA
                    && culprit_core::connection::entra_host_allowed_for_suffixes(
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
            _ => return Err(culprit_core::EngineRefusal::unknown(d.engine.as_str()).into()),
        },
        discover::Cloud::Aws => {
            if let Some(region) = d.region.as_deref().filter(|r| aws::valid_region(r)) {
                options.insert("region".into(), region.to_string());
            }
            let iam_allowed = d.auth == AuthKind::AWS_IAM
                && matches!(d.engine.as_str(), "postgres" | "mysql")
                && culprit_core::aws_iam_host_allowed(&d.host);
            let auth = if iam_allowed { AuthKind::AWS_IAM } else { AuthKind::PASSWORD };
            match d.engine.as_str() {
                "postgres" | "mysql" | "mssql" => {}
                "yugabyte" => return Err(Error::invalid(t!("engine.connection.yugabyte_not_rds"))),
                "clickhouse" => return Err(Error::invalid(t!("provider.clickhouse.auth"))),
                "sqlite" => return Err(Error::invalid(t!("engine.connstr.sqlite_path"))),
                _ => return Err(culprit_core::EngineRefusal::unknown(d.engine.as_str()).into()),
            }
            (auth, d.user.clone())
        }
    };
    let security = profile.connection_security().ok_or(culprit_core::EngineRefusal::InvalidSource)?;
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
    let mut review = ConnectionReview::from_preview_in(ResolvedConnection::open(&spec, engine)?, false, false)?;
    if d.port.is_none() {
        review.default_port = stored.port;
    }
    Ok((stored, review))
}

impl Connections<'_> {
    /// Azure SQL and Azure Database for PostgreSQL / MySQL flexible-server databases the signed-in Azure CLI account can see,
    /// marked with the saved connection that already points at each.
    pub(crate) async fn discover_azure(&self, terms: &[String]) -> Result<DiscoveryResult> {
        self.discover_with_roster(discover::Cloud::Azure, &[], terms, None).await
    }

    /// RDS instances and Aurora clusters the signed-in AWS CLI can see (all enabled regions when `regions` is empty).
    pub(crate) async fn discover_aws(&self, regions: &[String], terms: &[String]) -> Result<DiscoveryResult> {
        self.discover_with_roster(discover::Cloud::Aws, regions, terms, None).await
    }

    async fn discover_with_roster(
        &self,
        cloud: discover::Cloud,
        regions: &[String],
        terms: &[String],
        roster: Option<&Roster>,
    ) -> Result<DiscoveryResult> {
        let request = culprit_cloud::DiscoveryRequest { terms: terms.to_vec(), regions: regions.to_vec() };
        let mut found = self.cloud.discover_in(cloud, &request, roster.unwrap_or(self.roster)).await?;
        self.mark_saved(&mut found.items, roster)?;
        Ok(found)
    }

    fn mark_saved(&self, found: &mut [DiscoveredDatabase], roster: Option<&Roster>) -> Result<()> {
        let saved = self.store.list()?;
        for d in found {
            d.review = prepare_discovered_in(d, roster.unwrap_or(self.roster)).ok().map(|(_, review)| review);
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

    pub(crate) fn publish_discoveries(
        &self,
        preview: &PendingPreview<StoredConnection>,
        rows: &mut [DiscoveredDatabase],
    ) -> Result<()> {
        self.publish_discoveries_in(preview, rows, None)
    }

    fn publish_discoveries_in(
        &self,
        preview: &PendingPreview<StoredConnection>,
        rows: &mut [DiscoveredDatabase],
        roster: Option<&Roster>,
    ) -> Result<()> {
        preview.publish(rows, preview_changed, |row, id| {
            row.candidate_id = None;
            let Ok((stored, review)) = prepare_discovered_in(row, roster.unwrap_or(self.roster)) else {
                return Ok(None);
            };
            row.review = Some(review);
            row.candidate_id = Some(id);
            Ok(Some(stored))
        })
    }

    pub(crate) fn add_reviewed_discoveries(
        &self,
        preview: &PendingPreview<StoredConnection>,
        choices: &[ImportSelection],
    ) -> Result<Vec<ConnectionInfo>> {
        self.add_reviewed_discoveries_in(preview, choices, None)
    }

    fn add_reviewed_discoveries_in(
        &self,
        preview: &PendingPreview<StoredConnection>,
        choices: &[ImportSelection],
        roster: Option<&Roster>,
    ) -> Result<Vec<ConnectionInfo>> {
        let ids = choices.iter().map(|choice| choice.candidate_id.as_str()).collect::<Vec<_>>();
        preview.select(&ids, preview_changed, |rows, retire| {
            self.save_reviewed_rows_in(
                rows.into_iter()
                    .zip(choices)
                    .map(|(mut row, choice)| {
                        row.environment = choice.environment;
                        (choice.alias.clone(), row)
                    })
                    .collect(),
                retire,
                roster,
            )
        })
    }

    /// Save a discovered database. Azure SQL: Entra ID. Azure flexible servers: Entra ID when the server allows it, otherwise
    /// the admin login with its password set later. AWS: IAM when the instance allows it, otherwise password auth with the
    /// password set later (`set_password`). Nothing secret is stored here.
    pub(crate) fn add_discovered(&self, d: &DiscoveredDatabase) -> Result<ConnectionInfo> {
        let mut saved = self.add_discoveries(std::iter::once(d))?;
        Ok(saved.pop().expect("the batch saved one row"))
    }

    pub(crate) fn add_discoveries<'a>(
        &self,
        items: impl IntoIterator<Item = &'a DiscoveredDatabase>,
    ) -> Result<Vec<ConnectionInfo>> {
        self.add_discoveries_in(items, None)
    }

    fn add_discoveries_in<'a>(
        &self,
        items: impl IntoIterator<Item = &'a DiscoveredDatabase>,
        roster: Option<&Roster>,
    ) -> Result<Vec<ConnectionInfo>> {
        let rows = items
            .into_iter()
            .map(|candidate| {
                let (stored, _) = prepare_discovered_in(candidate, roster.unwrap_or(self.roster))?;
                Ok((candidate.alias.clone(), stored))
            })
            .collect::<Result<Vec<_>>>()?;
        self.save_reviewed_rows_in(rows, &mut || {}, roster)
    }
}

impl crate::Workspace {
    pub async fn discover_azure_in(&self, terms: &[String]) -> Result<DiscoveryResult> {
        self.connection_service().discover_with_roster(discover::Cloud::Azure, &[], terms, Some(self.roster())).await
    }

    pub async fn discover_aws_in(&self, regions: &[String], terms: &[String]) -> Result<DiscoveryResult> {
        self.connection_service().discover_with_roster(discover::Cloud::Aws, regions, terms, Some(self.roster())).await
    }

    pub fn preview_discoveries_in(&self, mut result: DiscoveryResult) -> Result<DiscoveryResult> {
        result.items.retain(|row| self.roster().resolve(&row.engine).is_ok());
        self.connection_service().publish_discoveries_in(
            &self.pending_discoveries,
            &mut result.items,
            Some(self.roster()),
        )?;
        Ok(result)
    }

    pub fn add_reviewed_discoveries_in(&self, items: &[ImportSelection]) -> Result<Vec<ConnectionInfo>> {
        self.connection_service().add_reviewed_discoveries_in(&self.pending_discoveries, items, Some(self.roster()))
    }

    pub fn add_discoveries_in<'a>(
        &self,
        items: impl IntoIterator<Item = &'a DiscoveredDatabase>,
    ) -> Result<Vec<ConnectionInfo>> {
        self.connection_service().add_discoveries_in(items, Some(self.roster()))
    }
}

fn preview_changed() -> Error {
    Error::invalid(t!("engine.discovery.preview_changed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Workspace;
    use culprit_core::connection_security::ReviewedTlsMode;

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
                ws.connection_service().mark_saved(std::slice::from_mut(&mut candidate), Some(ws.roster())).unwrap();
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
                ws.add_discoveries_in([&request]).unwrap();
                let stored = Store::new(ws.paths()).get(&alias).unwrap();
                let spec = stored.spec();
                let resolved = culprit_core::ResolvedConnection::open(&spec, owner).unwrap();
                let mut saved_review = ConnectionReview::from_preview_in(resolved, false, false).unwrap();
                saved_review.default_port = stored.port;
                assert_eq!(review, &saved_review);
                assert_eq!(stored.options[mode_key], mode);
                #[cfg(all(feature = "connection-tls-tests", debug_assertions))]
                {
                    assert_eq!(crate::connection::native_tls_mode(&stored.spec()), mode);
                    #[cfg(feature = "auth-aws")]
                    if cloud == discover::Cloud::Aws {
                        let mut spec = stored.spec();
                        ws.connection_service().materialize_certificates(&mut spec).unwrap();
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

    fn rds_preview(ws: &Workspace) -> DiscoveredDatabase {
        ws.preview_discoveries(DiscoveryResult { items: vec![rds_candidate()], ..Default::default() })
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
        assert!(ws.add_reviewed_discoveries(&[select(&original, "legitimate"), forged]).is_err());
        assert!(ws.connections().unwrap().is_empty());

        let current = rds_preview(&ws);
        assert!(ws.add_reviewed_discoveries(&[select(&original, "stale")]).is_err());
        ws.pending_discoveries.expire();
        assert!(ws.add_reviewed_discoveries(&[select(&current, "expired")]).is_err());
        assert!(ws.connections().unwrap().is_empty());

        let current = rds_preview(&ws);
        ws.add_reviewed_discoveries(&[select(&current, "confirmed")]).unwrap();
        let stored = ws.store.get("confirmed").unwrap();
        assert_eq!((stored.host, stored.port, stored.auth), (current.host.clone(), Some(5432), AuthKind::AWS_IAM));
        assert_eq!(stored.options["sslrootcert"], "rds");
        assert_eq!(stored.options["sslmode"], "verify-full");
        assert_eq!(stored.options["region"], "us-west-2");
        assert_eq!(stored.environment, Environment::Staging);
        assert!(ws.add_reviewed_discoveries(&[select(&current, "replay")]).is_err());
        assert_eq!(ws.connections().unwrap().len(), 1);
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
            .preview_discoveries(DiscoveryResult { items: vec![rds_candidate(), second], ..Default::default() })
            .unwrap()
            .items;
        let saved = ws.add_reviewed_discoveries(&[select(&rows[0], "first"), select(&rows[1], "second")]).unwrap();
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[0].save_warning, Some(crate::ConnectionSaveWarning::LegacyReportsNotMoved));
        assert_eq!(saved[1].save_warning, None);
        assert_eq!(ws.store.get("first").unwrap().database.as_deref(), Some("orders"));
        assert_eq!(ws.store.get("second").unwrap().database.as_deref(), Some("items"));
        assert!(legacy.is_dir());
        for row in &rows {
            assert!(ws.add_reviewed_discoveries(&[select(row, "replay")]).is_err());
        }
    }
}
