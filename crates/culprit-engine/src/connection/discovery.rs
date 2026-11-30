//! Convert discovered Azure and RDS resources into locally saved connection profiles and static collector targets.
use super::*;

pub(crate) struct ResolvedCloudTarget {
    pub auth: AuthKind,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub options: std::collections::BTreeMap<String, String>,
}

/// Resolve authentication, default port, and verified TLS options for a cloud-discovered database without wildcards.
pub(crate) fn resolve_cloud_target(d: &DiscoveredDatabase) -> Result<ResolvedCloudTarget> {
    let mut options = std::collections::BTreeMap::new();
    let default_port = d.engine.spec().default_port();
    let (auth, user) = match d.cloud {
        discover::Cloud::Azure => match d.engine {
            Engine::Mssql => {
                options.insert("encrypt".into(), "true".into());
                (AuthKind::Entra, None)
            }
            Engine::Postgres => {
                options.insert("sslmode".into(), "verify-full".into());
                let auth = if d.auth == AuthKind::Entra && entra_host_allowed(d.engine, &d.host) {
                    AuthKind::Entra
                } else {
                    AuthKind::Password
                };
                let user = if auth == AuthKind::Entra { None } else { d.user.clone() };
                (auth, user)
            }
            Engine::Mysql => {
                options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
                let auth = if d.auth == AuthKind::Entra && entra_host_allowed(d.engine, &d.host) {
                    AuthKind::Entra
                } else {
                    AuthKind::Password
                };
                let user = if auth == AuthKind::Entra { None } else { d.user.clone() };
                (auth, user)
            }
            Engine::Yugabyte => return Err(Error::invalid(t!("engine.connection.yugabyte_not_azure"))),
            Engine::Clickhouse => return Err(Error::invalid(t!("provider.clickhouse.auth"))),
            Engine::Sqlite => return Err(Error::invalid(t!("engine.connstr.sqlite_path"))),
        },
        discover::Cloud::Aws => {
            if let Some(region) = d.region.as_deref().filter(|r| aws::valid_region(r)) {
                options.insert("region".into(), region.to_string());
            }
            let iam_allowed = d.auth == AuthKind::AwsIam
                && matches!(d.engine, Engine::Postgres | Engine::Mysql)
                && culprit_core::aws_iam_host_allowed(&d.host);
            let auth = if iam_allowed { AuthKind::AwsIam } else { AuthKind::Password };
            match d.engine {
                Engine::Postgres => {
                    options.insert("sslmode".into(), "verify-full".into());
                    options.insert("sslrootcert".into(), aws::RDS_CA.into());
                }
                Engine::Mysql => {
                    options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
                    options.insert("ssl-ca".into(), aws::RDS_CA.into());
                }
                Engine::Mssql => {
                    options.insert("encrypt".into(), "true".into());
                    options.insert("trustServerCertificateCA".into(), aws::RDS_CA.into());
                }
                Engine::Yugabyte => return Err(Error::invalid(t!("engine.connection.yugabyte_not_rds"))),
                Engine::Clickhouse => return Err(Error::invalid(t!("provider.clickhouse.auth"))),
                Engine::Sqlite => return Err(Error::invalid(t!("engine.connstr.sqlite_path"))),
            }
            (auth, d.user.clone())
        }
    };
    Ok(ResolvedCloudTarget { auth, port: d.port.or(default_port), user, options })
}

impl Connections<'_> {
    /// Azure SQL and Azure Database for PostgreSQL / MySQL flexible-server databases the signed-in Azure CLI account can see,
    /// marked with the saved connection that already points at each.
    pub(crate) async fn discover_azure(&self, terms: &[String]) -> Result<DiscoveryResult> {
        let mut found = self
            .cloud
            .discover(
                discover::Cloud::Azure,
                &culprit_cloud::DiscoveryRequest { terms: terms.to_vec(), regions: vec![] },
            )
            .await?;
        self.mark_saved(&mut found.items)?;
        Ok(found)
    }

    /// RDS instances and Aurora clusters the signed-in AWS CLI can see (all enabled regions when `regions` is empty).
    pub(crate) async fn discover_aws(&self, regions: &[String], terms: &[String]) -> Result<DiscoveryResult> {
        let mut found = self
            .cloud
            .discover(
                discover::Cloud::Aws,
                &culprit_cloud::DiscoveryRequest { terms: terms.to_vec(), regions: regions.to_vec() },
            )
            .await?;
        self.mark_saved(&mut found.items)?;
        Ok(found)
    }

    fn mark_saved(&self, found: &mut [DiscoveredDatabase]) -> Result<()> {
        let saved = self.store.list()?;
        for d in found {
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

    /// Save a discovered database. Azure SQL: Entra ID. Azure flexible servers: Entra ID when the server allows it, otherwise
    /// the admin login with its password set later. AWS: IAM when the instance allows it, otherwise password auth with the
    /// password set later (`set_password`). Nothing secret is stored here.
    pub(crate) fn add_discovered(&self, d: &DiscoveredDatabase) -> Result<ConnectionInfo> {
        let resolved = resolve_cloud_target(d)?;
        store::validate_name(&d.alias)?;
        let stored = StoredConnection {
            id: store::new_connection_id(),
            engine: d.engine,
            environment: d.environment,
            host: d.host.clone(),
            port: resolved.port,
            database: Some(d.database.clone()).filter(|db| !db.is_empty()),
            user: resolved.user,
            auth: resolved.auth,
            password_env: None,
            password_saved: (resolved.auth == AuthKind::Password).then_some(false),
            options: resolved.options,
            ssh: None,
            agent: None,
            query_log: None,
            no_query_log: false,
        };
        self.store.insert_or_replace(&d.alias, stored, false)?;
        self.retire_legacy_alias_reports(&d.alias)?;
        self.connection(&d.alias)
    }
}
