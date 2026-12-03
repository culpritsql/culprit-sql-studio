use std::io::Read;
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use culprit_core::{AuthKind, Engine, Environment, Error, Secret};
use culprit_workspace::{ImportSource, NewConnection, Workspace};

use crate::output::Out;
use crate::{agents, ssh};

mod password;

#[derive(Subcommand)]
pub(crate) enum ConnCommand {
    /// Save a connection. Paste a URL, ADO, JDBC or libpq string, or a host.
    Add(AddArgs),
    /// List saved connections and their last scan.
    List,
    /// Connect and identify the server.
    Test { name: String },
    /// Forget a connection and delete its keychain secret. Its saved reports stay on disk; a connection added later
    /// under the same name starts without them (they move to `reports/.removed/`).
    Rm { name: String },
    /// Rename a connection (its alias). Keychain secret and report history move with it.
    Rename { old: String, new: String },
    /// Find databases your cloud CLI can see (Azure SQL and PostgreSQL/MySQL flexible servers via `az login`, Amazon
    /// RDS/Aurora via `aws login`) and optionally save them.
    Discover(DiscoverArgs),
    /// Store the password for a password-authenticated connection in the OS keychain. Reads it from stdin (hidden when typed).
    SetPassword { name: String },
    /// Change a connection's settings, e.g. what coding agents may do with it (`--agent off|stats|query`).
    Set(agents::SetArgs),
    /// Bring in connections saved in Azure Data Studio, VS Code (mssql), DBeaver or DataGrip. Reads names, hosts, databases
    /// and user names only, never passwords; password connections ask once with `culprit conn set-password`.
    Import(ImportArgs),
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum ImportFrom {
    Auto,
    Ads,
    Vscode,
    Dbeaver,
    Datagrip,
}

#[derive(Args)]
pub(crate) struct ImportArgs {
    /// Which tool to read. `auto` reads every tool found on this machine.
    #[arg(long, value_enum, default_value = "auto")]
    from: ImportFrom,
    /// Read this file instead of the tool's usual location (repeatable): settings.json, data-sources.json, dataSources.xml.
    #[arg(long = "file", value_name = "PATH")]
    files: Vec<PathBuf>,
    /// Keep connections whose alias, host or database contains this word (repeatable; all must match).
    #[arg(long = "match", value_name = "WORD")]
    terms: Vec<String>,
    /// List what would be imported without saving anything.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum CloudArg {
    Azure,
    Aws,
}

#[derive(Args)]
pub(crate) struct DiscoverArgs {
    /// Which cloud to search.
    #[arg(long, value_enum, default_value = "azure")]
    cloud: CloudArg,
    /// AWS region to search (repeatable). Defaults to every enabled region.
    #[arg(long = "region", value_name = "REGION")]
    regions: Vec<String>,
    /// Keep databases whose database or server name contains this word. Repeat to narrow down (all must match). Omit to show the first 20 matches.
    #[arg(long = "match", value_name = "WORD")]
    terms: Vec<String>,
    /// Save unsaved matches under their suggested aliases; requires a complete, narrowed search.
    #[arg(long)]
    save: bool,
    /// Also save production databases (they are listed either way).
    #[arg(long)]
    include_production: bool,
}

#[derive(Args)]
pub(crate) struct AddArgs {
    pub(crate) name: String,
    #[command(flatten)]
    pub(crate) ssh: ssh::SshArgs,
    /// Connection string or host (postgres://…, mssql://…, Server=…;Database=…, jdbc:…, host=… dbname=…), or a SQLite
    /// file's path.
    #[arg(long, value_parser = |text: &str| Ok::<_, std::convert::Infallible>(std::sync::Arc::new(Secret::from(text))))]
    pub(crate) url: std::sync::Arc<Secret>,
    #[arg(long, value_enum, default_value = "development")]
    pub(crate) env: EnvArg,
    #[arg(long, value_enum)]
    pub(crate) engine: Option<EngineArg>,
    #[arg(long, value_enum)]
    pub(crate) auth: Option<AuthArg>,
    #[arg(long)]
    pub(crate) database: Option<String>,
    #[arg(long)]
    pub(crate) user: Option<String>,
    /// Read the password from stdin instead of the connection string.
    #[arg(long, conflicts_with = "password_env")]
    pub(crate) password_stdin: bool,
    /// Read the password from this environment variable every time instead of storing it (CI, agents).
    #[arg(long)]
    pub(crate) password_env: Option<String>,
    /// Save without testing the connection first.
    #[arg(long)]
    pub(crate) no_test: bool,
    /// Replace an existing saved connection with this alias, retiring its saved reports to `reports/.removed/`.
    #[arg(long)]
    pub(crate) replace: bool,
    /// For a database that keeps no statement history (SQLite): the log the application's framework writes, read on
    /// every scan. Rails, Django, Entity Framework Core, Phoenix/Ecto, or JSON lines.
    #[arg(long, value_name = "FILE")]
    pub(crate) query_log: Option<PathBuf>,
}

impl AddArgs {
    fn url_text(&self) -> &str {
        self.url.expose_secret()
    }

    pub(crate) fn argv_password_warning(&self, engine: Option<Engine>) -> Option<String> {
        culprit_workspace::connstr::has_password(self.url_text(), engine)
            .then(|| culprit_core::t!("cli.password_in_url_warning"))
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum EnvArg {
    Production,
    Staging,
    Development,
    Local,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum EngineArg {
    Clickhouse,
    Postgres,
    #[value(alias = "yugabytedb", alias = "ysql")]
    Yugabyte,
    Mssql,
    Mysql,
    Sqlite,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum AuthArg {
    Password,
    Entra,
    AwsIam,
    None,
}

pub(crate) async fn run(ws: &Workspace, command: ConnCommand, out: &Out) -> culprit_core::Result<u8> {
    match command {
        ConnCommand::List => {
            out.connections(&ws.connections()?);
            Ok(0)
        }
        ConnCommand::Test { name } => {
            let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe)?;
            let result = ws.probe(&name, observation.operation()?).await;
            let attempt = culprit_workspace::project_probe_attempt(observation.finish_call(result));
            out.observed_probe(&attempt);
            attempt.require_connected()?;
            Ok(0)
        }
        ConnCommand::Rename { old, new } => {
            let info = ws.rename_connection(&old, &new)?;
            out.connection_renamed(&old, &info);
            Ok(0)
        }
        ConnCommand::Discover(args) => {
            let found = match args.cloud {
                CloudArg::Azure => {
                    if !args.regions.is_empty() {
                        return Err(Error::invalid(culprit_core::t!("cli.discover.region_aws")));
                    }
                    out.progress(&culprit_core::t!("cli.discover.searching_azure"));
                    ws.discover_azure(&args.terms).await?
                }
                CloudArg::Aws => {
                    let message = if args.regions.is_empty() {
                        culprit_core::t!("cli.discover.searching_aws_all")
                    } else {
                        culprit_core::t!("cli.discover.searching_aws", regions = args.regions.join(", "))
                    };
                    out.progress(&message);
                    ws.discover_aws(&args.regions, &args.terms).await?
                }
            };
            let saved = if args.save { save_discoveries(ws, &found, args.include_production)? } else { Vec::new() };
            out.discovered(&found, &saved);
            Ok(0)
        }
        ConnCommand::Import(args) => {
            let source = match args.from {
                ImportFrom::Auto => None,
                ImportFrom::Ads => Some(ImportSource::Ads),
                ImportFrom::Vscode => Some(ImportSource::Vscode),
                ImportFrom::Dbeaver => Some(ImportSource::Dbeaver),
                ImportFrom::Datagrip => Some(ImportSource::Datagrip),
            };
            let mut found = if args.files.is_empty() {
                ws.import_candidates(source)?
            } else {
                let mut all = Vec::new();
                for file in &args.files {
                    all.extend(ws.import_file(file, source)?);
                }
                all
            };
            let terms: Vec<String> = args.terms.iter().map(|t| t.to_ascii_lowercase()).collect();
            found.retain(|c| {
                let text =
                    format!("{} {} {}", c.alias, c.host, c.database.as_deref().unwrap_or("")).to_ascii_lowercase();
                terms.iter().all(|t| text.contains(t.as_str()))
            });
            let new: Vec<_> = found.iter().filter(|c| c.saved_as.is_none()).cloned().collect();
            let saved = if args.dry_run || new.is_empty() { Vec::new() } else { ws.import_connections(&new)? };
            out.imported(&found, &saved, args.dry_run);
            Ok(0)
        }
        ConnCommand::SetPassword { name } => {
            let prompt = culprit_core::t!("cli.password_prompt", name = &name);
            let password = match password::read(&prompt).await? {
                password::PasswordInput::Line(password) => password,
                password::PasswordInput::Interrupted(status) => return Ok(status),
            };
            let info = ws.set_password(&name, &password)?;
            out.done(&culprit_core::t!("cli.password_stored", name = &info.name));
            Ok(0)
        }
        ConnCommand::Set(args) => agents::set(ws, args, out),
        ConnCommand::Rm { name } => {
            let removal = ws.remove_connection(&name)?;
            cleanup_result(removal.report_retirement, removal.warning.as_deref())?;
            if let Some(warning) = &removal.warning {
                out.warning(warning);
            }
            out.done_with_warnings(&culprit_core::t!("cli.removed", name = &name), removal.warning.as_slice());
            Ok(0)
        }
        ConnCommand::Add(args) => {
            let engine = args.engine.map(|e| match e {
                EngineArg::Clickhouse => Engine::Clickhouse,
                EngineArg::Postgres => Engine::Postgres,
                EngineArg::Yugabyte => Engine::Yugabyte,
                EngineArg::Mssql => Engine::Mssql,
                EngineArg::Mysql => Engine::Mysql,
                EngineArg::Sqlite => Engine::Sqlite,
            });
            let argv_warning = args.argv_password_warning(engine);
            if let Some(warning) = &argv_warning {
                out.warning(warning);
            }
            if !args.replace && ws.connection(&args.name).is_ok() {
                return Err(Error::invalid(culprit_core::t!("engine.connection.name_taken", name = &args.name))
                    .with_hint(culprit_core::t!("engine.connection.replace_hint")));
            }
            let auth = args.auth.map(|a| match a {
                AuthArg::Password => AuthKind::Password,
                AuthArg::Entra => AuthKind::Entra,
                AuthArg::AwsIam => AuthKind::AwsIam,
                AuthArg::None => AuthKind::None,
            });
            let mut parsed = culprit_workspace::connstr::parse_as(args.url_text(), engine)?;
            parsed.auth = auth.unwrap_or(parsed.auth);
            culprit_core::connection_security::validate_connection_ca(&parsed)?;
            drop(parsed);
            let password = if args.password_stdin {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf).map_err(|e| Error::invalid(e.to_string()))?;
                Some(buf.trim_end_matches(['\r', '\n']).into())
            } else {
                None
            };
            let new = NewConnection {
                security: None,
                name: args.name.clone(),
                input: std::sync::Arc::try_unwrap(args.url).unwrap_or_else(|shared| shared.copy_secret()),
                environment: match args.env {
                    EnvArg::Production => Environment::Production,
                    EnvArg::Staging => Environment::Staging,
                    EnvArg::Development => Environment::Development,
                    EnvArg::Local => Environment::Local,
                },
                engine,
                ssh: args.ssh.config(),
                database: args.database,
                user: args.user,
                password,
                password_env: args.password_env,
                auth,
            };
            let attempt = if args.no_test {
                None
            } else {
                out.progress(&culprit_core::t!("cli.testing", name = &args.name));
                let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe)?;
                let result = ws.test_connection(&new, observation.operation()?).await;
                let attempt = culprit_workspace::project_probe_attempt(observation.finish_call(result));
                if let Err(error) = attempt.require_connected() {
                    out.observed_probe(&attempt);
                    return Err(error);
                }
                Some(attempt)
            };
            let (mut info, cleanup_warning) =
                if args.replace { ws.replace_connection(new)? } else { (ws.add_connection(new)?, None) };
            if let Some(log) = args.query_log.as_deref() {
                info = cleanup_result(ws.set_query_log(&info.name, Some(log)), cleanup_warning.as_deref())?;
            }
            if let Some(warning) = &cleanup_warning {
                out.warning(warning);
            }
            let warnings: Vec<_> = argv_warning.into_iter().chain(cleanup_warning).collect();
            out.connection_added(
                &info,
                attempt.as_ref().and_then(|attempt| attempt.require_connected().ok()),
                attempt.as_ref().map(|attempt| &attempt.acquisition),
                &warnings,
            );
            if let Some(attempt) = &attempt {
                out.current_acquisition(&attempt.acquisition);
            }
            Ok(0)
        }
    }
}

fn save_discoveries(
    ws: &Workspace,
    found: &culprit_workspace::DiscoveryResult,
    include_production: bool,
) -> culprit_core::Result<Vec<culprit_workspace::ConnectionInfo>> {
    if found.has_more || !found.warnings.is_empty() {
        return Err(Error::invalid(culprit_core::t!("cli.discover.incomplete"))
            .with_hint(culprit_core::t!("cli.discover.incomplete_hint")));
    }
    ws.add_discoveries(
        found
            .items
            .iter()
            .filter(|row| row.saved_as.is_none() && (include_production || !row.environment.is_production())),
    )
}

fn cleanup_result<T>(result: culprit_core::Result<T>, warning: Option<&str>) -> culprit_core::Result<T> {
    result.map_err(|error| {
        let Some(warning) = warning else { return error };
        let hint = error.hint.as_deref().map_or_else(|| warning.to_owned(), |hint| format!("{hint} {warning}"));
        error.with_hint(hint)
    })
}

#[cfg(test)]
#[path = "../tests/workspace.rs"]
mod test_workspace;

#[cfg(test)]
mod tests {
    use culprit_workspace::connstr::has_password;

    #[test]
    fn discovery_save_checks_all_aliases_before_writing_any_row() {
        use super::{AuthKind, Engine, Environment, NewConnection, Workspace, save_discoveries};
        use culprit_workspace::{Cloud, DiscoveredDatabase, DiscoveryResult};
        use std::sync::Arc;

        let home = super::test_workspace::home("discovery-batch");
        let ws = Workspace::open_in(&home.0, Arc::new(culprit_core::builtin_roster()));
        ws.add_connection(NewConnection {
            name: "taken".into(),
            input: "postgres://reader@existing.example/orders".into(),
            ..Default::default()
        })
        .unwrap();
        let row = |alias: &str, host: &str| DiscoveredDatabase {
            alias: alias.into(),
            cloud: Cloud::Aws,
            engine: Engine::Postgres,
            environment: Environment::Development,
            server: alias.into(),
            host: host.into(),
            database: "orders".into(),
            location: "us-east-1".into(),
            subscription: "123456789012".into(),
            resource_group: String::new(),
            port: Some(5432),
            user: Some("reader".into()),
            region: Some("us-east-1".into()),
            auth: AuthKind::Password,
            saved_as: None,
            review: None,
            candidate_id: None,
        };
        let mut found = DiscoveryResult {
            items: vec![row("first", "first.example"), row("taken", "second.example")],
            ..Default::default()
        };
        let error = save_discoveries(&ws, &found, false).unwrap_err();
        assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
        assert!(error.message.contains("taken"));
        assert_eq!(ws.connection("taken").unwrap().host, "existing.example");
        assert!(ws.connection("first").is_err(), "a rejected discovery batch committed its first row");

        found.items[1].alias = "second".into();
        let saved = save_discoveries(&ws, &found, false).unwrap();
        assert_eq!(saved.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(), ["first", "second"]);
        assert_eq!(ws.connection("first").unwrap().host, "first.example");
        assert_eq!(ws.connection("second").unwrap().host, "second.example");
    }

    #[test]
    fn cleanup_warning_survives_a_failed_follow_up() {
        let warning = "cleanup warning";
        let error = super::cleanup_result::<()>(
            Err(culprit_core::Error::internal("retirement failed").with_hint("original hint")),
            Some(warning),
        )
        .unwrap_err();
        let json = serde_json::json!({ "error": error });
        assert_eq!(json["error"]["hint"], format!("original hint {warning}"));
        assert_eq!(json["error"]["message"], "retirement failed");
    }

    #[test]
    fn warns_about_passwords_in_connection_input_in_each_supported_form() {
        for (form, input) in [
            ("URL authority", "postgres://reader:example-password@db.invalid/shop"),
            ("ADO", "Server=db.invalid;Database=shop;User Id=reader;Pwd=example-password"),
            ("JDBC", "jdbc:sqlserver://db.invalid;databaseName=shop;user=reader;password=example-password"),
            ("URL query", "jdbc:postgresql://db.invalid/shop?user=reader&pass%77ord=example-password"),
            ("encoded password alias", "postgres://db.invalid/shop?P%77D=example-password"),
            ("libpq", "host=db.invalid dbname=shop user=reader password=example-password"),
        ] {
            assert!(has_password(input, None), "{form}");
        }
        for input in [
            "postgres://reader@db.invalid/shop",
            "postgres://reader@db.invalid/shop?application_name=password=example",
            "shop.sqlite",
        ] {
            assert!(!has_password(input, None), "{input}");
        }
    }

    #[test]
    fn recognizes_password_syntax_before_rejecting_connection_input() {
        for (form, input) in [
            ("invalid port", "postgres://reader:example-password@db.invalid:bogus/shop"),
            ("unescaped at sign in userinfo", "postgres://read@er:example-password@db.invalid/shop"),
            ("quoted ADO", "Server=db.invalid;Database=shop;Password=\"example://password\""),
            ("short JDBC", "jdbc:postgresql:shop?user=reader&password=example-password"),
            ("per-host address", "jdbc:mysql://address=(host=db.invalid)(password=example-password)/shop"),
            ("parenthesized list", "jdbc:mysql://(host=db.invalid,PwD = example-password)/shop"),
        ] {
            assert!(culprit_workspace::connstr::parse(input).is_err(), "{form}");
            assert!(has_password(input, None), "{form}");
        }
    }
}
