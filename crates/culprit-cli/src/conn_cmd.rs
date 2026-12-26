use std::io::Read;
use std::path::PathBuf;

use clap::{
    Args, Subcommand,
    builder::{PossibleValue, TypedValueParser},
};
use culprit_model::{AuthKind, Engine, Environment, ResolvedServer, Roster, Secret, error::Error};
use culprit_workspace::{Cloud, ImportSource, NewConnection, Workspace};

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

#[derive(Clone, Copy)]
struct ImportSelection(Option<ImportSource>);

fn import_sources() -> impl TypedValueParser<Value = ImportSelection> {
    let automatic = std::iter::once(("auto", ImportSelection(None)));
    let sources = ImportSource::ALL.map(|source| {
        let name = match source {
            ImportSource::Ads => "ads",
            ImportSource::Vscode => "vscode",
            ImportSource::Dbeaver => "dbeaver",
            ImportSource::Datagrip => "datagrip",
        };
        (name, ImportSelection(Some(source)))
    });
    crate::arguments::choices(automatic.chain(sources))
}

#[derive(Args)]
pub(crate) struct ImportArgs {
    /// Which tool to read. `auto` reads every tool found on this machine.
    #[arg(long, value_parser = import_sources(), default_value = "auto")]
    from: ImportSelection,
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

#[derive(Args)]
pub(crate) struct DiscoverArgs {
    /// Which cloud to search.
    #[arg(long, value_parser = crate::arguments::clouds(), default_value = "azure")]
    cloud: Cloud,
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
    #[arg(long, value_parser = crate::arguments::environments(), default_value = "development")]
    pub(crate) env: Environment,
    #[arg(long, value_parser = engine_choices())]
    pub(crate) engine: Option<culprit_model::EngineId>,
    #[arg(long, value_parser = auth_choices())]
    pub(crate) auth: Option<AuthKind>,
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

    pub(crate) fn argv_password_warning(&self, engine: Option<culprit_model::EngineId>) -> Option<String> {
        culprit_workspace::connstr::has_password(self.url_text(), engine)
            .then(|| culprit_model::t!("cli.password_in_url_warning"))
    }
}

fn engine_choices() -> impl TypedValueParser<Value = culprit_model::EngineId> {
    let choices: Vec<_> = culprit_portable_roster::builtin_roster()
        .engines()
        .map(|engine| {
            let profile = engine.spec();
            let name =
                PossibleValue::new(profile.id.as_str()).aliases(profile.connection.selection_aliases.iter().copied());
            (name, engine.id())
        })
        .collect();
    crate::arguments::choices(choices)
}

fn auth_choices() -> impl TypedValueParser<Value = AuthKind> {
    static METHODS: [AuthKind; 4] = [AuthKind::PASSWORD, AuthKind::ENTRA, AuthKind::AWS_IAM, AuthKind::NONE];
    crate::arguments::choices(METHODS.iter().map(|kind| (kind.as_str(), kind.clone())))
}

pub(crate) async fn run(ws: &Workspace, command: ConnCommand, out: &Out) -> culprit_model::error::Result<u8> {
    match command {
        ConnCommand::List => {
            let connections = ws.connections().list()?;
            out.connections(&admitted_rows(&connections, ws.roster(), |row| &row.engine)?);
            Ok(0)
        }
        ConnCommand::Test { name } => {
            let attempt =
                ws.observed_probe(culprit_workspace::ProbeRequest::Saved(&name), std::convert::identity).await?;
            out.observed_probe(&attempt, ws.roster())?;
            attempt.require_connected()?;
            Ok(0)
        }
        ConnCommand::Rename { old, new } => {
            let info = ws.connections().rename(&old, &new)?;
            out.connection_renamed(&old, &info);
            Ok(0)
        }
        ConnCommand::Discover(args) => {
            let found = match args.cloud {
                Cloud::Azure => {
                    if !args.regions.is_empty() {
                        return Err(Error::invalid(culprit_model::t!("cli.discover.region_aws")));
                    }
                    out.progress(&culprit_model::t!("cli.discover.searching_azure"));
                    ws.connections().discover_azure(&args.terms).await?
                }
                Cloud::Aws => {
                    let message = if args.regions.is_empty() {
                        culprit_model::t!("cli.discover.searching_aws_all")
                    } else {
                        culprit_model::t!("cli.discover.searching_aws", regions = args.regions.join(", "))
                    };
                    out.progress(&message);
                    ws.connections().discover_aws(&args.regions, &args.terms).await?
                }
            };
            let saved = if args.save { save_discoveries(ws, &found, args.include_production)? } else { Vec::new() };
            let rows = admitted_rows(&found.items, ws.roster(), |row| &row.engine)?;
            out.discovered(&rows, &saved, found.has_more, &found.warnings);
            Ok(0)
        }
        ConnCommand::Import(args) => {
            let ImportSelection(source) = args.from;
            let (mut found, skipped) = if args.files.is_empty() {
                let scan = ws.connections().scan_imports(source)?;
                (scan.candidates, scan.skipped)
            } else {
                let mut all = Vec::new();
                let mut skipped = Vec::new();
                for file in &args.files {
                    let scan = ws.connections().scan_import_file(file, source)?;
                    all.extend(scan.candidates);
                    skipped.extend(scan.skipped);
                }
                (all, skipped)
            };
            let terms: Vec<String> = args.terms.iter().map(|t| t.to_ascii_lowercase()).collect();
            found.retain(|c| {
                let text =
                    format!("{} {} {}", c.alias, c.host, c.database.as_deref().unwrap_or("")).to_ascii_lowercase();
                terms.iter().all(|t| text.contains(t.as_str()))
            });
            let new: Vec<_> = found.iter().filter(|c| c.saved_as.is_none()).cloned().collect();
            let saved =
                if args.dry_run || new.is_empty() { Vec::new() } else { ws.connections().save_imports(&new)? };
            let rows = admitted_rows(&found, ws.roster(), |row| &row.engine)?;
            out.imported(&rows, &saved, &skipped, args.dry_run);
            Ok(0)
        }
        ConnCommand::SetPassword { name } => {
            run_set_password(ws, &name, out, |prompt| async move { password::read(&prompt).await }).await
        }
        ConnCommand::Set(args) => agents::set(ws, args, out),
        ConnCommand::Rm { name } => {
            let warnings = ws.connections().remove(&name)?.into_warnings();
            for warning in &warnings {
                out.warning(warning);
            }
            out.done_with_warnings(&culprit_model::t!("cli.removed", name = &name), &warnings);
            Ok(0)
        }
        ConnCommand::Add(args) => {
            run_add_command(ws, args, out, std::io::stdin(), |warning| out.warning(warning)).await
        }
    }
}

async fn run_add_command(
    ws: &Workspace,
    args: AddArgs,
    out: &Out,
    stdin: impl std::io::Read,
    emit_warning: impl FnOnce(&str),
) -> culprit_model::error::Result<u8> {
    let engine = args.engine.clone();
    let argv_warning = args.argv_password_warning(engine.clone());
    if !args.replace && ws.connections().id(&args.name).is_ok() {
        return Err(Error::invalid(culprit_model::t!("engine.connection.name_taken", name = &args.name))
            .with_hint(culprit_model::t!("engine.connection.replace_hint")));
    }
    let mut new = NewConnection {
        security: None,
        name: args.name.clone(),
        input: std::sync::Arc::try_unwrap(args.url).unwrap_or_else(|shared| shared.copy_secret()),
        environment: args.env,
        engine,
        ssh: args.ssh.config(),
        database: args.database,
        user: args.user,
        password: None,
        password_env: args.password_env,
        auth: args.auth,
    };
    if args.password_stdin {
        read_password_stdin_if_requested(ws, &mut new, true, stdin)?;
    } else {
        ws.connections().validate_draft(&new)?;
    }
    if let Some(warning) = &argv_warning {
        emit_warning(warning);
    }
    let attempt = if args.no_test {
        None
    } else {
        out.progress(&culprit_model::t!("cli.testing", name = &args.name));
        let attempt = ws.observed_probe(culprit_workspace::ProbeRequest::Draft(&new), std::convert::identity).await?;
        if let Err(error) = attempt.require_connected() {
            out.observed_probe(&attempt, ws.roster())?;
            return Err(error);
        }
        Some(attempt)
    };
    let (info, cleanup_warning) = if args.replace {
        ws.connections().replace_with_query_log(new, args.query_log.as_deref())?
    } else {
        (ws.connections().add_with_query_log(new, args.query_log.as_deref())?, None)
    };
    if let Some(warning) = &cleanup_warning {
        out.warning(warning);
    }
    let warnings: Vec<_> = argv_warning.into_iter().chain(cleanup_warning).collect();
    let owner = ws.roster().require(&info.engine)?;
    let server = attempt
        .as_ref()
        .and_then(|attempt| attempt.require_connected().ok())
        .map(|server| ResolvedServer::open(server, owner))
        .transpose()?;
    out.connection_added(&info, owner, server, attempt.as_ref().map(|attempt| &attempt.acquisition), &warnings);
    if let Some(attempt) = &attempt {
        out.current_acquisition(&attempt.acquisition);
    }
    Ok(0)
}

async fn run_set_password<F, Fut>(
    ws: &Workspace,
    name: &str,
    out: &Out,
    read_password: F,
) -> culprit_model::error::Result<u8>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = culprit_model::error::Result<password::PasswordInput>>,
{
    let connections = ws.connections();
    let destination = connections.password_prompt(name)?;
    let prompt = culprit_model::t!("cli.password_prompt", name = name);
    let password = match read_password(prompt).await? {
        password::PasswordInput::Line(password) => password,
        password::PasswordInput::Interrupted(status) => return Ok(status),
    };
    let info = destination.save(&password)?;
    out.connection_updated(&info, &culprit_model::t!("cli.password_stored", name = &info.name));
    Ok(0)
}

fn read_password_stdin_if_requested<R: Read>(
    ws: &Workspace,
    new: &mut NewConnection,
    password_stdin: bool,
    stdin: R,
) -> culprit_model::error::Result<()> {
    if !password_stdin {
        return Ok(());
    }
    ws.connections().validate_password_draft(new)?;
    new.password = Some(password::read_to_end(stdin)?);
    Ok(())
}

fn admitted_rows<'a, T>(
    rows: &'a [T],
    roster: &Roster,
    id: impl Fn(&T) -> &culprit_model::EngineId,
) -> culprit_model::error::Result<Vec<(&'a T, Engine)>> {
    rows.iter().map(|row| Ok((row, roster.require(id(row))?))).collect()
}

fn save_discoveries(
    ws: &Workspace,
    found: &culprit_workspace::DiscoveryResult,
    include_production: bool,
) -> culprit_model::error::Result<Vec<culprit_workspace::ConnectionInfo>> {
    if found.has_more || !found.warnings.is_empty() {
        return Err(Error::invalid(culprit_model::t!("cli.discover.incomplete"))
            .with_hint(culprit_model::t!("cli.discover.incomplete_hint")));
    }
    ws.connections().add_discoveries(
        found
            .items
            .iter()
            .filter(|row| row.saved_as.is_none() && (include_production || !row.environment.is_production())),
    )
}

#[cfg(test)]
mod tests {
    use culprit_workspace::connstr::has_password;

    #[test]
    fn a_connection_whose_last_scan_cannot_be_read_is_not_called_never_scanned() {
        use super::{NewConnection, Workspace};
        use crate::output::last_scan;
        use std::sync::Arc;

        let home = crate::test_home::home("connection-last-scan");
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        let input = "postgres://reader@database.invalid/orders";
        let row = ws
            .connections()
            .add(NewConnection { name: "shop".into(), input: input.into(), ..Default::default() })
            .unwrap();
        assert_eq!(last_scan(&row), "never scanned");
        let directory = ws.reports().directory("shop").unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let latest = directory.join("latest.json");
        std::fs::write(&latest, "{").unwrap();
        let said = format!("{} can't be read, so Culprit can't tell which scan is the latest.", latest.display());
        assert_eq!(last_scan(&ws.connections().get("shop").unwrap()), said);
    }

    #[test]
    fn connection_list_admits_the_owner_and_keeps_the_saved_mariadb_label() {
        use super::{NewConnection, Workspace, admitted_rows};
        use std::sync::Arc;

        let home = crate::test_home::home("connection-label");
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        let mut connection = ws
            .connections()
            .add(NewConnection {
                name: "shop".into(),
                input: "mysql://reader@database.invalid/orders".into(),
                ..Default::default()
            })
            .unwrap();
        connection.last_report = Some(
            serde_json::from_value(serde_json::json!({
                "format": culprit_core::SNAPSHOT_FORMAT,
                "id": "original",
                "taken_at": "2026-04-01T12:00:00Z",
                "opportunities": 0,
                "headline": "",
                "product": "11.8.9-MariaDB"
            }))
            .unwrap(),
        );
        let rows = [connection];
        let admitted = admitted_rows(&rows, ws.roster(), |row| &row.engine).unwrap();
        let (connection, owner) = admitted[0];
        assert_eq!(crate::output::engine_name(connection, owner), "MariaDB");

        let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        let error = admitted_rows(&rows, &excluded, |row| &row.engine).unwrap_err();
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("mysql"));
    }

    #[test]
    fn discovery_save_checks_all_aliases_before_writing_any_row() {
        use super::{NewConnection, Workspace, save_discoveries};
        use culprit_model::{AuthKind, Environment};
        use culprit_workspace::{Cloud, DiscoveredDatabase, DiscoveryResult};
        use std::sync::Arc;

        let home = crate::test_home::home("discovery-batch");
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        ws.connections()
            .add(NewConnection {
                name: "taken".into(),
                input: "postgres://reader@existing.example/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let row = |alias: &str, host: &str| DiscoveredDatabase {
            alias: alias.into(),
            cloud: Cloud::Aws,
            engine: culprit_portable_roster::engine_ids::POSTGRES,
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
            auth: AuthKind::PASSWORD,
            saved_as: None,
            review: None,
            candidate_id: None,
        };
        let mut found = DiscoveryResult {
            items: vec![row("first", "first.example"), row("taken", "second.example")],
            ..Default::default()
        };
        let error = save_discoveries(&ws, &found, false).unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert!(error.message.contains("taken"));
        assert_eq!(ws.connections().get("taken").unwrap().host, "existing.example");
        assert!(ws.connections().get("first").is_err(), "a rejected discovery batch committed its first row");

        found.items[1].alias = "second".into();
        let saved = save_discoveries(&ws, &found, false).unwrap();
        assert_eq!(saved.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(), ["first", "second"]);
        assert_eq!(ws.connections().get("first").unwrap().host, "first.example");
        assert_eq!(ws.connections().get("second").unwrap().host, "second.example");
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
            assert!(
                culprit_workspace::connstr::parse_with_roster(input, &culprit_portable_roster::builtin_roster())
                    .is_err(),
                "{form}"
            );
            assert!(has_password(input, None), "{form}");
        }
    }

    #[test]
    fn set_password_and_draft_validation_check_existence_roster_driver_and_auth() {
        use super::{NewConnection, Workspace};
        use culprit_model::AuthKind;
        use culprit_model::{EngineId, Roster, error::ErrorCode};
        use culprit_portable_roster::engine_ids;
        use std::sync::Arc;

        static NO_DRIVER_ID: EngineId = EngineId::from_static("fixture-cli-nodriver");
        static NO_DRIVER_PROFILE: std::sync::OnceLock<&'static culprit_model::Profile> = std::sync::OnceLock::new();
        let nodriver_profile = *NO_DRIVER_PROFILE.get_or_init(|| {
            let base = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
            Box::leak(Box::new(culprit_model::Profile {
                id: &NO_DRIVER_ID,
                debug_name: "FixtureCliNoDriver",
                products: base.products,
                connection: base.connection,
                plan: base.plan,
                grammar: base.grammar,
                catalog: base.catalog,
                capabilities: base.capabilities,
                reporting: base.reporting,
            }))
        });

        let home = crate::test_home::home("conn-cmd-validation");
        let full = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        full.connections()
            .add(NewConnection {
                name: "pg-pw".into(),
                input: "postgres://reader@db.invalid:5432/shop".into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();

        let excluded = Workspace::open_in(
            home.path(),
            Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
        );
        // Empty password must NOT mask the excluded-engine refusal in set_password_in.
        let excluded_err = excluded.connections().set_password("pg-pw", &"".into()).unwrap_err();
        assert_eq!(excluded_err.code, ErrorCode::InvalidInput);
        assert_eq!(excluded_err.hint.as_deref(), Some("postgres"));

        let nodriver_roster = Arc::new(Roster::new([nodriver_profile], &[&NO_DRIVER_ID]).unwrap());
        let nodriver_ws = Workspace::open_in(home.path(), nodriver_roster);
        let nodriver_draft = NewConnection {
            name: "cli-nodriver".into(),
            input: "db.invalid:5432".into(),
            engine: Some(NO_DRIVER_ID.clone()),
            database: Some("shop".into()),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        };
        assert_eq!(nodriver_ws.connections().validate_draft(&nodriver_draft).unwrap_err().code, ErrorCode::Unsupported);

        let unsupported_draft = NewConnection {
            name: "mssql-none".into(),
            input: "mssql://reader@db.invalid/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        };
        assert_eq!(full.connections().validate_draft(&unsupported_draft).unwrap_err().code, ErrorCode::Unsupported);

        // Verify --password-stdin refuses before touching stdin for missing driver, unsupported auth, and non-password auth.
        struct CountingReader(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl std::io::Read for CountingReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(0)
            }
        }
        let stdin_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut entra_draft = NewConnection {
            name: "pg-entra".into(),
            input: "postgres://reader@db.invalid:5432/shop".into(),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        };
        assert_eq!(
            super::read_password_stdin_if_requested(&full, &mut entra_draft, true, CountingReader(stdin_reads.clone()))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        let mut excluded_draft = NewConnection {
            name: "pg-excl".into(),
            input: "postgres://reader@db.invalid:5432/shop".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        };
        assert_eq!(
            super::read_password_stdin_if_requested(
                &excluded,
                &mut excluded_draft,
                true,
                CountingReader(stdin_reads.clone())
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );
        let mut nodriver_pw_draft = nodriver_draft;
        assert_eq!(
            super::read_password_stdin_if_requested(
                &nodriver_ws,
                &mut nodriver_pw_draft,
                true,
                CountingReader(stdin_reads.clone())
            )
            .unwrap_err()
            .code,
            ErrorCode::Unsupported
        );
        assert_eq!(
            stdin_reads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "refused --password-stdin draft must never read stdin"
        );
    }

    #[tokio::test]
    async fn a_password_prompt_cannot_follow_the_alias_to_a_replacement() {
        let home = crate::test_home::home("password-alias-reused");
        let ws = super::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let draft = |host: &str| super::NewConnection {
            name: "orders".into(),
            input: format!("postgres://reader@{host}.invalid/orders").into(),
            ..Default::default()
        };
        ws.connections().add(draft("first")).unwrap();
        let out = crate::output::Out::new(crate::output::Format::Json);
        let error = super::run_set_password(&ws, "orders", &out, |_| async {
            ws.connections().replace(draft("second"))?;
            Ok(super::password::PasswordInput::Line("first-password".into()))
        })
        .await
        .unwrap_err();
        assert_eq!(error.detail, culprit_protocol::SessionActionTarget::changed().detail);
        let replacement = ws.connections().get("orders").unwrap();
        assert_eq!(replacement.host, "second.invalid");
        assert!(!replacement.has_secret);
    }

    #[tokio::test]
    async fn set_password_command_refuses_before_prompting_on_missing_excluded_missing_driver_or_non_password() {
        use super::{NewConnection, Workspace, password};
        use crate::output::Out;
        use culprit_model::AuthKind;
        use culprit_model::{EngineId, Roster, error::ErrorCode};
        use culprit_portable_roster::engine_ids;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        static NO_DRIVER_ID: EngineId = EngineId::from_static("fixture-cli-prompt-nodriver");
        static NO_DRIVER_PROFILE: std::sync::OnceLock<&'static culprit_model::Profile> = std::sync::OnceLock::new();
        let nodriver_profile = *NO_DRIVER_PROFILE.get_or_init(|| {
            let base = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
            Box::leak(Box::new(culprit_model::Profile {
                id: &NO_DRIVER_ID,
                debug_name: "FixtureCliPromptNoDriver",
                products: base.products,
                connection: base.connection,
                plan: base.plan,
                grammar: base.grammar,
                catalog: base.catalog,
                capabilities: base.capabilities,
                reporting: base.reporting,
            }))
        });

        let home = crate::test_home::home("conn-cmd-prompt-order");
        let full = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        full.connections()
            .add(NewConnection {
                name: "pg-pw".into(),
                input: "postgres://reader@db.invalid:5432/shop".into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        full.connections()
            .add(NewConnection {
                name: "pg-entra".into(),
                input: "postgres://reader@db.invalid:5432/shop".into(),
                auth: Some(AuthKind::ENTRA),
                ..Default::default()
            })
            .unwrap();

        let nodriver_roster = Arc::new(Roster::new([nodriver_profile], &[&NO_DRIVER_ID]).unwrap());
        let seeder = Workspace::open_in(home.path(), nodriver_roster.clone())
            .with_provider(
                NO_DRIVER_ID.clone(),
                culprit_workspace::ProviderRegistration::new(
                    NO_DRIVER_ID.clone(),
                    Arc::new(|_, _| Err(culprit_model::error::Error::internal("seeder factory"))),
                    culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                    vec![],
                )
                .unwrap(),
            )
            .unwrap();
        seeder
            .connections()
            .add(NewConnection {
                name: "nodriver-pw".into(),
                input: "db.invalid:5432".into(),
                engine: Some(NO_DRIVER_ID.clone()),
                database: Some("shop".into()),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        let nodriver_ws = Workspace::open_in(home.path(), nodriver_roster);
        let excluded_ws = Workspace::open_in(
            home.path(),
            Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
        );

        let prompts = Arc::new(AtomicUsize::new(0));
        let out = Out::new(crate::output::Format::Json);
        let make_reader = |counter: Arc<AtomicUsize>| {
            move |_: String| async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(password::PasswordInput::Line("should-not-prompt".into()))
            }
        };

        assert_eq!(
            super::run_set_password(&full, "does-not-exist", &out, make_reader(prompts.clone()))
                .await
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        assert_eq!(
            super::run_set_password(&full, "pg-entra", &out, make_reader(prompts.clone())).await.unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            super::run_set_password(&excluded_ws, "pg-pw", &out, make_reader(prompts.clone())).await.unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            super::run_set_password(&nodriver_ws, "nodriver-pw", &out, make_reader(prompts.clone()))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
        assert_eq!(prompts.load(Ordering::SeqCst), 0, "refused set-password must never prompt");
    }

    #[tokio::test]
    async fn add_command_validates_draft_before_emitting_argv_password_warning() {
        use super::{AddArgs, Workspace, ssh::SshArgs};
        use crate::output::Out;
        use culprit_model::{AuthKind, Environment};
        use culprit_model::{Secret, error::ErrorCode};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let home = crate::test_home::home("conn-cmd-add-warning-order");
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
        let warnings = Arc::new(AtomicUsize::new(0));
        let out = Out::new(crate::output::Format::Json);
        let args = AddArgs {
            name: "mssql-none".into(),
            url: Arc::new(Secret::from("mssql://reader:pw@db.invalid:1433/shop")),
            engine: None,
            env: Environment::Development,
            database: None,
            user: None,
            password_stdin: false,
            password_env: None,
            auth: Some(AuthKind::NONE),
            ssh: SshArgs { ssh: None, ssh_port: None, ssh_key: None },
            query_log: None,
            no_test: true,
            replace: false,
        };
        let err = super::run_add_command(&ws, args, &out, std::io::empty(), |_| {
            warnings.fetch_add(1, Ordering::SeqCst);
        })
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unsupported);
        assert_eq!(
            warnings.load(Ordering::SeqCst),
            0,
            "argv-password warning must not print before draft validation succeeds"
        );
    }

    #[test]
    fn password_stdin_enforces_byte_cap_without_echoing_input() {
        let home = crate::test_home::home("conn-cmd-stdin-cap");
        let ws = super::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let mut new = super::NewConnection {
            name: "pg-cap".into(),
            input: "postgres://reader@db.invalid:5432/shop".into(),
            ..Default::default()
        };
        let mut oversized = "CANARY_OVERLONG_PW_".to_string();
        oversized.push_str(&"x".repeat(65 * 1024));
        let err = super::read_password_stdin_if_requested(&ws, &mut new, true, oversized.as_bytes())
            .expect_err("overlong stdin password must be refused");
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
        let json = serde_json::to_string(&err).unwrap();
        assert!(!json.contains("CANARY_OVERLONG_PW_"), "error leaked stdin password: {json}");
        assert!(new.password.is_none());
    }
}
