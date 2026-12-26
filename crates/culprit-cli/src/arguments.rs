//! Project parser diagnostics before Clap writes to either stream. Flags, usage and valid choices
//! come from our command definitions. Rejected tokens, free-form suggestions and parser sources do not. Only a mistyped
//! time span is shown again: without it nobody sees what was wrong.
use clap::{
    CommandFactory,
    builder::{PossibleValue, PossibleValuesParser, TypedValueParser},
    error::{ContextKind, ContextValue, ErrorKind},
};
use culprit_model::REDACTED_PLACEHOLDER;
use culprit_model::window::WindowMinutes;
use culprit_model::{Environment, Severity, t};
use culprit_protocol::PublishedResourceCursor;
use std::error::Error;

use crate::Cli;

/// Help and parsing share a single set of names.
pub(crate) fn choices<T, N>(entries: impl IntoIterator<Item = (N, T)>) -> impl TypedValueParser<Value = T>
where
    T: Clone + Send + Sync + 'static,
    N: Into<PossibleValue>,
{
    let entries: Vec<(PossibleValue, T)> = entries.into_iter().map(|(name, value)| (name.into(), value)).collect();
    PossibleValuesParser::new(entries.iter().map(|(name, _)| name.clone())).map(move |selected| {
        entries
            .iter()
            .find(|(name, _)| name.matches(&selected, false))
            .expect("Clap validated the registered choice")
            .1
            .clone()
    })
}

pub(crate) fn environments() -> impl TypedValueParser<Value = Environment> {
    choices([
        ("production", Environment::Production),
        ("staging", Environment::Staging),
        ("development", Environment::Development),
        ("local", Environment::Local),
    ])
}

pub(crate) fn severities() -> impl TypedValueParser<Value = Severity> {
    choices([("low", Severity::Low), ("medium", Severity::Medium), ("high", Severity::High)])
}

pub(crate) fn clouds() -> impl TypedValueParser<Value = culprit_workspace::Cloud> {
    use culprit_workspace::Cloud;
    choices([("azure", Cloud::Azure), ("aws", Cloud::Aws)])
}

/// Only parsers in this module can attest to an input-independent validation message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ValidationMessage(String);

impl std::fmt::Display for ValidationMessage {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.0)
    }
}
impl Error for ValidationMessage {}

/// Says which time span was typed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TimeSpanMessage(String);

impl std::fmt::Display for TimeSpanMessage {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.0)
    }
}
impl Error for TimeSpanMessage {}

pub(crate) fn public_error(mut error: clap::Error) -> clap::Error {
    use ContextKind as Context;
    let kind = error.kind();
    if matches!(
        kind,
        ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand | ErrorKind::DisplayVersion
    ) {
        return error;
    }
    if kind == ErrorKind::ValueValidation && error.source().is_some_and(|source| source.is::<TimeSpanMessage>()) {
        return error;
    }
    let hidden = || ContextValue::String(REDACTED_PLACEHOLDER.into());
    if kind == ErrorKind::ValueValidation
        && error.source().is_some_and(|source| {
            source.is::<ValidationMessage>()
                || source.is::<std::num::ParseIntError>()
                || source.is::<std::num::ParseFloatError>()
        })
    {
        // Clap displays the offending value separately, even for a safe custom parser failure.
        error.insert(Context::InvalidValue, hidden());
        return error;
    }

    // Rebuild without the raw source or formatted message. Unknown flags and subcommands are input,
    // whereas conflicting and required argument names are supplied by the registered command.
    let mut public = clap::Error::new(kind).with_cmd(&Cli::command());
    for (field, value) in error.context() {
        let safe = match field {
            Context::InvalidArg if kind == ErrorKind::UnknownArgument => hidden(),
            Context::InvalidSubcommand if kind != ErrorKind::MissingSubcommand => hidden(),
            Context::InvalidValue if !matches!(value, ContextValue::String(text) if text.is_empty()) => hidden(),
            Context::InvalidArg
            | Context::InvalidSubcommand
            | Context::InvalidValue
            | Context::PriorArg
            | Context::ValidSubcommand
            | Context::ValidValue
            | Context::ActualNumValues
            | Context::ExpectedNumValues
            | Context::MinValues
            | Context::SuggestedSubcommand
            | Context::SuggestedArg
            | Context::SuggestedValue
            | Context::Usage => value.clone(),
            _ => continue,
        };
        public.insert(field, safe);
    }
    public
}

pub(crate) fn parse_window_arg(text: &str) -> Result<u32, TimeSpanMessage> {
    WindowMinutes::typed(text).map(WindowMinutes::minutes).map_err(TimeSpanMessage)
}

pub(crate) fn parse_window_days_arg(text: &str) -> Result<u32, TimeSpanMessage> {
    let days =
        text.trim().parse::<u32>().map_err(|_| TimeSpanMessage(t!("cli.window_days.unreadable", text = text)))?;
    WindowMinutes::from_days(days).map_err(TimeSpanMessage)?;
    Ok(days)
}

pub(crate) fn parse_workload_population(
    value: &str,
) -> Result<culprit_model::identity::NativeIdentity, ValidationMessage> {
    let identity = culprit_model::identity::NativeIdentity::new(value);
    if identity.is_valid() { Ok(identity) } else { Err(ValidationMessage(t!("cli.scan.workload_population_invalid"))) }
}

pub(crate) fn parse_hours(text: &str) -> Result<f64, TimeSpanMessage> {
    crate::locks::parse_since(text).map_err(|error| {
        TimeSpanMessage(match error.hint {
            Some(hint) => format!("{}. {hint}", error.message),
            None => error.message,
        })
    })
}

pub(crate) fn parse_cursor(value: &str) -> Result<PublishedResourceCursor, ValidationMessage> {
    const MAX_CURSOR_BYTES: usize = 4096;
    let invalid = || ValidationMessage(t!("resources.cli.invalid_cursor"));
    if value.len() > MAX_CURSOR_BYTES {
        return Err(invalid());
    }
    let cursor: PublishedResourceCursor = serde_json::from_str(value).map_err(|_| invalid())?;
    if !culprit_model::valid_digest(&cursor.selection_key) || !cursor.position.is_valid() {
        return Err(invalid());
    }
    Ok(cursor)
}

#[cfg(test)]
mod tests {
    use culprit_model::{Environment, Severity, t};

    use super::*;
    use clap::Parser;

    #[test]
    fn connection_commands_share_environment_and_permission_values() {
        use crate::{Command::Conn, conn_cmd::ConnCommand};
        use culprit_model::AuthKind;
        use culprit_workspace::AgentAccess;
        let parsed = |args: &[&str]| Cli::try_parse_from(args).unwrap().command;
        let Conn(ConnCommand::Add(add)) =
            parsed(&["culprit", "conn", "add", "shop", "--url", "db", "--env", "staging", "--auth", "aws-iam"])
        else {
            panic!()
        };
        let Conn(ConnCommand::Set(set)) =
            parsed(&["culprit", "conn", "set", "shop", "--env", "staging", "--agent", "stats"])
        else {
            panic!()
        };
        assert_eq!(add.env, Environment::Staging);
        assert_eq!(set.env, Some(add.env));
        assert_eq!(add.auth, Some(AuthKind::AWS_IAM));
        assert_eq!(set.agent, Some(AgentAccess::Stats));
    }

    #[test]
    fn parser_accepts_only_the_published_commands_formats_and_severities() {
        let cli = Cli::try_parse_from(["culprit", "scan", "shop", "--fail-on", "high", "--format", "md"]).unwrap();
        let crate::Command::Scan(scan) = cli.command else { panic!() };
        assert_eq!(scan.fail_on, Some(Severity::High));
        assert!(Cli::try_parse_from(["culprit", "scan", "shop", "--fail-on", "critical"]).is_err());
        assert!(Cli::try_parse_from(["culprit", "scan", "shop", "--format", "markdown"]).is_err());
        let err = Cli::try_parse_from(["culprit", "check-sql"]).err().unwrap();
        assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn warehouse_triage_accepts_the_action_markdown_request() {
        let cli = Cli::try_parse_from([
            "culprit",
            "agent",
            "triage-warehouse",
            "--warehouse-evidence",
            "read-only.json",
            "--window",
            "24h",
            "--fail-on",
            "high",
            "--format",
            "md",
        ])
        .unwrap();
        assert_eq!(cli.format, Some(crate::Format::Md));
        assert!(crate::writes_markdown(&cli.command));
    }

    #[test]
    fn inline_sql_accepts_leading_line_comments_without_rewriting_the_statement() {
        let sql = "-- private_diagnostic\nSELECT 1";
        let index = "-- private_ddl\nCREATE INDEX i ON t(id)";
        let parsed = |args: &[&str]| Cli::try_parse_from(args).unwrap().command;
        let crate::Command::Run(run) = parsed(&["culprit", "run", "x", "--sql", sql]) else { panic!() };
        assert_eq!(run.sql, sql);
        let crate::Command::Explain(explain) =
            parsed(&["culprit", "explain", "x", "--sql", sql, "--with-index", index])
        else {
            panic!()
        };
        assert_eq!(explain.sql.as_deref(), Some(sql));
        assert_eq!(explain.with_index, [index]);
        let crate::Command::Saved(crate::SavedCommand::Add { sql: saved, .. }) =
            parsed(&["culprit", "saved", "add", "x", "--sql", sql])
        else {
            panic!()
        };
        assert_eq!(saved.as_deref(), Some(sql));
    }

    #[test]
    fn a_mistyped_time_span_is_shown_and_any_other_rejected_value_is_not() {
        let said = |args: &[&str]| public_error(Cli::try_parse_from(args).err().unwrap()).to_string();
        for (option, typed, message) in [
            ("--recent", "soon", "'soon' for '--recent <RECENT>': Can't read `soon` as a time span. Use"),
            ("--window", "soon", "'soon' for '--window <DURATION>': \"soon\" isn't a window: write it as 6h"),
            ("--window", "929d", "'929d' for '--window <DURATION>': \"929d\" is longer than the 90 days"),
            (
                "--window-days",
                "2h",
                "'2h' for '--window-days <WINDOW_DAYS>': \"2h\" isn't a number of whole days. Write it as 7",
            ),
            ("--window-days", "0", "'0' for '--window-days <WINDOW_DAYS>': \"0d\" is an empty window"),
        ] {
            let command = if option == "--recent" { "changes" } else { "scan" };
            let error = said(&["culprit", command, "shop", option, typed]);
            assert!(error.contains(message), "{error}");
        }
        let error = said(&["culprit", "changes", "shop", "--min-runs", "soon"]);
        assert!(error.contains("--min-runs") && !error.contains("soon"), "{error}");
    }
}
