//! Project parser diagnostics before Clap writes to either stream. Flags, usage and valid choices
//! come from our command definitions. Rejected tokens, free-form suggestions and parser sources do not.
use clap::{
    CommandFactory,
    error::{ContextKind, ContextValue, ErrorKind},
};
use culprit_core::{PublishedResourceCursor, t};
use culprit_model::REDACTED_PLACEHOLDER;
use culprit_workspace::window::WindowMinutes;
use std::error::Error;

use crate::Cli;

/// Only parsers in this module can attest to an input-independent validation message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ValidationMessage(String);

impl std::fmt::Display for ValidationMessage {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.0)
    }
}
impl Error for ValidationMessage {}

pub(crate) fn public_error(mut error: clap::Error) -> clap::Error {
    use ContextKind as Context;
    let kind = error.kind();
    if matches!(
        kind,
        ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand | ErrorKind::DisplayVersion
    ) {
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

pub(crate) fn parse_window_arg(text: &str) -> Result<u32, ValidationMessage> {
    WindowMinutes::parse(text).map(WindowMinutes::minutes).map_err(ValidationMessage)
}

pub(crate) fn parse_window_days_arg(text: &str) -> Result<u32, ValidationMessage> {
    let days = text
        .trim()
        .parse::<u32>()
        .map_err(|_| ValidationMessage(t!("model.window_input.invalid", text = REDACTED_PLACEHOLDER)))?;
    WindowMinutes::from_days(days).map_err(ValidationMessage)?;
    Ok(days)
}

pub(crate) fn parse_workload_population(
    value: &str,
) -> Result<culprit_core::telemetry::NativeIdentity, ValidationMessage> {
    let identity = culprit_core::telemetry::NativeIdentity::new(value);
    if identity.is_valid() { Ok(identity) } else { Err(ValidationMessage(t!("cli.scan.workload_population_invalid"))) }
}

pub(crate) fn parse_hours(text: &str) -> Result<f64, ValidationMessage> {
    crate::locks::parse_since(text).map_err(|error| {
        ValidationMessage(match error.hint {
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
    if !culprit_core::telemetry::valid_digest(&cursor.selection_key) || !cursor.position.is_valid() {
        return Err(invalid());
    }
    Ok(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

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
    fn invalid_ranges_preserve_their_specific_guidance_and_do_not_repeat_the_input() {
        let input = "929292929d";
        let error = parse_window_arg(input).unwrap_err();
        assert_eq!(error.to_string(), t!("model.window_input.too_long", text = REDACTED_PLACEHOLDER));
        assert!(!error.to_string().contains(input));
        let error = parse_window_days_arg("0").unwrap_err();
        assert_eq!(error.to_string(), t!("model.window_input.empty", text = REDACTED_PLACEHOLDER));
    }
}
