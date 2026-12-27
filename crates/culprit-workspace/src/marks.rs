//! Marks: moments put on a connection's timeline by a person, a CI pipeline or a coding agent ("deploy v1.4.2",
//! "migration 0042 applied"), so charts and What changed line regressions up with them. Kept next to the connection's
//! reports in `marks.json`, so they move with a rename and go with the connection.

use std::path::{Path, PathBuf};

use chrono::SubsecRound;
use culprit_core::ChangeEvent;
use culprit_model::{
    error::{Error, Result},
    events::{EventKind, EventSource},
    format,
    i18n::MessageValue,
    message, parse_utc_instant, t,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::private_fs;

/// Marks kept per connection; the oldest go first.
const MAX_MARKS: usize = 500;
const MAX_TEXT: usize = 200;
const MAX_CLOCK_SKEW: chrono::TimeDelta = chrono::TimeDelta::minutes(1);

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
pub struct Mark {
    pub id: String,
    /// When it happened (UTC, ISO 8601), which can be earlier than when it was marked.
    pub at: String,
    pub text: String,
    /// "cli", "app", or the coding agent's name.
    pub by: String,
    pub created_at: String,
}

impl Mark {
    fn instant(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        parse_utc_instant(&self.at).ok()
    }

    pub fn event(&self) -> ChangeEvent {
        // What a person or a pipeline said about the moment. It's no value from a table, so a shared copy shows it.
        let title = message!("engine.marks.title", text = MessageValue::name(&self.text));
        let mut event = ChangeEvent::new(EventKind::Mark, EventSource::Mark, &self.id, &self.at, title);
        event.by = Some(self.by.clone());
        event.mark_id = Some(self.id.clone());
        event
    }
}

fn path(dir: &Path) -> PathBuf {
    dir.join("marks.json")
}

/// Every mark, oldest first. A file that can't be read doesn't show that there are no marks.
pub fn list(dir: &Path) -> Result<Vec<Mark>> {
    const MAX_MARKS_BYTES: u64 = 4 * 1024 * 1024;
    let file = path(dir);
    let bytes = match private_fs::read_regular_bounded(&file, MAX_MARKS_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(unreadable(&file, error)),
    };
    let mut marks: Vec<Mark> =
        serde_json::from_slice(&bytes).map_err(|_| unreadable(&file, std::io::ErrorKind::InvalidData.into()))?;
    marks.sort_by_cached_key(Mark::instant);
    Ok(marks)
}

fn unreadable(file: &Path, cause: std::io::Error) -> Error {
    let error = private_fs::io_error(file, cause);
    let why = error.message_source();
    error.with_message(message!("engine.marks.unreadable", file = file.display().to_string(), why = why))
}

fn save(dir: &Path, marks: &[Mark]) -> Result<()> {
    private_fs::create_dir(dir).map_err(|e| crate::private_fs::io_error(dir, e))?;
    let json = serde_json::to_vec_pretty(marks).map_err(|e| Error::internal(e.to_string()))?;
    crate::RequestOperation::begin_commit()?;
    private_fs::write_atomic(&path(dir), &json).map_err(|e| crate::private_fs::io_error(dir, e))
}

/// Check a timeline mark without touching the store.
pub fn validate(text: &str, at: Option<&str>) -> Result<()> {
    normalized(text, at, chrono::Utc::now()).map(|_| ())
}

fn normalized(
    text: &str,
    at: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(String, chrono::DateTime<chrono::Utc>)> {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() {
        return Err(Error::invalid(t!("engine.marks.empty")));
    }
    if text.chars().count() > MAX_TEXT {
        return Err(Error::invalid(t!("engine.marks.too_long", max = format::digits(MAX_TEXT.to_string()))));
    }
    let at = match at {
        Some(at) => {
            let instant = parse_utc_instant(at).map_err(|_| {
                Error::invalid(t!("engine.marks.bad_timestamp", at = at)).with_hint(t!("engine.types.timestamp_hint"))
            })?;
            if instant > now + MAX_CLOCK_SKEW {
                return Err(Error::invalid(t!("engine.marks.future")));
            }
            instant
        }
        None => now.trunc_subsecs(0),
    };
    Ok((text, at))
}

/// Put `text` on the timeline at `at` (default: now). One line, at most 200 characters, not in the future.
pub fn add(dir: &Path, text: &str, at: Option<&str>, by: &str) -> Result<Mark> {
    let now = chrono::Utc::now();
    let (text, at) = normalized(text, at, now)?;
    let file = path(dir);
    let _lock = private_fs::lock(&file).map_err(|e| private_fs::io_error(&file, e))?;
    let mut marks = list(dir)?;
    let mut stamp = now.timestamp_millis();
    while marks.iter().any(|m| m.id == format!("m{stamp}")) {
        stamp += 1;
    }
    let mark = Mark {
        id: format!("m{stamp}"),
        at: at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
        text,
        by: by.chars().take(60).collect(),
        created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    let position = marks.partition_point(|saved| saved.instant() <= Some(at));
    marks.insert(position, mark.clone());
    if marks.len() > MAX_MARKS {
        marks.drain(..marks.len() - MAX_MARKS);
    }
    crate::RequestOperation::record_result(save(dir, &marks), crate::EffectReceipt::MarkWritten)?;
    Ok(mark)
}

pub fn remove(dir: &Path, id: &str) -> Result<Mark> {
    let file = path(dir);
    let _lock = private_fs::lock(&file).map_err(|e| private_fs::io_error(&file, e))?;
    let mut marks = list(dir)?;
    let index = marks.iter().position(|m| m.id == id).ok_or_else(|| {
        Error::not_found(t!("engine.marks.not_found", id = id)).with_hint(t!("engine.marks.not_found_hint"))
    })?;
    let removed = marks.remove(index);
    save(dir, &marks)?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rejected_marks_file_is_never_replaced_on_mutation() {
        let home = tempfile::tempdir().unwrap();
        let file = path(home.path());
        let before = b"CANARY_MARKS_26ac";
        std::fs::write(&file, before).unwrap();
        let read = list(home.path()).map(|marks| marks[0].clone());
        for error in [read, add(home.path(), "new", None, "cli"), remove(home.path(), "id")] {
            let error = error.unwrap_err();
            let said = format!("The marks can't be read from {}: This file is invalid or too large.", file.display());
            assert_eq!(error.message, said);
            assert!(!serde_json::to_string(&error).unwrap().contains("CANARY_MARKS_26ac"));
            assert_eq!(std::fs::read(&file).unwrap(), before);
        }
    }

    #[test]
    fn timeline_retains_the_original_mark_identifier_independently_of_the_event_id() {
        let mark = Mark {
            id: "Deploy:Blue".into(),
            at: "2026-10-11T14:05:00Z".into(),
            text: "release".into(),
            by: "app".into(),
            created_at: "2026-10-11T14:05:00Z".into(),
        };
        let mut wire = serde_json::to_value(mark.event()).unwrap();
        let event: ChangeEvent = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(event.mark_id.as_deref(), Some(mark.id.as_str()));
        wire.as_object_mut().unwrap().remove("mark_id");
        let legacy: ChangeEvent = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(legacy.mark_id, None);
        assert_eq!(serde_json::to_value(legacy).unwrap(), wire);
    }

    /// Somebody typed it about a deploy, so nobody has to guess what happened then. A password in it stays a password.
    #[test]
    fn everybody_reads_a_mark_and_nobody_a_password_in_it() {
        use culprit_model::{disclosure::SqlDisclosure, events::around_then, i18n::ReportText};
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let policy = SqlDisclosure::redacted(engine);
        for (typed, shown) in
            [("deploy v1.4.2 (4217)", "deploy v1.4.2 (4217)"), ("run password=hunter2", "run password=")]
        {
            let mark = Mark {
                id: "1".into(),
                at: "2026-10-11T14:05:00Z".into(),
                text: typed.into(),
                by: "app".into(),
                created_at: "2026-10-11T14:05:00Z".into(),
            };
            let mut event = mark.event();
            assert_eq!(event.title.text(), typed);
            let before = [event.clone()];
            let around = ReportText::worded(|| around_then(&before).unwrap());
            assert_eq!(around, format!("a mark (\"{typed}\")"));
            crate::presentation::disclosure::change_event(&mut event, policy);
            for text in [event.title.text().to_owned(), policy.report_text(&around).to_string()] {
                assert!(text.contains(shown) && !text.contains("hunter2"), "{text}");
            }
        }
    }

    #[test]
    fn retention_drops_the_oldest_instant_and_keeps_simultaneous_marks_in_insertion_order() {
        let home = tempfile::tempdir().unwrap();
        let mut saved: Vec<_> = (0..MAX_MARKS)
            .map(|index| Mark {
                id: format!("existing-{index}"),
                at: "2026-03-04T12:00:00.000000001Z".into(),
                text: "release".into(),
                by: "ci".into(),
                created_at: "2026-03-04T12:00:01Z".into(),
            })
            .collect();
        saved[0].at = "2026-03-04T13:00:00+01:00".into();
        std::fs::write(path(home.path()), serde_json::to_vec(&saved).unwrap()).unwrap();

        let new = add(home.path(), "deployed", Some("2026-03-04T14:00:00.000000001+02:00"), "ci").unwrap();
        assert_eq!(new.at, "2026-03-04T12:00:00.000000001Z");
        let retained = list(home.path()).unwrap();
        assert_eq!(retained[..MAX_MARKS - 1], saved[1..]);
        assert_eq!(retained.last(), Some(&new));
    }

    #[test]
    fn marks_round_trip() {
        let dir = std::env::temp_dir().join(format!("culprit-marks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = add(&dir, "  deploy\n v1.4.2 ", Some("2026-10-11T12:00:00Z"), "cli").unwrap();
        assert_eq!(a.text, "deploy v1.4.2");
        assert_eq!(a.at, "2026-10-11T12:00:00Z");
        assert!(add(&dir, "", None, "cli").is_err());
        assert!(add(&dir, "later", Some("2999-01-01T00:00:00Z"), "cli").is_err());
        let b = add(&dir, "migration 0042", Some("2026-10-11T11:00:00Z"), "claude-code").unwrap();
        let listed = list(&dir).unwrap();
        assert_eq!(listed.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(), vec!["migration 0042", "deploy v1.4.2"]);
        assert_eq!(b.event().by.as_deref(), Some("claude-code"));
        remove(&dir, &a.id).unwrap();
        assert_eq!(list(&dir).unwrap().len(), 1);
        assert!(remove(&dir, "nope").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // What a person reads, word for word: its messages come from locales/en.json.
    #[test]
    fn a_mark_that_cannot_be_kept_says_why_in_english() {
        let dir = std::env::temp_dir().join(format!("culprit-marks-english-{}", std::process::id()));
        let said = |text: &str, at: Option<&str>| add(&dir, text, at, "cli").unwrap_err();
        assert_eq!(said(" ", None).message, "A mark needs a few words, e.g. \"deploy v1.4.2\"");
        assert_eq!(said(&"x".repeat(201), None).message, "A mark is at most 200 characters");
        let e = said("deploy", Some("yesterday"));
        assert_eq!(e.message, "`yesterday` isn't a timestamp");
        assert_eq!(e.hint.as_deref(), Some("Use ISO 8601 with a time zone, e.g. 2026-10-11T14:05:00Z"));
        assert_eq!(said("deploy", Some("2999-01-01T00:00:00Z")).message, "A mark can't be in the future");
        let e = remove(&dir, "nope").unwrap_err();
        assert_eq!(e.message, "No mark 'nope' on this connection");
        assert_eq!(e.hint.as_deref(), Some("`culprit events <connection>` lists them"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <Mark as ts_rs::TS>::export(&config).unwrap();
    }
}
