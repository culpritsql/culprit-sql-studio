use crate::event_files::fixture::{FILE, event_row, file_row, flood, unlisted_files};
use crate::event_files::walk::FIRST_STEP;
use crate::plan_capture::fixture::{event_of, whole_graph};
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val};
use crate::row::{invalid_data, text};
use culprit_model::Result;
use std::collections::BTreeMap;

pub fn configuration() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("event_session_id", Val::Int(1)),
        ("max_dispatch_latency", Val::Int(120_000)),
        ("target_id", Val::Int(1)),
        ("target_package", Val::Text("package0".into())),
        ("file_path_type", Val::Text("nvarchar".into())),
        ("file_path_bytes", Val::Int(82)),
        ("file_path", Val::Text("/var/opt/mssql/log/system_health.xel".into())),
        ("max_file_size_mb", Val::Int(5)),
        ("max_rollover_files", Val::Int(4)),
    ])
}

#[derive(PartialEq, Eq)]
pub struct TargetOptions {
    pub filename: String,
    pub max_file_size: Option<u32>,
    pub max_rollover_files: Option<u32>,
}

impl TargetOptions {
    pub fn from_rows(rows: Vec<crate::row::NativeRow>) -> Result<Self> {
        let mut fields = BTreeMap::new();
        for row in rows {
            if fields.insert(text(&row, "name")?, text(&row, "value")?).is_some() {
                return Err(invalid_data());
            }
        }
        let filename = fields.remove("filename").ok_or_else(invalid_data)?;
        let max_file_size =
            fields.remove("max_file_size").map(|value| value.parse::<u32>()).transpose().map_err(|_| invalid_data())?;
        let max_rollover_files = fields
            .remove("max_rollover_files")
            .map(|value| value.parse::<u32>())
            .transpose()
            .map_err(|_| invalid_data())?;
        if !fields.is_empty() {
            return Err(invalid_data());
        }
        Ok(Self { filename, max_file_size, max_rollover_files })
    }

    pub fn with_filename(&self, filename: &str) -> String {
        let mut fields = vec![format!("filename=N'{}'", quote(filename))];
        if let Some(size) = self.max_file_size {
            fields.push(format!("max_file_size=({size})"));
        }
        if let Some(files) = self.max_rollover_files {
            fields.push(format!("max_rollover_files=({files})"));
        }
        fields.join(",")
    }
}

pub fn quote(value: &str) -> String {
    value.replace('\'', "''")
}

pub fn field(name: &str, value: &str) -> NativeRow {
    NativeRow::of(&[("name", Val::Text(name.into())), ("value", Val::Text(value.into()))])
}

/// A file with one deadlock, half a minute before the recording's clock.
pub fn recorded() -> Answers {
    let at = "2020-01-01T05:59:30.1234567Z";
    vec![
        (&["AS file_path_type"], vec![configuration()]),
        (&["AS written_later"], vec![file_row(FILE)]),
        (&["AS first_at"], vec![]),
        (
            &["object_name=N'xml_deadlock_report'"],
            vec![event_row(1, 4_096, at, &event_of(at, &whole_graph(CUSTOMER_VALUE)))],
        ),
    ]
}

/// A storm of deadlocks on a server that doesn't list its files.
pub fn recorded_storm() -> Answers {
    let storm = flood(FIRST_STEP, |at| event_of(at, &whole_graph(CUSTOMER_VALUE)));
    let known = vec![storm[0].clone()];
    let first = NativeRow::of(&[("first_at", Val::Text("2020-01-01T05:00:00Z".into()))]);
    vec![
        (&["AS file_path_type"], vec![configuration()]),
        (&["AS written_later"], vec![unlisted_files()]),
        (&["AS first_at"], vec![first]),
        (&["object_name=N'xml_deadlock_report') named"], storm),
        // The server finds an event by its time, and only that one.
        (&["object_name=N'xml_deadlock_report' AND"], known),
        (&["object_name=N'xml_deadlock_report' AND"], vec![]),
    ]
}
