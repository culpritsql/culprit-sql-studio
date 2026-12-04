//! JSON parse diagnostics contain only an error category and safe source coordinates.

use crate::{i18n::Message, message};

#[derive(Clone, Copy)]
struct Position {
    line: usize,
    column: Option<usize>,
}

/// Render the JSON failure category and, given the original parser input, its position in characters.
pub fn json_parse_message(error: &serde_json::Error, original: Option<&[u8]>) -> Message {
    use serde_json::error::Category as Json;
    let category = match error.classify() {
        Json::Io => message!("plans.parse.io"),
        Json::Syntax => message!("plans.parse.syntax"),
        Json::Data => message!("plans.parse.data"),
        Json::Eof => message!("plans.parse.end_of_input"),
    };
    match original.and_then(|text| json_position(error, text)) {
        Some(Position { line, column: Some(column) }) => {
            message!("plans.parse.position", category = category, line = line, column = column)
        }
        Some(Position { line, column: None }) => message!("plans.parse.line", category = category, line = line),
        None => category,
    }
}

fn json_position(error: &serde_json::Error, original: &[u8]) -> Option<Position> {
    let line = error.line();
    let source_line = original.split(|byte| *byte == b'\n').nth(line.checked_sub(1)?)?;
    let column = match error.column() {
        0 => None,
        _ if error.is_eof() => None,
        byte_column => character_column(source_line, byte_column),
    };
    Some(Position { line, column })
}

fn character_column(line: &[u8], byte_column: usize) -> Option<usize> {
    let line = std::str::from_utf8(line).ok()?;
    // A JSON reader can stop on the first byte of a character. Count that character once.
    (byte_column <= line.len()).then(|| line[..line.ceil_char_boundary(byte_column)].chars().count())
}
