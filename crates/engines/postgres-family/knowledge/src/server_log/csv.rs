use super::{InputEnd, NativeLogLimits, NativeLogProblem, ParsedLogBatch, ParsedLogPage, StructuredFormat, record};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldState {
    Start,
    Unquoted,
    Quoted,
    AfterQuote,
}

/// One bounded CSV record. Quoted newlines are data; neither line splitting nor SQL text determines framing.
struct Record {
    columns: &'static [&'static str],
    fields: Vec<String>,
    field: String,
    state: FieldState,
}
impl Record {
    fn new(format: StructuredFormat) -> Self {
        Self { columns: format.columns(), fields: vec![], field: String::new(), state: FieldState::Start }
    }
    fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.state == FieldState::Start
    }
    fn end_field(&mut self) -> std::result::Result<(), NativeLogProblem> {
        if self.fields.len() >= self.columns.len() {
            return Err(NativeLogProblem::CsvColumnCount);
        }
        self.fields.push(std::mem::take(&mut self.field));
        self.state = FieldState::Start;
        Ok(())
    }
    fn finish(mut self, limits: NativeLogLimits) -> std::result::Result<Option<super::LogRecord>, NativeLogProblem> {
        if self.state == FieldState::Quoted {
            return Err(NativeLogProblem::MalformedRecord);
        }
        self.end_field()?;
        if self.fields.len() != self.columns.len() {
            return Err(NativeLogProblem::CsvColumnCount);
        }
        let fields: BTreeMap<_, _> = self
            .columns
            .iter()
            .copied()
            .zip(self.fields)
            .map(|(key, value)| (key.to_owned(), Value::String(value)))
            .collect();
        record::decode(fields, limits)
    }
    fn character(&mut self, value: char) -> std::result::Result<(), NativeLogProblem> {
        match (self.state, value) {
            (FieldState::Start, '"') => self.state = FieldState::Quoted,
            (FieldState::Quoted, '"') => self.state = FieldState::AfterQuote,
            (FieldState::AfterQuote, '"') => {
                self.field.push('"');
                self.state = FieldState::Quoted;
            }
            (FieldState::Start | FieldState::Unquoted | FieldState::AfterQuote, ',') => self.end_field()?,
            (FieldState::AfterQuote, _) | (FieldState::Unquoted, '"') => return Err(NativeLogProblem::MalformedRecord),
            (state, value) => {
                self.field.push(value);
                if state == FieldState::Start {
                    self.state = FieldState::Unquoted;
                }
            }
        }
        Ok(())
    }
}

pub(super) fn parse(input: &str, format: StructuredFormat, limits: NativeLogLimits, end: InputEnd) -> ParsedLogPage {
    let mut batch = ParsedLogBatch::new();
    let mut consumed_bytes = 0;
    let mut record = Record::new(format);
    let mut characters = input.char_indices();
    while let Some((offset, value)) = characters.next() {
        if batch.records_examined as usize == limits.records {
            batch.stopped = Some(NativeLogProblem::RecordLimit);
            break;
        }
        if record.state != FieldState::Quoted && matches!(value, '\n' | '\r') {
            let mut next = offset + 1;
            if value == '\r' {
                match characters.next() {
                    Some((_, '\n')) => next += 1,
                    None if end == InputEnd::Open => break,
                    _ => {
                        batch.stopped = Some(NativeLogProblem::MalformedRecord);
                        break;
                    }
                }
            }
            batch.accept(record.finish(limits));
            consumed_bytes = next;
            record = Record::new(format);
        } else if let Err(problem) = record.character(value) {
            // Quoted fields span lines. A framing error leaves the cursor at the previous boundary.
            batch.stopped = Some(problem);
            break;
        }
    }
    if end == InputEnd::Sealed && batch.stopped.is_none() && !record.is_empty() {
        batch.accept(record.finish(limits));
        consumed_bytes = input.len();
    }
    ParsedLogPage { batch, consumed_bytes }
}
