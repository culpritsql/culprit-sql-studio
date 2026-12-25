//! Supplied XML and base64 XEL payloads are data: no file path, saved database, source read or warehouse authority is acquired.

use super::*;
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_model::{error_detail::DeliveryProblem, limits::OperationHandle, plan::NativeLogLimits};
use culprit_workspace::NativeLogFormat;

pub(crate) const NATIVE_EVENTS_TOOL: &str = "analyze_event_xml";
pub(crate) const NATIVE_EVENTS_XEL_TOOL: &str = "analyze_event_xel";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct EventXmlArgs {
    // XML exported from SQL Server Extended Events, supplied as text rather than a host filesystem path.
    xml: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct EventXelArgs {
    // Base64-encoded binary SQL Server Extended Events (.xel) payload, supplied as data rather than a host path.
    xel_base64: String,
}

pub(super) fn definition() -> Tool {
    culprit_model::i18n::scope("en", || {
        Tool::new(
            super::ToolId::NativeEvents.name(),
            format!("{}{DATA_NOTE}", culprit_model::t!("native_events.mcp.description")),
            super::ToolId::NativeEvents.input_schema(),
        )
        .with_title(culprit_model::t!("native_events.mcp.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}

pub(super) fn xel_definition() -> Tool {
    culprit_model::i18n::scope("en", || {
        Tool::new(
            super::ToolId::NativeEventsXel.name(),
            format!("{}{DATA_NOTE}", culprit_model::t!("native_events.mcp_xel.description")),
            super::ToolId::NativeEventsXel.input_schema(),
        )
        .with_title(culprit_model::t!("native_events.mcp_xel.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}

impl CulpritMcp {
    pub(super) async fn analyze_event_xml(
        &self,
        value: Value,
        operation: Option<OperationHandle>,
    ) -> ToolResult<Disclosed<Value>> {
        let input: EventXmlArgs = args(value)?;
        let format = self.event_format("xml")?;
        let limits = NativeLogLimits::default();
        if input.xml.len() > limits.input_bytes {
            return Err(too_long("xml", limits));
        }
        self.run_event_analysis(input.xml.into_bytes(), format, limits, operation).await.map_err(Into::into)
    }

    pub(super) async fn analyze_event_xel(
        &self,
        value: Value,
        operation: Option<OperationHandle>,
    ) -> ToolResult<Disclosed<Value>> {
        let input: EventXelArgs = args(value)?;
        let format = self.event_format("xel")?;
        let limits = NativeLogLimits::default();
        let max_encoded = (limits.input_bytes / 3 + 2) * 4;
        if input.xel_base64.len() > max_encoded {
            return Err(too_long("xel_base64", limits));
        }
        let decoded = decode_base64(input.xel_base64.trim()).map_err(ToolFailure::InvalidArguments)?;
        if decoded.len() > limits.input_bytes {
            return Err(too_long("xel_base64", limits));
        }
        self.run_event_analysis(decoded, format, limits, operation).await.map_err(Into::into)
    }

    /// The format of files with this extension, if the engine that reads it is installed.
    fn event_format(&self, extension: &str) -> Result<NativeLogFormat> {
        let format = NativeLogFormat::for_extension(extension)
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))?;
        self.roster().require(format.engine())?;
        Ok(format)
    }

    async fn run_event_analysis(
        &self,
        bytes: Vec<u8>,
        format: NativeLogFormat,
        limits: NativeLogLimits,
        operation: Option<OperationHandle>,
    ) -> Result<Disclosed<Value>> {
        let operation = operation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check_local_operation(&operation)?;
        let after = operation.clone();
        let language = culprit_model::i18n::current();
        let analysis = self
            .blocking
            .run(move || {
                culprit_model::i18n::scope(&language.code, || {
                    culprit_workspace::native_logs::analyze_bytes_with(&bytes, format, limits, &operation)
                })
            })
            .await?;
        check_local_operation(&after)?;
        let (analysis, target) = culprit_workspace::native_logs::prepare_presentation(
            analysis,
            self.roster(),
            culprit_model::AdviceDisclosure::Redacted,
        )?;
        let value = culprit_model::with_presentation(target, || {
            if !super::response::admits(&analysis)? {
                return Err(super::response::presentation_too_large());
            }
            super::response::value(analysis)
        })?;
        let value = super::response::bounded(value)?;
        check_local_operation(&after)?;
        Ok(Disclosed::without_evidence(value))
    }
}

fn too_long(field: &str, limits: NativeLogLimits) -> ToolFailure {
    let most = culprit_model::format::bytes(limits.input_bytes as f64);
    super::arguments::wrong(field, culprit_model::t!("mcp.error.argument.bytes", most = most))
}

fn decode_base64(text: &str) -> Result<Vec<u8>> {
    let filtered: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    if filtered.is_empty() || !filtered.len().is_multiple_of(4) {
        return Err(Error::invalid("Invalid arguments: malformed base64 payload"));
    }
    let val = |byte: u8| -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(filtered.len() / 4 * 3);
    let (chunks, _) = filtered.as_chunks::<4>();
    let last_index = chunks.len() - 1;
    for (idx, chunk) in chunks.iter().enumerate() {
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && idx != last_index) || chunk[..4 - pad].contains(&b'=') {
            return Err(Error::invalid("Invalid arguments: malformed base64 padding"));
        }
        let a = val(chunk[0]).ok_or_else(|| Error::invalid("Invalid arguments: invalid base64 character"))?;
        let b = val(chunk[1]).ok_or_else(|| Error::invalid("Invalid arguments: invalid base64 character"))?;
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            let c = val(chunk[2]).ok_or_else(|| Error::invalid("Invalid arguments: invalid base64 character"))?;
            out.push((b << 4) | (c >> 2));
            if pad == 0 {
                let d = val(chunk[3]).ok_or_else(|| Error::invalid("Invalid arguments: invalid base64 character"))?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
