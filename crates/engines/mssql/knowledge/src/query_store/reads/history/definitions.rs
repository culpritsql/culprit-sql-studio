//! Fetch only referenced definitions. Length probes pack bounded payload batches; SQL never truncates a payload.
use crate::query_store::definitions::{ReferencedPlan, StoredDefinition, StoredPlan, StoredQuery};
use crate::query_store::history::{HistoryPage, HistoryRow};
use crate::query_store::identity::{plan_identity, query_identity};
use crate::query_store::reads::catalog_sql as sql;
use crate::row::NativeRow;
use crate::row::{integer, invalid_data as malformed, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::dialect::GrammarProfile;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{NativePlanIdentity, NativeQueryIdentity, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, MAX_CURSOR_BYTES, TelemetryStream};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const MAX_REFERENCED_PLANS: usize = 10_000;
const LENGTH_BATCH_ROWS: usize = 128;
const RECORD_OVERHEAD_BYTES: usize = 4096;
// A UTF-16 source code unit can become a six-byte JSON escape. Redaction replacements fit the metadata reserve.
const JSON_BYTES_PER_SOURCE_BYTE: usize = 3;

#[derive(Default)]
pub(super) struct Definitions {
    plans: BTreeMap<i64, Arc<NativePlanIdentity>>,
    queries: BTreeMap<i64, NativeQueryIdentity>,
    missing: BTreeSet<i64>,
    frozen: bool,
}

#[derive(Serialize, Deserialize)]
struct DefinitionCursor {
    stream: TelemetryStream,
    interval: String,
    offset: usize,
}

impl Definitions {
    pub(super) fn is_frozen(&self) -> bool {
        self.frozen
    }

    pub(super) fn reference(&mut self, row: &NativeRow) -> Result<ReferencedPlan> {
        if self.frozen {
            return Err(CollectionStop::InvalidPage.error());
        }
        let id = integer(row, "plan_id")?;
        if !self.plans.contains_key(&id)
            && !self.missing.contains(&id)
            && self.plans.len() + self.missing.len() >= MAX_REFERENCED_PLANS
        {
            return Err(CollectionStop::RowLimit.error());
        }
        let Some(identity) = plan_identity(row)? else {
            if self.plans.contains_key(&id) {
                return Err(CollectionStop::SourceChanged.error());
            }
            self.missing.insert(id);
            return Ok(ReferencedPlan::Missing(id));
        };
        let query_id = identity.query.query_id.parse().map_err(|_| malformed())?;
        if identity.plan_id != id.to_string()
            || self.missing.contains(&id)
            || self.plans.get(&id).is_some_and(|before| before.as_ref() != &identity)
            || self.queries.get(&query_id).is_some_and(|before| before != &identity.query)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.queries.entry(query_id).or_insert_with(|| identity.query.clone());
        let plan = self.plans.entry(id).or_insert_with(|| Arc::new(identity));
        Ok(ReferencedPlan::Identified(Arc::clone(plan)))
    }

    pub(super) async fn page<R: SqlServerSession>(
        &mut self,
        session: &mut R,
        interval: &str,
        budget: &CollectionBudget,
        stream: TelemetryStream,
        token: Option<&str>,
        layout: crate::query_store::reads::layout::NativeLayout,
    ) -> std::result::Result<HistoryPage, ReadError> {
        self.frozen = true;
        let offset = cursor_offset(token, stream, interval)?;
        let ids: Vec<_> = match stream {
            TelemetryStream::QueryDefinitions => self.queries.keys().copied().collect(),
            TelemetryStream::PlanDefinitions => self.plans.keys().copied().collect(),
            _ => return Err(malformed().into()),
        };
        if offset > ids.len() {
            return Err(malformed().into());
        }
        if offset == ids.len() {
            return Ok(if stream == TelemetryStream::PlanDefinitions && !self.missing.is_empty() {
                HistoryPage::Stopped(CollectionStop::MissingDefinitions)
            } else {
                HistoryPage::Page { records: vec![], next_cursor: None }
            });
        }
        let end = (offset + LENGTH_BATCH_ROWS.min(budget.page_rows as usize)).min(ids.len());
        let lengths_sql =
            if stream == TelemetryStream::QueryDefinitions { sql::QUERY_LENGTHS } else { sql::PLAN_LENGTHS };
        let rows = session.query(lengths_sql, vec![ids_parameter(&ids[offset..end])?], end - offset).await?;
        if rows.len() != end - offset
            || rows.iter().zip(&ids[offset..end]).any(|(row, id)| integer(row, "id").ok() != Some(*id))
        {
            return Err(malformed().into());
        }
        let limit = payload_limit(stream, budget)?;
        let count = packed_prefix(&rows, budget.page_bytes as usize, limit)?;
        let selected = &ids[offset..offset + count];
        let kind = if stream == TelemetryStream::QueryDefinitions {
            crate::query_store::reads::definitions::Kind::Query
        } else {
            crate::query_store::reads::definitions::Kind::Plan
        };
        let rows = crate::query_store::reads::definitions::read_payload(
            session,
            &selected.iter().map(i64::to_string).collect::<Vec<_>>(),
            kind,
            limit,
            Some(layout),
        )
        .await?;
        let variant_families = layout.variants == crate::query_store::reads::variants_sql::Availability::Readable;
        let mut records = Vec::with_capacity(count);
        for selected_row in rows.iter().zip(selected) {
            records.push(HistoryRow::Definition(self.decode(
                selected_row,
                stream,
                limit,
                variant_families,
                session.engine().grammar(),
            )?));
        }
        let next = offset + count;
        let next_cursor =
            if next < ids.len() || (stream == TelemetryStream::PlanDefinitions && !self.missing.is_empty()) {
                Some(
                    serde_json::to_string(&DefinitionCursor { stream, interval: interval.to_owned(), offset: next })
                        .map_err(|_| malformed())?,
                )
            } else {
                None
            };
        Ok(HistoryPage::Page { records, next_cursor })
    }

    fn decode(
        &self,
        (row, &id): (&NativeRow, &i64),
        stream: TelemetryStream,
        limit: usize,
        variant_families: bool,
        grammar: &GrammarProfile,
    ) -> Result<StoredDefinition> {
        if integer(row, "id")? != id {
            return Err(malformed());
        }
        let bytes = optional_size(row)?;
        match stream {
            TelemetryStream::QueryDefinitions => {
                let identity = query_identity(row).map_err(|_| CollectionStop::SourceChanged.error())?;
                if self.queries.get(&id) != Some(&identity) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let context = [
                    "set_options",
                    "language_id",
                    "date_format",
                    "date_first",
                    "status",
                    "required_cursor_options",
                    "acceptable_cursor_options",
                    "merge_action_type",
                    "default_schema_id",
                ]
                .into_iter()
                .filter_map(|name| row.str(name).map(|value| (name.into(), value)))
                .collect();
                let native = native_payload(row, bytes, limit);
                let provenance = crate::statement_origin::read_in(row, native.text(), grammar);
                let variant_family =
                    if variant_families { crate::query_store::reads::variants_sql::decode(row)? } else { None };
                Ok(StoredDefinition::Query(StoredQuery {
                    variant_family,
                    origin: provenance.origin,
                    monitoring_template_id: provenance.template_id,
                    identity,
                    context,
                    context_available: row.str("observed_context_settings_id").is_some(),
                    source_text_bytes: bytes,
                    sql: payload(native, stream, grammar),
                }))
            }
            TelemetryStream::PlanDefinitions => {
                let identity = plan_identity(row)?.ok_or_else(|| CollectionStop::SourceChanged.error())?;
                if self.plans.get(&id).map(Arc::as_ref) != Some(&identity) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                Ok(StoredDefinition::Plan(StoredPlan {
                    identity,
                    engine_version: text(row, "engine_version")?,
                    compatibility_level: u16::try_from(integer(row, "compatibility_level")?)
                        .map_err(|_| malformed())?,
                    source_text_bytes: bytes,
                    plan: payload(native_payload(row, bytes, limit), stream, grammar),
                }))
            }
            _ => Err(malformed()),
        }
    }
}

fn ids_parameter(ids: &[i64]) -> Result<SqlParameter> {
    crate::query_store::reads::reader::ids_parameter(&ids.iter().map(i64::to_string).collect::<Vec<_>>())
}
fn cursor_offset(token: Option<&str>, stream: TelemetryStream, interval: &str) -> Result<usize> {
    let Some(token) = token else {
        return Ok(0);
    };
    if token.len() > MAX_CURSOR_BYTES {
        return Err(malformed());
    }
    let cursor: DefinitionCursor = serde_json::from_str(token).map_err(|_| malformed())?;
    if cursor.stream != stream || cursor.interval != interval {
        return Err(malformed());
    }
    Ok(cursor.offset)
}
fn optional_size(row: &NativeRow) -> Result<Option<usize>> {
    row.str("source_bytes")
        .map(|_| integer(row, "source_bytes").and_then(|bytes| bytes.try_into().map_err(|_| malformed())))
        .transpose()
}
fn payload_limit(stream: TelemetryStream, budget: &CollectionBudget) -> std::result::Result<usize, ReadError> {
    let max =
        if stream == TelemetryStream::QueryDefinitions { budget.max_sql_bytes } else { budget.max_plan_bytes } as usize;
    let limit = (budget.page_bytes as usize).saturating_sub(RECORD_OVERHEAD_BYTES) / JSON_BYTES_PER_SOURCE_BYTE;
    if limit == 0 {
        return Err(ReadError::Stopped(CollectionStop::ByteLimit));
    }
    Ok(limit.min(max))
}
fn packed_prefix(rows: &[NativeRow], page_bytes: usize, payload_limit: usize) -> Result<usize> {
    let mut used = 0;
    let mut count = 0;
    for row in rows {
        let size = optional_size(row)?.filter(|bytes| *bytes <= payload_limit).unwrap_or(0);
        let estimated = size.saturating_mul(JSON_BYTES_PER_SOURCE_BYTE).saturating_add(RECORD_OVERHEAD_BYTES);
        if used + estimated > page_bytes {
            break;
        }
        used += estimated;
        count += 1;
    }
    if count == 0 {
        return Err(CollectionStop::ByteLimit.error());
    }
    Ok(count)
}
fn native_payload(row: &NativeRow, bytes: Option<usize>, limit: usize) -> crate::query_store::reads::payload::Payload {
    crate::query_store::reads::payload::Payload::read(row, bytes, limit)
        .unwrap_or(crate::query_store::reads::payload::Payload::Unavailable(PayloadUnavailable::SourceUnavailable))
}
fn payload(
    native: crate::query_store::reads::payload::Payload,
    stream: TelemetryStream,
    grammar: &GrammarProfile,
) -> DefinitionPayload {
    use crate::query_store::reads::payload::Payload;
    match native {
        Payload::Text(raw) => match stream {
            TelemetryStream::QueryDefinitions => DefinitionPayload::sql_with_grammar(&raw, grammar),
            TelemetryStream::PlanDefinitions => {
                crate::request_work::original::redact_showplan_payload_in(&raw, grammar)
            }
            _ => DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
        },
        Payload::Unavailable(reason) => DefinitionPayload::Unavailable { reason },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;
    fn definition_row(sql: &str) -> NativeRow {
        NativeRow::of(&[
            ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
            ("restricted", Val::Bool(false)),
            ("encrypted", Val::Bool(false)),
            ("payload", Val::Text(sql.into())),
        ])
    }
    fn replace(row: &NativeRow, replacements: &[(&str, Val)]) -> NativeRow {
        NativeRow::new(row.columns().map(|(name, value)| {
            let replacement = replacements.iter().find(|(key, _)| name == *key);
            (name, replacement.map_or(value, |(_, v)| v).clone())
        }))
    }
    fn export_row(row: &NativeRow, stream: TelemetryStream, bytes: Option<usize>, limit: usize) -> DefinitionPayload {
        payload(native_payload(row, bytes, limit), stream, culprit_mssql_portable::PROFILE.grammar())
    }

    #[test]
    fn length_probes_pack_complete_values_and_oversized_values_remain_explicit() {
        let rows = vec![
            NativeRow::of(&[("source_bytes", Val::Int(1000))]),
            NativeRow::of(&[("source_bytes", Val::Int(1000))]),
        ];
        assert_eq!(packed_prefix(&rows, 10_000, 2000).unwrap(), 1);
        let oversized = replace(&definition_row("must not escape"), &[("source_bytes", Val::Int(1_000_000))]);
        assert_eq!(packed_prefix(std::slice::from_ref(&oversized), 10_000, 2000).unwrap(), 1);
        assert_eq!(
            export_row(&oversized, TelemetryStream::PlanDefinitions, Some(1_000_000), 2000),
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
        );
        assert!(matches!(
            payload_limit(
                TelemetryStream::PlanDefinitions,
                &CollectionBudget { page_bytes: 1024, ..CollectionBudget::default() }
            ),
            Err(ReadError::Stopped(CollectionStop::ByteLimit))
        ));
    }
    #[test]
    fn encrypted_restricted_missing_and_malformed_payloads_never_export_text() {
        for (flag, reason) in
            [("restricted", PayloadUnavailable::Restricted), ("encrypted", PayloadUnavailable::Encrypted)]
        {
            let row = replace(&definition_row("secret"), &[(flag, Val::Bool(true))]);
            assert_eq!(
                export_row(&row, TelemetryStream::QueryDefinitions, Some(12), 100),
                DefinitionPayload::Unavailable { reason }
            );
        }
        assert_eq!(
            export_row(
                &replace(&definition_row(""), &[("source_bytes", Val::Null), ("payload", Val::Null)]),
                TelemetryStream::QueryDefinitions,
                None,
                100,
            ),
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }
        );
        let row = definition_row("<ShowPlanXML><broken>");
        assert_eq!(
            export_row(
                &row,
                TelemetryStream::PlanDefinitions,
                Some("<ShowPlanXML><broken>".encode_utf16().count() * 2),
                100
            ),
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed }
        );
        let row = definition_row("SELECT N'secret' /* private comment */");
        let DefinitionPayload::Available { text, .. } = export_row(
            &row,
            TelemetryStream::QueryDefinitions,
            Some("SELECT N'secret' /* private comment */".encode_utf16().count() * 2),
            1000,
        ) else {
            panic!("available")
        };
        assert!(!text.contains("secret") && !text.contains("private comment"));
    }
    #[test]
    fn definition_cursors_are_scoped_to_the_frozen_local_inventory() {
        let token = serde_json::to_string(&DefinitionCursor {
            stream: TelemetryStream::QueryDefinitions,
            interval: "7".into(),
            offset: 12,
        })
        .unwrap();
        assert_eq!(cursor_offset(Some(&token), TelemetryStream::QueryDefinitions, "7").unwrap(), 12);
        assert!(cursor_offset(Some(&token), TelemetryStream::PlanDefinitions, "7").is_err());
        assert!(cursor_offset(Some(&token), TelemetryStream::QueryDefinitions, "8").is_err());
        assert!(
            cursor_offset(Some(&"x".repeat(MAX_CURSOR_BYTES + 1)), TelemetryStream::QueryDefinitions, "7").is_err()
        );
    }
}
