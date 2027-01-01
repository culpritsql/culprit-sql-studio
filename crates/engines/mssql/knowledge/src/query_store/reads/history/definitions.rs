//! Freeze the referenced identities and admit bounded pages of matching definitions.
mod headers;
mod priority;
mod versions;
use crate::query_store::definitions::{
    BATCH_HANDLE, CompiledWith, LOOKUP_RIGHT, OBJECT_LOOKUP, OBJECT_NAME, ReferencedPlan, STATEMENT_HANDLE,
    StoredDefinition, StoredPlan, StoredQuery,
};
use crate::query_store::fragment::QueryStoreFragment;
use crate::query_store::history::{HistoryPage, HistoryRow, HistorySettings};
use crate::query_store::identity::{plan_identity, query_identity};
use crate::query_store::reads::catalog_sql::definitions::MAX_DEFINITION_IDS;
use crate::query_store::reads::definitions::{Kind, PayloadRead, read_payload};
use crate::query_store::reads::payload::{Payload, PayloadText};
use crate::request_work::own_object_lookup;
use crate::row::NativeRow;
use crate::row::{integer, invalid_data as malformed, text};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::dialect::GrammarProfile;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{NativePlanIdentity, NativeQueryIdentity, NativeValue, Result};
use culprit_mssql_portable::Handle;
use culprit_protocol::{CollectionBudget, CollectionStop, MAX_CURSOR_BYTES, TelemetryStream};
use culprit_protocol::{NativeReadContext, query_definitions::hydration::HistoryDefinitions};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
pub use versions::read_bodies;

const MAX_REFERENCED_PLANS: usize = 10_000;
const RECORD_OVERHEAD_BYTES: usize = 4096;
// A UTF-16 source code unit can become a six-byte JSON escape. Redaction replacements fit the metadata reserve.
const JSON_BYTES_PER_SOURCE_BYTE: usize = 3;

#[derive(Default)]
pub(super) struct Definitions {
    plans: BTreeMap<i64, Arc<NativePlanIdentity>>,
    queries: BTreeMap<i64, NativeQueryIdentity>,
    missing: BTreeSet<i64>,
    frozen: bool,
    batch: Option<Probe>,
    versions: Option<versions::Versions>,
}

/// One bounded probe may describe several payload pages. The ID order freezes
/// before the first probe. Retain at most one page of metadata, never native bodies.
struct Probe {
    stream: TelemetryStream,
    start: usize,
    sizes: Vec<Option<usize>>,
    headers: Option<Vec<NativeRow>>,
}

impl Probe {
    fn position(&self, stream: TelemetryStream, offset: usize) -> Option<usize> {
        let relative = offset.checked_sub(self.start)?;
        (self.stream == stream && relative < self.sizes.len()).then_some(relative)
    }

    async fn probe(
        session: &mut impl SqlServerSession,
        stream: TelemetryStream,
        start: usize,
        ids: &[i64],
        header: Option<(&super::description::Description, usize)>,
    ) -> std::result::Result<Self, ReadError> {
        if let Some((description, limit)) = header {
            let rows = headers::read(session, ids, kind(stream)?, description, limit).await?;
            let sizes = rows.iter().map(optional_size).collect::<Result<_>>()?;
            return Ok(Self { stream, start, sizes, headers: Some(rows) });
        }
        let (sql, params) = kind(stream)?.lengths(ids)?;
        let rows = session.query(&sql, params, ids.len()).await?;
        if rows.len() != ids.len() || rows.iter().zip(ids).any(|(row, id)| integer(row, "id").ok() != Some(*id)) {
            return Err(malformed().into());
        }
        let sizes = rows.iter().map(optional_size).collect::<Result<_>>()?;
        Ok(Self { stream, start, sizes, headers: None })
    }
}

#[derive(Serialize, Deserialize)]
struct DefinitionCursor {
    stream: TelemetryStream,
    interval: String,
    offset: usize,
}

impl Definitions {
    pub(super) fn use_index(&mut self, index: HistoryDefinitions, owner: NativeReadContext) -> Result<()> {
        self.versions = Some(versions::Versions::new(index, owner)?);
        Ok(())
    }

    pub(super) fn is_frozen(&self) -> bool {
        self.frozen
    }

    pub(super) fn reference(&mut self, row: &NativeRow, measurement: &QueryStoreFragment) -> Result<ReferencedPlan> {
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
            // It was there for an earlier row of this read, and Query Store never gives its number to another plan.
            if let Some(known) = self.plans.get(&id).cloned() {
                self.rank(&known, measurement)?;
                return Ok(ReferencedPlan::Identified(known));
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
        let plan = Arc::clone(self.plans.entry(id).or_insert_with(|| Arc::new(identity)));
        self.rank(&plan, measurement)?;
        Ok(ReferencedPlan::Identified(plan))
    }

    fn rank(&mut self, plan: &NativePlanIdentity, measurement: &QueryStoreFragment) -> Result<()> {
        match (&mut self.versions, measurement) {
            (Some(versions), QueryStoreFragment::QueryRuntime(runtime)) => versions.rank(&plan.query.query_id, runtime),
            _ => Ok(()),
        }
    }

    pub(super) async fn page<R: SqlServerSession>(
        &mut self,
        session: &mut R,
        description: &super::description::Description,
        budget: &CollectionBudget,
        stream: TelemetryStream,
        token: Option<&str>,
    ) -> std::result::Result<HistoryPage, ReadError> {
        let interval = &description.history.interval.native_id;
        if !self.frozen {
            self.frozen = true;
            if let Some(versions) = &mut self.versions {
                versions.freeze_priority();
            }
        }
        let offset = cursor_offset(token, stream, interval)?;
        // A metadata batch can span several exported pages. Only dispatching SQL needs
        // another pressure read. The caller checks the held approval on every page.
        let position = self.batch.as_ref().and_then(|batch| batch.position(stream, offset));
        if self.versions.is_none() || position.is_none() {
            description.acquisition.admit(session).await.map_err(ReadError::Source)?;
        }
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
        let space = PageSpace::new(stream, budget)?;
        let start = match position {
            Some(start) => start,
            None => {
                let end = (offset + MAX_DEFINITION_IDS.min(budget.page_rows as usize)).min(ids.len());
                let header = self.versions.as_ref().map(|_| (description, space.limit));
                self.batch = Some(Probe::probe(session, stream, offset, &ids[offset..end], header).await?);
                0
            }
        };
        let batch = self.batch.as_ref().ok_or_else(malformed)?;
        let records = self.export(session, batch, start, &ids[offset..], &description.history.settings, space).await?;
        let next = offset + records.len();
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

    // In a scheduled capture the probe has already read every header. Reuse
    // space from cache misses without fetching an extra byte of native XML.
    async fn export(
        &self,
        session: &mut impl SqlServerSession,
        batch: &Probe,
        start: usize,
        ids: &[i64],
        settings: &HistorySettings,
        mut space: PageSpace,
    ) -> std::result::Result<Vec<HistoryRow>, ReadError> {
        let mut records = Vec::new();
        loop {
            let at = start + records.len();
            let sizes = &batch.sizes[at..];
            let count = space.prefix(sizes);
            if count == 0 {
                if records.is_empty() {
                    return Err(ReadError::Stopped(CollectionStop::ByteLimit));
                }
                break;
            }
            let selected = &ids[records.len()..records.len() + count];
            let payloads;
            let rows = if let Some(headers) = &batch.headers {
                &headers[at..at + count]
            } else {
                payloads = read_payload(
                    session,
                    selected,
                    kind(batch.stream)?,
                    PayloadRead::Inline(space.limit),
                    Some(settings.layout),
                )
                .await?;
                &payloads
            };
            let grammar = session.engine().grammar();
            let mut definitions = Vec::with_capacity(count);
            for ((row, id), expected) in rows.iter().zip(selected).zip(sizes) {
                let definition = match self.removed(row, *id, batch.stream)? {
                    Some(removed) => removed,
                    None if optional_size(row)? != *expected => {
                        return Err(ReadError::Stopped(CollectionStop::SourceChanged));
                    }
                    None => self.decode((row, id), batch.stream, space.limit, settings, grammar)?,
                };
                definitions.push(definition);
            }
            if let Some(versions) = &self.versions {
                versions.attach(rows, &mut definitions, space.limit).await?;
                space.charge(&definitions)?;
            }
            records.extend(definitions.into_iter().map(HistoryRow::Definition));
            if batch.headers.is_none() || count == sizes.len() {
                break;
            }
        }
        Ok(records)
    }

    /// A row that has only its number is of a query or a plan that Query Store has removed since the counters named it.
    fn removed(&self, row: &NativeRow, id: i64, stream: TelemetryStream) -> Result<Option<StoredDefinition>> {
        if integer(row, "id")? != id {
            return Err(malformed());
        }
        Ok(match stream {
            TelemetryStream::QueryDefinitions if row.str("query_id").is_none() => {
                self.queries.get(&id).cloned().map(StoredDefinition::removed_query)
            }
            TelemetryStream::PlanDefinitions if plan_identity(row)?.is_none() => {
                self.plans.get(&id).map(|plan| StoredDefinition::removed_plan(plan.as_ref().clone()))
            }
            _ => None,
        })
    }

    fn decode(
        &self,
        (row, &id): (&NativeRow, &i64),
        stream: TelemetryStream,
        limit: usize,
        settings: &HistorySettings,
        grammar: &GrammarProfile,
    ) -> Result<StoredDefinition> {
        let bytes = optional_size(row)?;
        match stream {
            TelemetryStream::QueryDefinitions => {
                let identity = query_identity(row).map_err(|_| CollectionStop::SourceChanged.error())?;
                if self.queries.get(&id) != Some(&identity) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let native = native_payload(row, bytes, limit);
                let provenance = crate::statement_origin::read_in(row, native.as_deref().ok(), grammar);
                let variant_family =
                    if reads_variants(settings) { crate::query_store::reads::variants_sql::decode(row)? } else { None };
                Ok(StoredDefinition::Query(StoredQuery {
                    variant_family,
                    origin: provenance.origin,
                    monitoring_template_id: provenance.template_id,
                    identity,
                    context: compilation_context(row, settings.object_names),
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
                    compiled_with: Some(CompiledWith {
                        engine_version: text(row, "engine_version")?,
                        compatibility_level: u16::try_from(integer(row, "compatibility_level")?)
                            .map_err(|_| malformed())?,
                    }),
                    source_text_bytes: bytes,
                    plan: payload(native_payload(row, bytes, limit), stream, grammar),
                }))
            }
            _ => Err(malformed()),
        }
    }
}

fn reads_variants(settings: &HistorySettings) -> bool {
    settings.layout.variants == crate::query_store::reads::variants_sql::Availability::Readable
}

/// What Query Store recorded with the compiled statement. A column without a value is left out: a statement without a
/// batch handle uses no temporary table and no table variable.
fn compilation_context(row: &NativeRow, object_names: bool) -> BTreeMap<String, NativeValue> {
    let handles =
        [STATEMENT_HANDLE, BATCH_HANDLE].map(|name| (name, row.str(name).map(|value| Handle::from(value).into())));
    let settings = [
        OBJECT_NAME,
        "set_options",
        "language_id",
        "date_format",
        "date_first",
        "status",
        "required_cursor_options",
        "acceptable_cursor_options",
        "merge_action_type",
        "default_schema_id",
    ];
    let settings = settings.map(|name| (name, row.str(name).map(NativeValue::from)));
    // Ad hoc statements have the object 0.
    let object = row.str("object_id").filter(|id| *id != "0" && row.str(OBJECT_NAME).is_none() && !object_names);
    let (command, right) = object.map(own_object_lookup).map(|lookup| (lookup.command, lookup.permission)).unzip();
    let lookup = [(OBJECT_LOOKUP, command), (LOOKUP_RIGHT, right)].map(|(name, value)| (name, value.map(Into::into)));
    let known = handles.into_iter().chain(settings).chain(lookup);
    known.filter_map(|(name, value)| Some((name.into(), value?))).collect()
}

fn kind(stream: TelemetryStream) -> Result<Kind> {
    match stream {
        TelemetryStream::QueryDefinitions => Ok(Kind::Query),
        TelemetryStream::PlanDefinitions => Ok(Kind::Plan),
        _ => Err(malformed()),
    }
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
struct PageSpace {
    remaining: usize,
    limit: usize,
}

impl PageSpace {
    fn new(stream: TelemetryStream, budget: &CollectionBudget) -> std::result::Result<Self, ReadError> {
        Ok(Self { remaining: budget.page_bytes as usize, limit: payload_limit(stream, budget)? })
    }

    fn reservation(&self, size: Option<usize>) -> usize {
        let bytes = size.filter(|bytes| *bytes <= self.limit).unwrap_or(0);
        bytes.saturating_mul(JSON_BYTES_PER_SOURCE_BYTE).saturating_add(RECORD_OVERHEAD_BYTES)
    }

    fn prefix(&self, sizes: &[Option<usize>]) -> usize {
        let mut available = self.remaining;
        for (index, size) in sizes.iter().enumerate() {
            let Some(left) = available.checked_sub(self.reservation(*size)) else { return index };
            available = left;
        }
        sizes.len()
    }

    fn charge(&mut self, definitions: &[StoredDefinition]) -> Result<()> {
        for definition in definitions {
            let bytes = match definition {
                StoredDefinition::Query(q) if q.sql.is_available() => q.source_text_bytes,
                StoredDefinition::Plan(p) if p.plan.is_available() => p.source_text_bytes,
                _ => None,
            };
            self.remaining =
                self.remaining.checked_sub(self.reservation(bytes)).ok_or_else(|| CollectionStop::ByteLimit.error())?;
        }
        Ok(())
    }
}
fn native_payload(row: &NativeRow, bytes: Option<usize>, limit: usize) -> PayloadText<'_> {
    Payload::read_text(row, bytes, limit).unwrap_or(Err(PayloadUnavailable::SourceUnavailable))
}
fn payload(native: PayloadText<'_>, stream: TelemetryStream, grammar: &GrammarProfile) -> DefinitionPayload {
    match native {
        Ok(raw) => match stream {
            TelemetryStream::QueryDefinitions => DefinitionPayload::sql_with_grammar(&raw, grammar),
            TelemetryStream::PlanDefinitions => {
                crate::request_work::original::redact_showplan_payload_in(&raw, grammar)
            }
            _ => DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
        },
        Err(reason) => DefinitionPayload::Unavailable { reason },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::{Val, replace};
    fn definition_row(sql: &str) -> NativeRow {
        NativeRow::of(&[
            ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
            ("restricted", Val::Bool(false)),
            ("encrypted", Val::Bool(false)),
            ("payload", Val::Text(sql.into())),
        ])
    }
    fn export_row(row: &NativeRow, stream: TelemetryStream, bytes: Option<usize>, limit: usize) -> DefinitionPayload {
        payload(native_payload(row, bytes, limit), stream, culprit_mssql_portable::PROFILE.grammar())
    }

    #[test]
    fn a_definition_names_its_procedure_and_the_handles_that_a_running_statement_is_matched_by() {
        let row = NativeRow::of(&[
            (STATEMENT_HANDLE, Val::Text("0900AB".into())),
            (BATCH_HANDLE, Val::Text("0200CD".into())),
            (OBJECT_NAME, Val::Text("sales.add_order".into())),
            ("language_id", Val::Int(0)),
        ]);
        let expected = |fields: &[(&str, NativeValue)]| {
            fields.iter().map(|(name, value)| ((*name).to_owned(), value.clone())).collect::<BTreeMap<_, _>>()
        };
        let handle = |name, digits| (name, NativeValue::from(Handle::from(digits)));
        let (batch, object) = (handle("batch_sql_handle", "0200CD"), ("object_name", "sales.add_order".into()));
        let shared = [handle("statement_sql_handle", "0900AB"), ("language_id", "0".into())];
        let without = |name| compilation_context(&replace(&row, &[(name, Val::Null)]), true);
        assert_eq!(
            compilation_context(&row, true),
            expected(&[shared[0].clone(), batch.clone(), object.clone(), shared[1].clone()])
        );
        assert_eq!(without(BATCH_HANDLE), expected(&[shared[0].clone(), object, shared[1].clone()]));
        assert_eq!(without(OBJECT_NAME), expected(&[shared[0].clone(), batch, shared[1].clone()]));
    }

    #[test]
    fn a_procedure_whose_name_the_login_may_not_see_keeps_its_number_and_the_command_for_its_name() {
        let named = |object: i64, name: Val, visible| {
            let row = NativeRow::of(&[("object_id", Val::Int(object)), (OBJECT_NAME, name)]);
            compilation_context(&row, visible)
        };
        let told = |field: &str, value: &str| BTreeMap::from([(field.to_owned(), NativeValue::from(value))]);
        let mut lookup = told("object_lookup", "SELECT OBJECT_NAME(12)");
        lookup.extend(told("object_lookup_right", "VIEW DEFINITION"));
        assert_eq!(named(12, Val::Null, false), lookup);
        assert_eq!(named(12, Val::Null, true), BTreeMap::new(), "the object is gone");
        assert_eq!(named(0, Val::Null, false), BTreeMap::new(), "an ad hoc statement has none");
        // A login may see some of the names without the right to see all.
        assert_eq!(named(12, Val::Text("sales.add_order".into()), false), told("object_name", "sales.add_order"));
    }

    #[test]
    fn a_statement_names_its_family_only_where_query_store_has_families() {
        use crate::query_store::reads::fixture::history::{options, variant_definition_row};
        let row = variant_definition_row("SELECT 1");
        let queries = [(3, query_identity(&row).unwrap())].into();
        let referenced = Definitions { queries, ..Definitions::default() };
        let has_family = |variants: i64| {
            let options = replace(&options(5, false), &[("variants", Val::Int(variants))]);
            let settings = HistorySettings::decode(&options).unwrap();
            let (stream, grammar) = (TelemetryStream::QueryDefinitions, culprit_mssql_portable::PROFILE.grammar());
            match referenced.decode((&row, &3), stream, 10_000, &settings, grammar).unwrap() {
                StoredDefinition::Query(query) => query.variant_family.is_some(),
                _ => panic!("the text of a statement"),
            }
        };
        assert_eq!([1, 0].map(has_family), [true, false]);
    }

    #[test]
    fn length_probes_pack_complete_values_and_oversized_values_remain_explicit() {
        let space = PageSpace { remaining: 10_000, limit: 2000 };
        assert_eq!(space.prefix(&[Some(1000), Some(1000)]), 1);
        let oversized = replace(&definition_row("must not escape"), &[("source_bytes", Val::Int(1_000_000))]);
        assert_eq!(space.prefix(&[optional_size(&oversized).unwrap()]), 1);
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
