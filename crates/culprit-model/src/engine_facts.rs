use crate::{
    Ability, Capability, CleanupEvidence, Connect, ConstraintValidation, EngineAbilities, EvidencePresentation,
    PartitionTail, ProductFacts, Profile, Refusal, SessionAction, SessionIdFormat, StatementMetrics, WaitSampling,
    wire_name,
};
use crate::{
    Error, ErrorCode,
    i18n::{self, Arg},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

/// Everything the app needs to know about an engine without a connection: written to `app/src/gen/engines.json`.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct EngineFacts {
    pub default_port: Option<u16>,
    pub page_size_kb: Option<u32>,
    pub evidence_presentation: EvidencePresentation,
    pub partition_tail: PartitionTail,
    pub label: String,
    pub products: Vec<ProductFacts>,
    pub abilities: EngineAbilities,
    pub session_actions: Vec<SessionAction>,
    pub session_id_format: SessionIdFormat,
    pub waiting_state: String,
    pub connect: Connect,
    /// Message keys: what a scan of it can't establish.
    pub limitations: Vec<String>,
    /// Message keys: what a scan reads, in the engine's words.
    pub capability_labels: BTreeMap<Capability, String>,
    /// The reason for every ability it lacks, by ability.
    pub refusals: BTreeMap<String, Refusal>,
    pub statement_metrics: StatementMetrics,
    pub constraint_validation: ConstraintValidation,
    pub cleanup_evidence: CleanupEvidence,
    pub integrity_history_note: Option<String>,
    pub wait_sampling: Option<WaitSampling>,
    pub connection_security: Option<crate::ConnectionSecuritySpec>,
    pub native_plan_extension: Option<String>,
    pub native_plan_save_label: String,
    pub native_plan_save_hint: String,
    pub primary_key_size_note: Option<String>,
    pub distributed_query_workers: bool,
}

pub(crate) fn build_engine_facts(spec: &Profile) -> EngineFacts {
    let abilities = spec.abilities();
    EngineFacts {
        default_port: spec.default_port(),
        page_size_kb: spec.page_size_kb(),
        evidence_presentation: spec.evidence_presentation(),
        connection_security: spec.connection_security(),
        partition_tail: spec.partition_tail(),
        products: spec.products().iter().map(ProductFacts::from).collect(),
        statement_metrics: spec.statement_metrics(),
        constraint_validation: spec.constraint_validation(),
        cleanup_evidence: spec.cleanup_evidence(),
        integrity_history_note: spec.integrity_history_note().map(str::to_owned),
        wait_sampling: spec.wait_sampling(),
        label: spec.label().into(),
        abilities,
        session_actions: spec.session_actions(),
        session_id_format: spec.session_id_format(),
        waiting_state: spec.waiting_state().into(),
        connect: spec.connect(),
        limitations: spec.limitation_keys().iter().map(|key| key.to_string()).collect(),
        capability_labels: Capability::ALL
            .into_iter()
            .filter_map(|capability| Some((capability, capability.label_key(Some(spec))?.to_string())))
            .collect(),
        refusals: Ability::ALL
            .into_iter()
            .filter(|a| !abilities.has(*a))
            .map(|a| (wire_name(&a), spec.refusal(a)))
            .collect(),
        native_plan_extension: spec.native_plan_extension().map(str::to_owned),
        native_plan_save_label: spec.native_plan_save_label().to_owned(),
        native_plan_save_hint: spec.native_plan_save_hint().to_owned(),
        primary_key_size_note: spec.primary_key_size_note().map(str::to_owned),
        distributed_query_workers: spec.distributed_query_workers(),
    }
}

pub(crate) fn refusal_error(profile: &Profile, ability: Ability) -> Error {
    let r = profile.refusal(ability);
    let id = wire_name(&ability);
    let args = [("engine", Arg::from(profile.label())), ("ability", Arg::from(id.as_str()))];
    let error = Error::new(ErrorCode::Unsupported, i18n::t(i18n::borrow_catalog_key(&r.message), &args));
    match r.hint {
        Some(hint) => error.with_hint(i18n::t(i18n::borrow_catalog_key(&hint), &args)),
        None => error,
    }
}
