//! Static portable answers supplied by each engine.

use std::borrow::Cow;

use crate::dialect::grammar::{CompilationDirective, GrammarProfile, ReadSafetyProfile};
#[cfg(feature = "native-profile")]
use crate::i18n::Arg;
use crate::i18n::{self, CatalogKey};
use crate::{Ability, Capability, Dialect, EngineAbilities, Fix, ServerInfo, SessionAction, plan::PlanNode};
use crate::{EngineId, Platform};

use crate::{
    CheckSupport, CleanupEvidence, Connect, ConnectionChurnSpec, ConstraintValidation, CounterResetBasis,
    EvidencePresentation, IndexWriteAccounting, LockHistory, OnlineIndexDdlKind, PartitionTail, PlanningStep,
    ProductDescriptor, QueryFamilyGrouping, ReadUnit, Refusal, ReplicaLagKind, SequenceAllocationAdvice,
    SessionIdFormat, SettingChange, StatementMetrics, StatisticsFreshness, StorageFileGrouping, TextSpec,
    UnstableQueryGuidance, UuidStorage, WaitSampling, WriteLog, WriteRows,
};

/// An engine can supply a counter period that uptime alone cannot describe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterStartOverride {
    /// The source does not date resets. Index age is bounded by consecutive observations.
    ObservedOnly(CatalogKey<'static>),
    /// A measured period takes precedence over this description of an unknown start.
    WhenDurationUnknown(CatalogKey<'static>),
}

pub struct Profile {
    pub id: &'static EngineId,
    pub debug_name: &'static str,
    pub products: &'static [ProductDescriptor],
    pub connection: &'static ConnectionProfile,
    pub plan: &'static PlanProfile,
    pub grammar: &'static GrammarProfile,
    /// Legacy browser wire tag. The grammar itself is declared independently.
    pub wire_sql_syntax: &'static str,
    pub catalog: &'static CatalogProfile,
    pub capabilities: &'static CapabilityProfile,
    pub reporting: &'static ReportingProfile,
}

pub struct ConnectionAuthentication {
    pub password_supported: bool,
    pub none_supported: bool,
    pub aws_iam_token_supported: bool,
    pub aws_iam_token_refusal: Option<RefusalKeys>,
    pub aws_iam_connection_refusal: Option<CatalogKey<'static>>,
    pub entra_resource: Option<&'static str>,
    pub entra_username_from_token: bool,
    pub custom_auth_kinds: &'static [&'static str],
}

pub fn no_driver_match(_: &str) -> bool {
    false
}

pub fn no_public_progress_text(_: &str) -> bool {
    false
}

pub struct ConnectionDisplay {
    /// Exact native edition labels safe to share without publishing arbitrary server comments.
    pub public_editions: &'static [&'static str],
    /// Native name preceding a parenthesized compatibility version in a product label.
    pub compatibility_label: Option<&'static str>,
    /// Label shared by checks that apply to every supported product of this engine.
    pub check_family: Option<&'static str>,
    /// Recognize a separately branded product in an already recorded server description.
    pub saved_product: Option<fn(&str) -> Option<&'static str>>,
    /// Advice when statement history must come from an external log.
    pub external_history_hint: Option<&'static str>,
    /// Standard `scheme://authority/db?query` prefixes recognized for this engine (lowercase, ending in `:`).
    pub url_schemes: &'static [&'static str],
    /// Semicolon-delimited JDBC URL prefixes (`jdbc:sqlserver:` followed by `//host:port;k=v;...`).
    pub semicolon_jdbc_schemes: &'static [&'static str],
    /// jTDS JDBC URL prefixes (`jdbc:jtds:sqlserver://`).
    pub jtds_jdbc_schemes: &'static [&'static str],
    /// Whether this engine owns libpq key/value connection property syntax (`host=... dbname=...`).
    pub supports_libpq_properties: bool,
    /// Whether this engine owns ADO.NET / ODBC semicolon property syntax (`Server=...;Database=...`).
    pub supports_ado_server_properties: bool,
    /// Whether an ADO `Host=...` property reclassifies a semicolon property string to this engine.
    pub ado_host_keyword_selects_engine: bool,
    /// Wire-compatible engine tags whose URLs or driver hints this engine upgrades when selected (e.g. Yugabyte over `"postgres"`).
    pub compatible_wire_engines: &'static [&'static str],
    /// Cloud hostname suffixes that identify this engine when no URL scheme or port was given.
    pub inferred_host_suffixes: &'static [&'static str],
    /// Hostname substrings that identify this engine when no URL scheme or cloud suffix matched.
    pub inferred_host_tokens: &'static [&'static str],
    /// Whether passwordless connections to `inferred_host_suffixes` default TLS on and promote `password` to `entra`.
    pub passwordless_cloud_host_promotes_to_entra: bool,
    /// Whether this engine is the default provider for ADS entries without `providerName` and VS Code `mssql.connections`.
    pub ads_default_provider: bool,
    /// Uppercase `providerName` tokens recognized in Azure Data Studio / VS Code connection profiles.
    pub ads_providers: &'static [&'static str],
    /// Whether a DBeaver `provider` + `driver` lowercase string identifies this engine.
    pub dbeaver_matches_driver: fn(&str) -> bool,
    /// Whether a DataGrip `driver-ref` lowercase string identifies this engine.
    pub datagrip_matches_driver: fn(&str) -> bool,
    /// Engine-specific `server` endpoint parser for ADS/VS Code profiles (e.g. `tcp:host,1433` or `host\instance`).
    #[allow(clippy::type_complexity)]
    pub parse_server_endpoint: Option<fn(&str) -> Option<(String, Option<u16>)>>,
}

impl ConnectionDisplay {
    pub const STANDARD: Self = Self {
        public_editions: &[],
        compatibility_label: None,
        check_family: None,
        saved_product: None,
        external_history_hint: None,
        url_schemes: &[],
        semicolon_jdbc_schemes: &[],
        jtds_jdbc_schemes: &[],
        supports_libpq_properties: false,
        supports_ado_server_properties: false,
        ado_host_keyword_selects_engine: false,
        compatible_wire_engines: &[],
        inferred_host_suffixes: &[],
        inferred_host_tokens: &[],
        passwordless_cloud_host_promotes_to_entra: false,
        ads_default_provider: false,
        ads_providers: &[],
        dbeaver_matches_driver: no_driver_match,
        datagrip_matches_driver: no_driver_match,
        parse_server_endpoint: None,
    };
}

pub type ValidateSessionGeneration = fn(&str, &str, Option<(&str, &str)>, bool) -> bool;

pub type AllowsRedirectTarget = fn(&str, &str, u16, &[(&str, &str)]) -> bool;

pub type BlockingLockKind = fn(Option<&str>, Option<&str>, Option<&str>) -> Option<(u8, u8, Option<String>)>;

/// Native inventory services an engine explicitly supports. Unavailable services
/// carry the engine's own refusal, independently of support for local connections.
pub struct CloudDiscovery {
    pub azure: Result<AzureDiscovery, CatalogKey<'static>>,
    pub rds: Result<&'static [RdsTag], CatalogKey<'static>>,
}

#[derive(Clone, Copy)]
pub struct AzureDiscovery {
    pub resource_type: &'static str,
    pub host_suffix: &'static str,
    /// Flexible servers enumerate databases and sign-in options through ARM.
    /// Other servers expose databases directly through Resource Graph.
    pub flexible: Option<FlexibleServerDiscovery>,
}

#[derive(Clone, Copy)]
pub struct FlexibleServerDiscovery {
    pub api_version: &'static str,
    pub entra: FlexibleEntraSource,
    pub hidden_databases: &'static [&'static str],
    pub skip_default: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FlexibleEntraSource {
    ServerProperty,
    Administrators,
}

pub enum RdsTag {
    Exact(&'static str),
    Prefix(&'static str),
}

impl CloudDiscovery {
    pub fn matches_rds(&self, tag: &str) -> bool {
        self.rds.is_ok_and(|tags| {
            tags.iter().any(|rule| match rule {
                RdsTag::Exact(expected) => expected.eq_ignore_ascii_case(tag),
                RdsTag::Prefix(prefix) => {
                    !prefix.is_empty()
                        && tag.get(..prefix.len()).is_some_and(|start| start.eq_ignore_ascii_case(prefix))
                }
            })
        })
    }
}

pub struct ConnectionProfile {
    pub display: ConnectionDisplay,
    /// Additional names accepted when a person explicitly selects this engine.
    pub selection_aliases: &'static [&'static str],
    pub connection_options: &'static [(&'static str, &'static str)],
    /// Well-known driver options accepted in pasted connection strings without effect and never stored.
    /// Must never include transport security, certificate, host verification, channel binding, encryption, or auth keys.
    pub ignored_connection_options: &'static [&'static str],
    pub default_database: &'static str,
    pub system_databases: &'static [&'static str],
    pub default_port: Option<u16>,
    pub connection_security: Option<TlsValues>,
    pub session_advice: fn(&str) -> Option<String>,
    pub connect: ConnectValues,
    pub session_actions: &'static [SessionAction],
    pub session_id_format: SessionIdFormat,
    pub validate_session_id: fn(&str) -> crate::Result<()>,
    /// Validates `(session_id, session_generation, request, has_transaction)` when native session details are absent.
    /// `None` refuses generation authority when native details are absent.
    pub validate_session_generation: Option<ValidateSessionGeneration>,
    pub waiting_state: &'static str,
    pub validates_statements_on_server: bool,
    pub server_read_statements: &'static [&'static str],
    pub authentication: Option<&'static ConnectionAuthentication>,
    /// Connection-string authentication selector option declared by this engine (for example, ADO.NET `Authentication`),
    /// if this engine supports selecting authentication via a connection-string property.
    pub connection_auth_selector: Option<&'static str>,
    /// Supported connection-string authentication selector values declared by this engine as
    /// `(accepted_spelling, canonical_mechanism_id, auth_kind_slug)` tuples.
    pub connection_auth_selector_values: &'static [(&'static str, &'static str, &'static str)],
    /// Recognised but unsupported connection-string authentication selector values declared by this engine
    /// as `(accepted_spelling, closed_display_name)` tuples for safe import-skip notices.
    pub unsupported_auth_selector_values: &'static [(&'static str, &'static str)],
    /// Canonical connection option key for application read-intent routing, if this engine declares one.
    pub application_intent_option: Option<&'static str>,
    pub entra_allowed_host_suffixes: &'static [&'static str],
    /// Whether this engine admits a server-directed redirect `(origin_host, target_host, target_port, options)`.
    /// `None` refuses every redirect away from the configured destination.
    pub allows_redirect_target: Option<AllowsRedirectTarget>,
    pub azure_database_label: &'static str,
    pub cloud_discovery: Option<&'static CloudDiscovery>,
    pub read_safety: &'static ReadSafetyProfile,
}

/// The native XML vocabulary is supplied only by its engine. Candidate detection
/// includes malformed fragments so they cannot fall through to the text redactor.
pub struct XmlPlanRedaction {
    pub contains_markup: fn(&str) -> bool,
    pub redact: fn(&str, &GrammarProfile) -> String,
    pub is_document: fn(&str) -> bool,
}

impl XmlPlanRedaction {
    /// An inert marker for a refused XML plan. This is never an available definition.
    pub const WITHHELD: &'static str = "<!-- Culprit could not safely redact this XML plan. -->";

    /// A native fragment can be displayable without being evidence of a complete plan.
    pub fn definition(&self, raw: &str, grammar: &GrammarProfile) -> crate::plan::DefinitionPayload {
        use crate::plan::{DefinitionPayload, PayloadUnavailable};

        let redacted = (self.redact)(raw, grammar);
        if (self.is_document)(&redacted) {
            DefinitionPayload::from_redacted_text(redacted)
        } else {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed }
        }
    }
}

pub struct PlanProfile {
    /// Whether this qualified operator target belongs to the engine's system catalog.
    pub system_relation: fn(Option<&str>, Option<&str>, &str) -> bool,
    pub catalog_numbers: PlanCatalogNumbers,
    pub plan_work_threshold: fn(PlanCostInput<'_>) -> Option<f64>,
    pub infer_unqualified_catalog_objects: bool,
    pub date_cast_index_use: DateCastIndexUse,
    pub parallel_worker_rows: Option<ParallelWorkerRows>,
    pub plan_export_flavor_labels: &'static [PlanFlavorLabel],
    pub coverage_wording: PlanCoverageWording,
    pub leading_wildcard_advice: Option<LeadingWildcardAdvice>,
    pub non_sargable_advice: fn(NonSargableAdviceInput<'_>) -> crate::i18n::Message,
    pub statistics_advice: Option<StatisticsAdviceFn>,
    pub spill_advice: Option<PlanSpillAdvice>,
    pub query_work: &'static PlanQueryWork,
    pub unsupported_format: Option<fn(&str) -> Option<CatalogKey<'static>>>,
    pub deadlock_retry_detail: Option<TextSpec>,
    pub deadlock_limitation: Option<TextSpec>,
    /// A leading collection sentence the engine itself wrote, kept when the rest of a note is withheld.
    pub keeps_deadlock_collection_sentence: fn(&str) -> bool,
    pub dialect: &'static dyn Dialect,
    /// Native table kinds whose index and statistics advice must address the catalog parent.
    pub parent_advice_kinds: &'static [&'static str],
    pub table_dialects: &'static [(&'static str, &'static dyn Dialect)],
    pub native_plan_extension: Option<&'static str>,
    pub native_plan_save_label: &'static str,
    pub native_plan_save_hint: &'static str,
    pub at_prefixed_compiled_parameters: bool,
    pub primary_key_size_note: Option<&'static str>,
    pub distributed_query_workers: bool,
    pub plans_may_be_generic: bool,
    pub plan_omits_filter_predicates: bool,
    pub supports_plan_trigger_timings: bool,
    pub deadlock_key_lookup_uses_rcsi: bool,
    pub deadlock_write_lock_hint_sql: &'static str,
    pub has_uncosted_plan_sort_and_temp_steps: bool,
    pub supports_memory_grant_feedback: bool,
    pub nested_loop_conditions_support_cross_join_inference: bool,
    pub redact_database_qualifiers: bool,
    pub preserve_subplan_references: bool,
    pub redact_function_to_two_parts: bool,
    /// Native parameter syntax with owner-specific qualifier and size rules.
    pub redact_parameter_type: Option<fn(&str) -> Option<String>>,
    pub xml_plan_redaction: Option<&'static XmlPlanRedaction>,
    pub plan_operators: &'static [&'static str],
    pub plan_text_labels: &'static [&'static str],
    pub plan_text_measures: &'static [(&'static str, u8)],
    pub plan_trailing_metric_keys: &'static [&'static str],
    pub plan_json_keys: &'static [(&'static str, u8)],
    pub plan_json_enums: &'static [(&'static str, &'static [&'static str])],
    pub plan_prop_keys: &'static [(&'static str, u8)],
    pub plan_prop_enums: &'static [(&'static str, &'static [&'static str])],
    pub plan_fact_enums: &'static [(&'static str, &'static [&'static str])],
    pub plan_fact_catalog_keys: &'static [(&'static str, &'static [CatalogKey<'static>])],
    pub plan_ident_keep_parts: u8,
    pub plan_text_syntax: u8,
    pub plan_sensitive_operators: &'static [&'static str],
    /// Closed set of synthetic angle-bracket targets (`<temporary>`, `<derived#>`, etc.) allowed on operator lines.
    /// `#` matches 1..=10 ASCII digits.
    pub plan_synthetic_targets: &'static [&'static str],
    /// Parenthesized-syntax operators whose `(...)` argument names a table identifier (stripped to `plan_ident_keep_parts`).
    pub plan_table_operators: &'static [&'static str],
    /// Closed set of static parenthesized operator descriptions and JSON descriptions.
    pub plan_safe_descriptions: &'static [&'static str],
    /// Text-plan `Key: value` labels whose value is a comma-separated list of object names (capped at `plan_ident_keep_parts`)
    /// rather than a SQL expression (e.g. `Relation`, `Trigger`, `Conflict Arbiter Indexes`).
    pub plan_object_labels: &'static [&'static str],
}

/// Advice an owner can give for a leading wildcard on a filtered column.
#[derive(Clone, Copy)]
pub struct LeadingWildcardAdvice {
    pub wording: fn(bool, &str) -> crate::i18n::Message,
    pub index_sql: Option<fn(LeadingWildcardIndexInput<'_>) -> Option<crate::AdviceSql>>,
}

impl LeadingWildcardAdvice {
    pub const fn text(wording: fn(bool, &str) -> crate::i18n::Message) -> Self {
        Self { wording, index_sql: None }
    }
}

/// The owner receives decoded parts and decides how each one is quoted.
pub struct LeadingWildcardIndexInput<'a> {
    pub dialect: &'a dyn Dialect,
    pub target: crate::AdviceRelation<'a>,
    pub table_leaf: &'a str,
    pub column: &'a crate::SqlIdent,
    pub table_kind: Option<&'a str>,
}

/// The filtered column and function spelling available to the owner's advice renderer.
pub struct NonSargableAdviceInput<'a> {
    pub column: &'a str,
    pub table: &'a str,
    pub function: &'a str,
    pub lowercase_function: &'a str,
    pub flavor: Option<&'a str>,
    pub server_version: Option<&'a str>,
}

/// Render statistics advice and any supported maintenance SQL.
pub type StatisticsAdviceFn = fn(StatisticsAdviceInput<'_>) -> (crate::i18n::Message, Option<crate::AdviceSql>);

/// An actionable relation and plain predicate columns, already resolved by the plan rule.
pub struct StatisticsAdviceInput<'a> {
    pub dialect: &'a dyn Dialect,
    pub grammar: &'a GrammarProfile,
    pub table_leaf: &'a str,
    pub target: Option<crate::AdviceRelation<'a>>,
    pub columns: &'a [crate::SqlIdent],
    pub on_expression: bool,
    pub flavor: Option<&'a str>,
    pub server_version: Option<&'a str>,
}

impl StatisticsAdviceInput<'_> {
    pub fn table_label(&self) -> String {
        crate::plan::format_plan_ident_for_grammar(self.table_leaf, self.grammar)
    }

    pub fn column_labels(&self) -> Vec<String> {
        self.columns
            .iter()
            .map(|column| crate::plan::format_plan_ident_for_grammar(column.as_str(), self.grammar))
            .collect()
    }

    pub fn refresh(&self) -> Option<crate::AdviceSql> {
        self.dialect.refresh_statistics_advice(self.target?)
    }

    pub fn write_columns(&self, out: &mut crate::AdviceSqlBuilder, syntax: &crate::AdviceSyntax) {
        for (i, column) in self.columns.iter().enumerate() {
            if i != 0 {
                out.fragment(syntax.comma_space);
            }
            out.schema_object(column.as_str(), crate::AdviceIdentifierQuote::Engine);
        }
    }

    pub fn statistic_name(&self, prefix: &str, suffix: &str) -> String {
        let columns = self.columns.iter().map(crate::SqlIdent::as_str).collect::<Vec<_>>().join("_");
        format!("{prefix}{}_{columns}{suffix}", self.table_leaf).to_ascii_lowercase()
    }
}

#[derive(Clone, Copy)]
pub enum PlanSpillAdvice {
    PerOperatorMemory,
    SortMergePasses,
    StatementMemoryGrant,
}

pub type PlanHintReader = fn(&crate::plan::PortablePlan) -> Option<crate::plan::PlanStatementHints>;

/// Native evidence and wording for portable rules about repeated query work.
pub struct PlanQueryWork {
    /// Complete keyword sequences that request row locks on a read.
    pub locking_read_clauses: &'static [&'static [&'static str]],
    /// Whether a closed statement carries a lock-retaining table hint. Unresolved syntax stays unknown.
    pub locking_table_hint: Option<fn(&str) -> Option<bool>>,
    /// The native plan codec reports row-locking operations as structured evidence.
    pub reports_row_locks: bool,
    /// The plan owner recognizes native hint syntax and validates saved evidence.
    pub inspect_hints: Option<PlanHintReader>,
    pub not_in: Option<PlanNotInWork>,
    pub correlated_subquery: Option<PlanCorrelatedSubquery>,
    pub buffered_loop: Option<PlanBufferedLoop>,
    /// Native inner work already covered by a more specific rule or source counter.
    pub exclude_loop_inner: Option<fn(&PlanNode) -> bool>,
}

impl PlanQueryWork {
    pub const NONE: Self = Self {
        locking_read_clauses: &[],
        locking_table_hint: None,
        reports_row_locks: false,
        inspect_hints: None,
        not_in: None,
        correlated_subquery: None,
        buffered_loop: None,
        exclude_loop_inner: None,
    };

    pub fn locks_rows(&self, plan: &crate::plan::PortablePlan) -> bool {
        self.reports_row_locks && plan.nodes().iter().any(|node| node.facts().locks_rows == Some(true))
    }

    pub fn statement_hints(&self, plan: &crate::plan::PortablePlan) -> Option<crate::plan::PlanStatementHints> {
        (self.inspect_hints?)(plan)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NotInWorkKind {
    AntiJoin,
    Subplan,
    DependentPredicate,
}

pub struct PlanNotInWork {
    pub kind: NotInWorkKind,
    pub repeated_nodes: fn(&PlanNode) -> Option<Vec<&PlanNode>>,
    pub title: CatalogKey<'static>,
    pub detail: fn(&str) -> crate::i18n::Message,
}

pub struct PlanCorrelatedSubquery {
    /// The plan cost covers one subquery execution, as opposed to all executions at the parent.
    pub cost_per_use: bool,
    pub detail: fn(Option<&str>) -> crate::i18n::Message,
}

pub struct PlanBufferedLoop {
    pub misjudged_detail: fn() -> crate::i18n::Message,
    pub estimate_fix: fn(&str) -> crate::i18n::Message,
    pub verify: fn(&str) -> crate::i18n::Message,
}

/// How this engine's own catalog numbers qualify its plans.
#[derive(Clone, Copy)]
pub struct PlanCatalogNumbers {
    pub logical_table_row_estimates: bool,
    pub parallel_settings: Option<ParallelCatalogSettings>,
}

/// The owner's setting names. The cost threshold and server degree are server settings.
#[derive(Clone, Copy)]
pub struct ParallelCatalogSettings {
    pub cost_threshold: &'static str,
    pub server_max_degree: &'static str,
    pub database_max_degree: &'static str,
}

/// Whether a prefix cast to `date` blocks index use in the shared plan rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DateCastIndexUse {
    MaySeek,
    TreatAsWrapped,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParallelWorkerRows {
    pub includes_leader: bool,
    pub unit: ParallelWorkerUnit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParallelWorkerUnit {
    Threads,
    Processes,
}

pub struct PlanFlavorLabel {
    pub token: &'static str,
    pub label: &'static str,
}

pub struct CoverageInput<'a> {
    pub observed_actuals: bool,
    pub flavor: Option<&'a str>,
    pub version: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct PlanCoverageWording {
    pub generic_override: Option<CatalogKey<'static>>,
    pub regular: Option<fn(CoverageInput<'_>) -> Option<CatalogKey<'static>>>,
}

impl PlanCoverageWording {
    pub fn regular_note(self, input: CoverageInput<'_>) -> Option<CatalogKey<'static>> {
        self.regular.and_then(|note| note(input))
    }
}

pub struct TableDdlProfile {
    pub table_ddl_generated_column_clauses: fn(bool, Option<&str>) -> Option<crate::AdviceSql>,
    pub index_clustering_keywords: [&'static str; 2],
}

pub struct CatalogProfile {
    /// A complete admitted Tables dataset also establishes statistics coverage.
    pub tables_dataset_proves_statistics_coverage: bool,
    pub inactive_index_state: fn(ServerPolicyInput<'_>) -> crate::IndexState,
    pub hide_index: fn(ServerPolicyInput<'_>, &str, &str, &str) -> Option<crate::AdviceSql>,
    pub unused_index_advice: fn(ServerPolicyInput<'_>, Option<&str>) -> String,
    pub change_setting: fn(ServerPolicyInput<'_>, &str, &crate::SettingValue<'_>) -> SettingChange,
    pub default_setting_values: &'static [(&'static str, &'static str)],
    /// Finite, public state names that a shared configuration snapshot may retain.
    pub public_setting_states: &'static [&'static str],
    pub database_setting: fn(ServerPolicyInput<'_>, &str, &crate::SettingValue<'_>) -> Option<SettingChange>,
    pub supports_online_rebuild: fn(ServerPolicyInput<'_>) -> bool,
    pub refresh_statistics: fn(&dyn Dialect, crate::AdviceRelation<'_>) -> Fix,
    pub index_advice_sources: fn(ServerPolicyInput<'_>, bool) -> Option<String>,
    pub metadata_only_type_widening: fn(&str, TypeParameters, &str, TypeParameters) -> bool,
    pub force_plan_sql: fn(&str, &str) -> Option<crate::AdviceSql>,
    pub is_large_value_column_type: fn(&str) -> bool,
    pub table_ddl: Option<&'static TableDdlProfile>,
    pub fk_type_affinity: fn(&str) -> Option<&'static str>,
}

/// Only an engine can assign native meaning to a status from an application log.
pub enum QueryLogStatus {
    Success,
    Failure(&'static str),
    Unknown,
}

/// The reader passes a trimmed, uppercase status string or decimal error number.
pub type QueryLogDecoder = fn(&str) -> QueryLogStatus;

pub struct CapabilityProfile {
    pub query_log_status: Option<QueryLogDecoder>,
    pub index_write_accounting: IndexWriteAccounting,
    pub uuid_storage: Option<UuidStorage>,
    pub evidence_presentation: EvidenceValues,
    pub partition_tail: PartitionTail,
    pub constraint_validation: ConstraintValidation,
    pub cleanup_evidence: CleanupEvidence,
    pub abilities: EngineAbilities,
    /// Labels for engine-owned capabilities; shared labels are supplied by the model.
    pub capability_labels: &'static [(Capability, CatalogKey<'static>)],
    pub estimated_plans_label: CatalogKey<'static>,
    pub advisor_strips_database_prefix: bool,
    pub foreign_key_requires_backing_index: bool,
    pub requires_native_index_definition: bool,
    pub supports_vacuum_and_not_valid_constraints: bool,
    pub refusals: &'static [(Ability, RefusalKeys)],
    pub refusal_fallback: RefusalKeys,
    pub check_support: CheckSupport,
    pub preserves_generated_index_name_case: bool,
    pub requires_sharding_for_index_catalog: bool,
    pub counts_per_index_writes: bool,
    pub foreign_keys_opt_in_per_connection: bool,
    pub enforces_integer_column_bounds: bool,
    pub tracks_heap_hot_updates: bool,
    pub compresses_large_values_out_of_line: bool,
    pub character_types_share_fk_text_family: bool,
}

/// Recorded facts that can affect whether validation helps the planner.
#[derive(Clone, Copy)]
pub struct ConstraintContext<'a> {
    pub inheritance_child: bool,
    pub planner_value: Option<&'a str>,
}

/// Native wording for a supported constraint check. The browser only needs the validation semantics.
pub struct ConstraintGuidance {
    pub title: CatalogKey<'static>,
    pub title_many: CatalogKey<'static>,
    pub server_planner_setting: Option<&'static str>,
    pub summary: fn(ConstraintContext<'_>) -> CatalogKey<'static>,
    pub fix: CatalogKey<'static>,
    pub cost: CatalogKey<'static>,
}

pub struct NativeReadingPresentation {
    #[cfg(feature = "native-profile")]
    pub signal_rules: &'static [crate::resources::SignalRule],
    pub constraints: Option<&'static ConstraintGuidance>,
    pub scoped_signal_label: fn(&str, crate::SignalScope) -> Option<crate::i18n::Message>,
    pub storage_file_label: fn(crate::FileKind, Option<&str>, &str) -> String,
    pub wait_report_scope_and_source: fn(WaitPolicyPeriod<'_>, bool) -> (crate::WaitScope, String),
    pub missing_storage_latency_reason: fn(bool, bool, &str) -> String,
    pub missing_connection_signal_reason: fn(ConnectionSignalInput<'_>) -> String,
    pub missing_unfinished_runs_reason: fn(bool, Option<&str>, &str) -> String,
    pub retained_interval_coverage: fn(&str) -> Option<String>,
    pub retained_interval_incomplete: fn() -> Option<String>,
    pub retained_interval_plan_switch: fn(&str, &str, Option<&str>) -> Option<String>,
}

/// Relations and commands whose entire workload may be attributed to catalog inspection.
/// Empty declarations leave every statement in the application workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitoringProfile {
    pub schemas: &'static [&'static str],
    pub relations: &'static [&'static str],
    pub relation_prefixes: &'static [&'static str],
    pub bookkeeping_tables: &'static [&'static str],
    pub statement_keywords: &'static [&'static str],
    pub functions: &'static [&'static str],
}

impl MonitoringProfile {
    pub const EMPTY: Self = Self {
        schemas: &[],
        relations: &[],
        relation_prefixes: &[],
        bookkeeping_tables: &[],
        statement_keywords: &[],
        functions: &[],
    };

    /// Standard metadata and framework migration tables shared by the built-in engines.
    pub const PORTABLE: Self = Self {
        schemas: &["information_schema"],
        bookkeeping_tables: &[
            "__efmigrationshistory",
            "schema_migrations",
            "ar_internal_metadata",
            "django_migrations",
        ],
        relations: &[],
        relation_prefixes: &[],
        statement_keywords: &[],
        functions: &[],
    };
}

pub struct ReportingProfile {
    pub unavailable_wait_categories: Option<TextSpec>,
    pub query_family_grouping: Option<QueryFamilyGrouping>,
    pub lock_history: fn(ServerPolicyInput<'_>) -> LockHistory,
    pub integrity_history_note: Option<&'static str>,
    pub statement_metrics: StatementMetricValues,
    pub wait_sampling: Option<WaitSampling>,
    pub signal_scope: fn(ServerPolicyInput<'_>, &str) -> crate::MeasurementScope,
    pub native_readings: Option<&'static NativeReadingPresentation>,
    pub page_size_kb: Option<u32>,
    pub limitation_keys: &'static [CatalogKey<'static>],
    pub wait_not_per_statement: fn(ServerPolicyInput<'_>, &str) -> String,
    pub workload_window_start_is_exact_reset: bool,
    pub strips_bracketed_database_prefix: bool,
    pub rounds_windowed_workload_to_intervals: bool,
    pub statement_digests_reset_with_table_counters: bool,
    pub per_node_index_usage_resets: bool,
    pub counter_reset_basis: CounterResetBasis,
    pub counter_start_override: fn(ServerPolicyInput<'_>) -> Option<CounterStartOverride>,
    pub many_keys_phrase: fn(&str) -> String,
    pub bulk_insert_phrase: TextSpec,
    pub sequence_allocation_advice: fn(ServerPolicyInput<'_>) -> SequenceAllocationAdvice,
    pub deadlocks_keep_latest_only: bool,
    pub unstable_query_guidance: UnstableQueryGuidance,
    pub connection_churn_spec: fn(ServerPolicyInput<'_>) -> Option<ConnectionChurnSpec>,
    pub replica_lag_kind: ReplicaLagKind,
    /// Table writes and modifications since analyze are unavailable when the provider marks the member as a replica.
    pub replica_table_write_counters_unavailable: bool,
    pub storage_file_grouping: StorageFileGrouping,
    pub connection_slot_uses_processes: Option<bool>,
    pub session_wait_reports_lock_type: bool,
    pub idle_in_transaction_prevention_advice: TextSpec,
    pub reader_lock_rcsi_advice: Option<TextSpec>,
    /// Interpret native session status once for Live, blocking and the dashboard.
    pub session_activity: fn(&str, bool) -> SessionActivity,
    pub blocking_lock_kind: BlockingLockKind,
    pub is_lock_wait_type: fn(&str) -> bool,
    pub is_reader_lock_wait: fn(&str) -> bool,
    pub wait_log_category_meaning: TextSpec,
    pub wait_log_category_gist: TextSpec,
    pub explain_aggregate_run_variation: bool,
    pub retains_statement_family_entries: bool,
    pub monitoring: MonitoringProfile,
    /// Closed set of native session/transaction states safe to disclose for this engine.
    pub session_states: &'static [&'static str],
    /// Whether a `QueryProgress::phase` string belongs to this engine's closed public phase vocabulary.
    pub is_public_progress_phase: fn(&str) -> bool,
    /// Whether a `QueryProgress::phase_percent_basis` string belongs to this engine's closed public basis vocabulary.
    pub is_public_progress_phase_basis: fn(&str) -> bool,
    /// Whether a `QueryProgress::wait` string belongs to this engine's closed public wait vocabulary.
    pub is_public_progress_wait: fn(&str) -> bool,
}

#[derive(Clone, Copy)]
pub struct ServerPolicyInput<'a> {
    pub product: &'static ProductDescriptor,
    pub version: &'a str,
    pub edition: Option<&'a str>,
    pub platform: Option<Platform>,
    pub database: &'a str,
    pub capabilities: &'a [Capability],
}

impl ServerPolicyInput<'_> {
    pub fn has(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }

    pub fn on(&self, platform: Platform) -> bool {
        self.platform == Some(platform)
    }

    pub fn name(&self) -> &'static str {
        self.product.label
    }
}

pub struct PlanCostInput<'a> {
    pub flavor: Option<&'a str>,
    pub server_version: Option<&'a str>,
    pub has_row_cost_basis: bool,
}

pub struct ConnectionSignalInput<'a> {
    pub version: &'a str,
    pub has_sessions: bool,
    pub default_port: Option<u16>,
    pub label: &'static str,
}

pub struct WaitPolicyPeriod<'a> {
    pub server: ServerPolicyInput<'a>,
    pub workload_hours: Option<f64>,
    pub uptime_hours: Option<f64>,
}

pub type TypeParameters = Option<(u32, Option<u32>)>;

pub struct RefusalKeys {
    pub message: CatalogKey<'static>,
    pub hint: Option<CatalogKey<'static>>,
}

impl RefusalKeys {
    fn to_wire(&self) -> Refusal {
        Refusal::new(self.message, self.hint)
    }
}

/// How a file-backed engine recognizes a connection and formats a path chosen by the user.
pub struct FileConnection {
    pub extensions: &'static [&'static str],
    pub prefix: &'static str,
    pub prefixed_path: fn(&str) -> Option<&str>,
    pub invalid_path: CatalogKey<'static>,
}

impl FileConnection {
    pub fn recognizes_path(&self, path: &str) -> bool {
        path.rsplit_once('.')
            .is_some_and(|(_, ext)| self.extensions.iter().any(|known| ext.eq_ignore_ascii_case(known)))
    }

    pub fn input(&self, path: &str) -> String {
        if self.recognizes_path(path) { path.to_owned() } else { format!("{}{path}", self.prefix) }
    }
}

pub struct ConnectValues {
    pub choice: &'static str,
    pub file: Option<&'static FileConnection>,
    pub ssh: bool,
    pub example: &'static str,
    pub accepts: &'static str,
}

impl ConnectValues {
    fn to_wire(&self) -> Connect {
        Connect {
            choice: self.choice.to_owned(),
            file: self.file.is_some(),
            ssh: self.ssh,
            example: self.example.to_owned(),
            accepts: self.accepts.to_owned(),
        }
    }
}

pub struct EvidenceValues {
    pub storage_about: &'static str,
    pub storage_untimed: &'static str,
    pub health_empty: &'static str,
    pub generic_plan_context: &'static str,
    pub statistics_freshness: StatisticsFreshness,
    pub statistics_absence_known: bool,
    pub workload_windowed_by_default: bool,
    pub deadlock_source: &'static str,
    pub wait_history: &'static str,
    pub deadlock_time_window: bool,
    pub retained_actual_plans: bool,
}

impl EvidenceValues {
    fn to_wire(&self) -> EvidencePresentation {
        EvidencePresentation {
            storage_about: self.storage_about.to_owned(),
            storage_untimed: self.storage_untimed.to_owned(),
            health_empty: self.health_empty.to_owned(),
            generic_plan_context: self.generic_plan_context.to_owned(),
            statistics_freshness: self.statistics_freshness,
            statistics_absence_known: self.statistics_absence_known,
            workload_windowed_by_default: self.workload_windowed_by_default,
            deadlock_source: self.deadlock_source.to_owned(),
            wait_history: self.wait_history.to_owned(),
            deadlock_time_window: self.deadlock_time_window,
            retained_actual_plans: self.retained_actual_plans,
        }
    }
}

pub struct TlsModeValues {
    pub value: &'static str,
    pub aliases: &'static [&'static str],
    pub raw_aliases: &'static [&'static str],
    pub label: &'static str,
    pub description: &'static str,
    pub allows_plaintext: bool,
    pub verifies_identity: bool,
    pub verifies_chain: bool,
    pub certificate_options: bool,
    pub uses_ca: bool,
    pub allows_trust_certificate: bool,
    pub ca_verifies_certificate: bool,
}

impl TlsModeValues {
    fn to_wire(&self) -> crate::ConnectionSecurityMode {
        crate::ConnectionSecurityMode {
            value: self.value.to_owned(),
            aliases: self.aliases.iter().map(|value| (*value).to_owned()).collect(),
            raw_aliases: self.raw_aliases,
            label: self.label.to_owned(),
            description: self.description.to_owned(),
            allows_plaintext: self.allows_plaintext,
            verifies_identity: self.verifies_identity,
            verifies_chain: self.verifies_chain,
            certificate_options: self.certificate_options,
            uses_ca: self.uses_ca,
            allows_trust_certificate: self.allows_trust_certificate,
            ca_verifies_certificate: self.ca_verifies_certificate,
        }
    }
}

pub struct TlsValues {
    pub modes: &'static [TlsModeValues],
    pub raw_mode_trims_whitespace: bool,
    pub raw_mode_ignores_separators: bool,
    pub default_mode: &'static str,
    pub local_default_mode: &'static str,
    pub mode_option: &'static str,
    pub mode_aliases: &'static [&'static str],
    pub ca_option: &'static str,
    pub ca_aliases: &'static [&'static str],
    pub ca_is_exclusive: bool,
    pub system_ca_selector: bool,
    pub trust_certificate_option: Option<&'static str>,
    pub hostname_option: Option<&'static str>,
}

impl TlsValues {
    fn to_wire(&self) -> crate::ConnectionSecuritySpec {
        crate::ConnectionSecuritySpec {
            modes: self.modes.iter().map(TlsModeValues::to_wire).collect(),
            raw_mode_trims_whitespace: self.raw_mode_trims_whitespace,
            raw_mode_ignores_separators: self.raw_mode_ignores_separators,
            supports_system_ca_selector: self.system_ca_selector,
            default_mode: self.default_mode.to_owned(),
            local_default_mode: self.local_default_mode.to_owned(),
            mode_option: self.mode_option.to_owned(),
            mode_aliases: self.mode_aliases.iter().map(|value| (*value).to_owned()).collect(),
            ca_option: self.ca_option.to_owned(),
            ca_aliases: self.ca_aliases.iter().map(|value| (*value).to_owned()).collect(),
            ca_is_exclusive: self.ca_is_exclusive,
            trust_certificate_option: self.trust_certificate_option.map(str::to_owned),
            hostname_option: self.hostname_option.map(str::to_owned),
        }
    }
}

#[derive(Clone, Copy)]
pub struct StatementMetricValues {
    pub planning: PlanningStep,
    pub planning_label: &'static str,
    pub planning_setting: Option<&'static str>,
    pub compilation_history: bool,
    pub reads: ReadUnit,
    pub reads_label: &'static str,
    pub write_rows: Option<WriteRows>,
    pub write_rows_label: Option<TextSpec>,
    pub lock_time: bool,
    pub log: WriteLog,
    pub log_name: &'static str,
    pub log_label: &'static str,
    pub missing_costs_note: Option<&'static str>,
    pub errors_note: Option<&'static str>,
    pub runtime_note: &'static str,
    pub runtime_histogram_note: Option<&'static str>,
    pub runtime_cache_note: Option<&'static str>,
}

impl StatementMetricValues {
    fn to_wire(self) -> StatementMetrics {
        StatementMetrics {
            planning: self.planning,
            planning_label: Cow::Borrowed(self.planning_label),
            planning_setting: self.planning_setting.map(Cow::Borrowed),
            compilation_history: self.compilation_history,
            reads: self.reads,
            reads_label: Cow::Borrowed(self.reads_label),
            write_rows: self.write_rows,
            write_rows_label: self.write_rows_label.as_ref().map(|text| Cow::Owned(text.render())),
            lock_time: self.lock_time,
            log: self.log,
            log_name: Cow::Borrowed(self.log_name),
            log_label: Cow::Borrowed(self.log_label),
            missing_costs_note: self.missing_costs_note.map(Cow::Borrowed),
            errors_note: self.errors_note.map(Cow::Borrowed),
            runtime_note: Cow::Borrowed(self.runtime_note),
            runtime_histogram_note: self.runtime_histogram_note.map(Cow::Borrowed),
            runtime_cache_note: self.runtime_cache_note.map(Cow::Borrowed),
        }
    }
}

impl PlanProfile {
    pub fn advises_parent_for(&self, table_kind: Option<&str>) -> bool {
        table_kind.is_some_and(|kind| self.parent_advice_kinds.contains(&kind))
    }

    pub fn plan_work_threshold(&self, input: PlanCostInput<'_>) -> Option<f64> {
        (self.plan_work_threshold)(input)
    }

    pub fn label_for_saved_flavor(&self, flavor: Option<&str>, primary_label: &'static str) -> &'static str {
        flavor
            .and_then(|flavor| {
                self.plan_export_flavor_labels.iter().find(|alias| alias.token.eq_ignore_ascii_case(flavor))
            })
            .map_or(primary_label, |alias| alias.label)
    }
}

impl Profile {
    /// Borrow the recorded server metadata using the profile selected for that server.
    /// A profile with no product has no policy. The roster refuses that profile where it is built.
    pub fn server_policy<'a>(
        &self,
        server: &'a ServerInfo,
    ) -> Result<ServerPolicyInput<'a>, crate::roster::EngineRefusal> {
        let Some(product) = self.product(&server.product) else {
            return Err(crate::roster::EngineRefusal::InvalidSource);
        };
        Ok(ServerPolicyInput {
            product,
            version: &server.version,
            edition: server.edition.as_deref(),
            platform: server.platform,
            database: &server.database,
            capabilities: &server.capabilities,
        })
    }

    /// Product label for wording. A profile with no product uses the generic label.
    pub fn server_name(&self, server: &ServerInfo) -> &'static str {
        match self.server_policy(server) {
            Ok(policy) => policy.name(),
            Err(_) => self.label(),
        }
    }

    pub fn read_safety(&self) -> &'static ReadSafetyProfile {
        self.connection.read_safety
    }

    pub fn products(&self) -> &'static [ProductDescriptor] {
        self.products
    }

    pub fn product(&self, recorded: &str) -> Option<&'static ProductDescriptor> {
        self.products
            .iter()
            .find(|product| product.prefix.is_some_and(|prefix| recorded.starts_with(prefix)))
            .or_else(|| self.products.first())
    }

    pub fn label(&self) -> &'static str {
        self.products.first().map_or("Database", |product| product.label)
    }

    pub fn connection_option(&self, key: &str) -> Option<&'static str> {
        self.connection
            .connection_options
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(key))
            .map(|(_, canonical)| *canonical)
    }

    pub fn connection_options(&self) -> &'static [(&'static str, &'static str)] {
        self.connection.connection_options
    }

    pub fn ignored_connection_options(&self) -> &'static [&'static str] {
        self.connection.ignored_connection_options
    }

    pub fn is_ignored_connection_option(&self, key: &str) -> bool {
        self.connection.ignored_connection_options.iter().any(|candidate| candidate.eq_ignore_ascii_case(key))
    }

    /// Resolve an authentication option key declared by an authentication kind supported by this engine.
    pub fn auth_option(&self, key: &str) -> Option<&'static str> {
        let policy = self.connection.authentication?;
        let check =
            |kind: crate::AuthKind| kind.declared_options().iter().copied().find(|opt| key.eq_ignore_ascii_case(opt));
        if policy.aws_iam_token_supported
            && let Some(canonical) = check(crate::AuthKind::AWS_IAM)
        {
            return Some(canonical);
        }
        if policy.entra_resource.is_some()
            && let Some(canonical) = check(crate::AuthKind::ENTRA)
        {
            return Some(canonical);
        }
        None
    }

    /// Whether this engine declares the given connection-string authentication selector option.
    pub fn accepts_entra_selector(&self, key: &str) -> bool {
        self.connection.connection_auth_selector.is_some_and(|opt| key.eq_ignore_ascii_case(opt))
    }

    /// Parse a connection-string authentication selector value declared by this engine into
    /// `(canonical_mechanism_id, auth_kind_slug)`. Empty or unsupported values return `None`.
    pub fn parse_connection_auth_selector(&self, value: &str) -> Option<(&'static str, &'static str)> {
        let trimmed = value.trim();
        self.connection
            .connection_auth_selector_values
            .iter()
            .find(|(spelling, _, _)| spelling.eq_ignore_ascii_case(trimmed))
            .map(|(_, canonical, kind)| (*canonical, *kind))
    }

    /// Look up a recognised-but-unsupported connection-string authentication selector value declared by
    /// this engine. Returns the closed display name, or `None` for any unrecognised text.
    pub fn unsupported_connection_auth_selector(&self, value: &str) -> Option<&'static str> {
        let trimmed = value.trim();
        self.connection
            .unsupported_auth_selector_values
            .iter()
            .find(|(spelling, _)| spelling.eq_ignore_ascii_case(trimmed))
            .map(|(_, name)| *name)
    }

    /// Canonical application-intent connection option declared by this engine, if any.
    pub fn application_intent_option(&self) -> Option<&'static str> {
        self.connection.application_intent_option
    }

    pub fn default_database(&self) -> &'static str {
        self.connection.default_database
    }

    pub fn system_databases(&self) -> &'static [&'static str] {
        self.connection.system_databases
    }

    pub fn default_port(&self) -> Option<u16> {
        self.connection.default_port
    }

    pub fn connection_security(&self) -> Option<crate::ConnectionSecuritySpec> {
        self.connection.connection_security.as_ref().map(TlsValues::to_wire)
    }

    pub fn session_advice(&self, command: &str) -> Option<String> {
        (self.connection.session_advice)(command)
    }

    pub fn connect(&self) -> Connect {
        self.connection.connect.to_wire()
    }

    pub fn session_actions(&self) -> Vec<SessionAction> {
        self.connection.session_actions.to_vec()
    }

    pub fn session_id_format(&self) -> SessionIdFormat {
        self.connection.session_id_format
    }

    pub fn live_session_id(&self, id: &str, generation: &str) -> String {
        self.session_id_format().display(id, generation)
    }

    pub fn validate_session_id(&self, session: &str) -> crate::Result<()> {
        (self.connection.validate_session_id)(session)
    }

    /// Whether an activity key establishes session generation authority when native session details are absent.
    /// Engines that declare no rule refuse authority by default.
    pub fn has_established_session_generation(
        &self,
        session_id: &str,
        session_generation: &str,
        request: Option<(&str, &str)>,
        transaction: Option<&str>,
    ) -> bool {
        let valid = |value: &str| !value.is_empty() && value.len() <= 128 && value.chars().all(|ch| !ch.is_control());
        if !valid(session_id)
            || !valid(session_generation)
            || !request.is_none_or(|(id, generation)| valid(id) && valid(generation))
            || !transaction.is_none_or(valid)
            || (request.is_some() && transaction.is_some())
        {
            return false;
        }
        self.connection
            .validate_session_generation
            .is_some_and(|validate| validate(session_id, session_generation, request, transaction.is_some()))
    }

    pub fn waiting_state(&self) -> &'static str {
        self.connection.waiting_state
    }

    pub fn validates_statements_on_server(&self) -> bool {
        self.connection.validates_statements_on_server
    }

    pub fn is_server_read_statement(&self, statement_type: &str) -> bool {
        self.connection.server_read_statements.iter().any(|entry| entry.eq_ignore_ascii_case(statement_type.trim()))
    }

    pub fn entra_allowed_host_suffixes(&self) -> &'static [&'static str] {
        self.connection.entra_allowed_host_suffixes
    }

    /// Whether this engine admits a server-directed redirect from `origin_host` to `(target_host, target_port)`.
    pub fn allows_redirect_target(
        &self,
        origin_host: &str,
        target_host: &str,
        target_port: u16,
        options: &[(&str, &str)],
    ) -> bool {
        self.connection
            .allows_redirect_target
            .is_some_and(|validate| validate(origin_host, target_host, target_port, options))
    }

    pub fn azure_discovery(&self) -> Option<AzureDiscovery> {
        self.connection.cloud_discovery?.azure.ok()
    }

    pub fn azure_database_label(&self) -> &'static str {
        self.connection.azure_database_label
    }

    pub fn mutating_function(&self, name: &str) -> bool {
        (self.read_safety().mutating_function)(name)
    }

    pub fn plan_work_threshold(&self, input: PlanCostInput<'_>) -> Option<f64> {
        self.plan.plan_work_threshold(input)
    }

    pub fn parallel_thread_rows_include_leader(&self) -> Option<bool> {
        self.plan.parallel_worker_rows.map(|rows| rows.includes_leader)
    }

    pub fn deadlock_retry_detail(&self) -> Option<String> {
        self.plan.deadlock_retry_detail.as_ref().map(TextSpec::render)
    }

    pub fn deadlock_retry_detail_message(&self) -> Option<crate::i18n::Message> {
        self.plan.deadlock_retry_detail.as_ref().map(TextSpec::to_message)
    }

    pub fn deadlock_limitation(&self) -> Option<String> {
        self.plan.deadlock_limitation.as_ref().map(TextSpec::render)
    }

    pub fn keeps_deadlock_collection_sentence(&self, line: &str) -> bool {
        (self.plan.keeps_deadlock_collection_sentence)(line)
    }

    pub fn dialect(&self) -> &'static dyn Dialect {
        self.plan.dialect
    }

    pub fn table_dialect(&self, kind: Option<&str>) -> &'static dyn Dialect {
        kind.and_then(|kind| lookup(self.plan.table_dialects, kind)).unwrap_or(self.dialect())
    }

    pub fn native_plan_extension(&self) -> Option<&'static str> {
        self.plan.native_plan_extension
    }

    pub fn native_plan_save_label(&self) -> &'static str {
        self.plan.native_plan_save_label
    }

    pub fn native_plan_save_hint(&self) -> &'static str {
        self.plan.native_plan_save_hint
    }

    pub fn at_prefixed_compiled_parameters(&self) -> bool {
        self.plan.at_prefixed_compiled_parameters
    }

    pub fn primary_key_size_note(&self) -> Option<&'static str> {
        self.plan.primary_key_size_note
    }

    pub fn distributed_query_workers(&self) -> bool {
        self.plan.distributed_query_workers
    }

    pub fn plans_may_be_generic(&self) -> bool {
        self.plan.plans_may_be_generic
    }

    pub fn plan_omits_filter_predicates(&self) -> bool {
        self.plan.plan_omits_filter_predicates
    }

    pub fn supports_plan_trigger_timings(&self) -> bool {
        self.plan.supports_plan_trigger_timings
    }

    pub fn deadlock_key_lookup_uses_rcsi(&self) -> bool {
        self.plan.deadlock_key_lookup_uses_rcsi
    }

    pub fn deadlock_write_lock_hint_sql(&self) -> &'static str {
        self.plan.deadlock_write_lock_hint_sql
    }

    pub fn has_uncosted_plan_sort_and_temp_steps(&self) -> bool {
        self.plan.has_uncosted_plan_sort_and_temp_steps
    }

    pub fn supports_memory_grant_feedback(&self) -> bool {
        self.plan.supports_memory_grant_feedback
    }

    pub fn grammar(&self) -> &'static GrammarProfile {
        self.grammar
    }

    pub fn is_reserved_identifier(&self, token: &str) -> bool {
        self.grammar.is_reserved_identifier(token)
    }

    pub fn inactive_index_state(&self, server: ServerPolicyInput<'_>) -> crate::IndexState {
        (self.catalog.inactive_index_state)(server)
    }

    pub fn hide_index(
        &self,
        server: ServerPolicyInput<'_>,
        schema: &str,
        table: &str,
        index: &str,
    ) -> Option<crate::AdviceSql> {
        (self.catalog.hide_index)(server, schema, table, index)
    }

    pub fn unused_index_advice(&self, server: ServerPolicyInput<'_>, table_kind: Option<&str>) -> String {
        (self.catalog.unused_index_advice)(server, table_kind)
    }

    pub fn change_setting(&self, server: ServerPolicyInput<'_>, name: &str, value: &str) -> SettingChange {
        self.change_setting_value(server, name, &crate::SettingValue::user(value))
    }

    pub fn change_setting_value(
        &self,
        server: ServerPolicyInput<'_>,
        name: &str,
        value: &crate::SettingValue<'_>,
    ) -> SettingChange {
        (self.catalog.change_setting)(server, name, value)
    }

    /// The spelling used by checks that ask the engine to enable a setting.
    /// A profile without the matching product fragment gets a private literal.
    pub fn setting_on(&self) -> crate::SettingValue<'static> {
        self.dialect()
            .advice_fragments()
            .intern("on")
            .map_or_else(|| crate::SettingValue::user("on"), crate::SettingValue::static_fragment)
    }

    pub fn default_setting_value(&self, name: &str) -> Option<&'static str> {
        lookup(self.catalog.default_setting_values, name)
    }

    pub fn database_setting(&self, server: ServerPolicyInput<'_>, name: &str, value: &str) -> Option<SettingChange> {
        self.database_setting_value(server, name, &crate::SettingValue::user(value))
    }

    pub fn database_setting_value(
        &self,
        server: ServerPolicyInput<'_>,
        name: &str,
        value: &crate::SettingValue<'_>,
    ) -> Option<SettingChange> {
        (self.catalog.database_setting)(server, name, value)
    }

    pub fn supports_online_rebuild(&self, server: ServerPolicyInput<'_>) -> bool {
        (self.catalog.supports_online_rebuild)(server)
    }

    pub fn refresh_statistics(&self, target: crate::AdviceRelation<'_>) -> Fix {
        (self.catalog.refresh_statistics)(self.dialect(), target)
    }

    pub fn index_advice_sources(&self, server: ServerPolicyInput<'_>, has_workload: bool) -> Option<String> {
        (self.catalog.index_advice_sources)(server, has_workload)
    }

    pub fn metadata_only_type_widening(
        &self,
        old_base: &str,
        old_params: TypeParameters,
        new_base: &str,
        new_params: TypeParameters,
    ) -> bool {
        (self.catalog.metadata_only_type_widening)(old_base, old_params, new_base, new_params)
    }

    pub fn force_plan_sql(&self, query_id: &str, plan_id: &str) -> Option<crate::AdviceSql> {
        (self.catalog.force_plan_sql)(query_id, plan_id)
    }

    pub fn is_large_value_column_type(&self, data_type: &str) -> bool {
        (self.catalog.is_large_value_column_type)(data_type)
    }

    #[cfg(feature = "native-profile")]
    pub fn table_ddl_generated_column_clauses(
        &self,
        nullable: bool,
        default: Option<&str>,
    ) -> Option<crate::AdviceSql> {
        (self.catalog.table_ddl?.table_ddl_generated_column_clauses)(nullable, default)
    }

    #[cfg(feature = "native-profile")]
    pub fn table_ddl_index_clustering_keyword(&self, is_clustered: bool) -> Option<&'static str> {
        Some(self.catalog.table_ddl?.index_clustering_keywords[usize::from(is_clustered)])
    }

    pub fn fk_type_affinity(&self, lower_trimmed: &str) -> Option<&'static str> {
        (self.catalog.fk_type_affinity)(lower_trimmed)
    }

    pub fn index_write_accounting(&self) -> IndexWriteAccounting {
        self.capabilities.index_write_accounting
    }

    pub fn uuid_storage(&self) -> Option<UuidStorage> {
        self.capabilities.uuid_storage
    }

    pub fn evidence_presentation(&self) -> EvidencePresentation {
        self.capabilities.evidence_presentation.to_wire()
    }

    pub fn partition_tail(&self) -> PartitionTail {
        self.capabilities.partition_tail
    }

    pub fn constraint_validation(&self) -> ConstraintValidation {
        self.capabilities.constraint_validation
    }

    pub fn cleanup_evidence(&self) -> CleanupEvidence {
        self.capabilities.cleanup_evidence
    }

    pub fn abilities(&self) -> EngineAbilities {
        self.capabilities.abilities
    }

    pub fn estimated_plans_label(&self) -> CatalogKey<'static> {
        self.capabilities.estimated_plans_label
    }

    pub fn advisor_strips_database_prefix(&self) -> bool {
        self.capabilities.advisor_strips_database_prefix
    }

    pub fn foreign_key_requires_backing_index(&self) -> bool {
        self.capabilities.foreign_key_requires_backing_index
    }

    pub fn requires_native_index_definition(&self) -> bool {
        self.capabilities.requires_native_index_definition
    }

    pub fn online_index_ddl(&self) -> OnlineIndexDdlKind {
        self.dialect().online_index_ddl()
    }

    pub fn supports_vacuum_and_not_valid_constraints(&self) -> bool {
        self.capabilities.supports_vacuum_and_not_valid_constraints
    }

    pub fn refusal(&self, ability: Ability) -> Refusal {
        self.capabilities
            .refusals
            .iter()
            .find(|(candidate, _)| *candidate == ability)
            .map_or(&self.capabilities.refusal_fallback, |(_, keys)| keys)
            .to_wire()
    }

    pub fn check_support(&self) -> CheckSupport {
        self.capabilities.check_support
    }

    pub fn preserves_generated_index_name_case(&self) -> bool {
        self.capabilities.preserves_generated_index_name_case
    }

    pub fn requires_sharding_for_index_catalog(&self) -> bool {
        self.capabilities.requires_sharding_for_index_catalog
    }

    pub fn counts_per_index_writes(&self) -> bool {
        self.capabilities.counts_per_index_writes
    }

    pub fn foreign_keys_opt_in_per_connection(&self) -> bool {
        self.capabilities.foreign_keys_opt_in_per_connection
    }

    pub fn enforces_integer_column_bounds(&self) -> bool {
        self.capabilities.enforces_integer_column_bounds
    }

    pub fn tracks_heap_hot_updates(&self) -> bool {
        self.capabilities.tracks_heap_hot_updates
    }

    pub fn compresses_large_values_out_of_line(&self) -> bool {
        self.capabilities.compresses_large_values_out_of_line
    }

    pub fn unavailable_wait_categories(&self) -> Option<String> {
        self.reporting.unavailable_wait_categories.as_ref().map(TextSpec::render)
    }

    pub fn query_family_grouping(&self) -> Option<QueryFamilyGrouping> {
        self.reporting.query_family_grouping
    }

    pub fn lock_history(&self, server: ServerPolicyInput<'_>) -> LockHistory {
        (self.reporting.lock_history)(server)
    }

    pub fn integrity_history_note(&self) -> Option<&'static str> {
        self.reporting.integrity_history_note
    }

    pub fn statement_metrics(&self) -> StatementMetrics {
        self.reporting.statement_metrics.to_wire()
    }

    pub fn wait_sampling(&self) -> Option<WaitSampling> {
        self.reporting.wait_sampling
    }

    pub fn signal_scope(&self, server: ServerPolicyInput<'_>, key: &str) -> crate::MeasurementScope {
        (self.reporting.signal_scope)(server, key)
    }

    #[cfg(feature = "native-profile")]
    pub fn signal_rules(&self) -> &'static [crate::resources::SignalRule] {
        self.reporting.native_readings.map_or(&[], |readings| readings.signal_rules)
    }

    #[cfg(feature = "native-profile")]
    pub fn signal_rule(&self, key: &str) -> Option<&'static crate::resources::SignalRule> {
        self.signal_rules().iter().find(|rule| rule.key == key)
    }

    #[cfg(feature = "native-profile")]
    pub fn scoped_signal_label(&self, key: &str, scope: crate::SignalScope) -> Option<crate::i18n::Message> {
        (self.reporting.native_readings?.scoped_signal_label)(key, scope)
    }

    pub fn page_size_kb(&self) -> Option<u32> {
        self.reporting.page_size_kb
    }

    pub fn limitation_keys(&self) -> &'static [CatalogKey<'static>] {
        self.reporting.limitation_keys
    }

    pub fn limitations(&self) -> Vec<String> {
        self.reporting.limitation_keys.iter().map(|&key| i18n::t(key, &[])).collect()
    }

    pub fn wait_not_per_statement(&self, server: ServerPolicyInput<'_>, category: &str) -> String {
        (self.reporting.wait_not_per_statement)(server, category)
    }

    #[cfg(feature = "native-profile")]
    pub fn storage_file_label(&self, kind: crate::FileKind, database: Option<&str>, name: &str) -> String {
        self.reporting
            .native_readings
            .map_or_else(|| name.to_owned(), |native| (native.storage_file_label)(kind, database, name))
    }

    #[cfg(feature = "native-profile")]
    pub fn missing_storage_latency_reason(
        &self,
        track_io_timing_off: bool,
        has_performance_schema: bool,
        family: &str,
    ) -> String {
        let reason = self
            .reporting
            .native_readings
            .map(|native| native.missing_storage_latency_reason)
            .unwrap_or(no_storage_latency_samples);
        reason(track_io_timing_off, has_performance_schema, family)
    }

    #[cfg(feature = "native-profile")]
    pub fn missing_connection_signal_reason(&self, version: &str) -> String {
        let reason = self
            .reporting
            .native_readings
            .map(|native| native.missing_connection_signal_reason)
            .unwrap_or(default_missing_connection_signal_reason);
        reason(ConnectionSignalInput {
            version,
            has_sessions: self.abilities().sessions,
            default_port: self.default_port(),
            label: self.label(),
        })
    }

    #[cfg(feature = "native-profile")]
    pub fn missing_unfinished_runs_reason(&self, is_slow_log: bool, app_log: Option<&str>, family: &str) -> String {
        let reason = self
            .reporting
            .native_readings
            .map(|native| native.missing_unfinished_runs_reason)
            .unwrap_or(default_missing_unfinished_runs_reason);
        reason(is_slow_log, app_log, family)
    }

    pub fn workload_window_start_is_exact_reset(&self) -> bool {
        self.reporting.workload_window_start_is_exact_reset
    }

    #[cfg(feature = "native-profile")]
    pub fn wait_report_scope_and_source(
        &self,
        period: WaitPolicyPeriod<'_>,
        attributed: bool,
    ) -> Option<(crate::WaitScope, String)> {
        Some((self.reporting.native_readings?.wait_report_scope_and_source)(period, attributed))
    }

    pub fn strips_bracketed_database_prefix(&self) -> bool {
        self.reporting.strips_bracketed_database_prefix
    }

    pub fn rounds_windowed_workload_to_intervals(&self) -> bool {
        self.reporting.rounds_windowed_workload_to_intervals
    }

    pub fn statement_digests_reset_with_table_counters(&self) -> bool {
        self.reporting.statement_digests_reset_with_table_counters
    }

    pub fn per_node_index_usage_resets(&self) -> bool {
        self.reporting.per_node_index_usage_resets
    }

    pub fn counter_reset_basis(&self) -> CounterResetBasis {
        self.reporting.counter_reset_basis
    }

    pub fn counter_start_override(&self, server: ServerPolicyInput<'_>) -> Option<CounterStartOverride> {
        (self.reporting.counter_start_override)(server)
    }

    pub fn many_keys_phrase(&self, verb: &str) -> String {
        (self.reporting.many_keys_phrase)(verb)
    }

    pub fn bulk_insert_phrase(&self) -> String {
        self.reporting.bulk_insert_phrase.render()
    }

    pub fn sequence_allocation_advice(&self, server: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
        (self.reporting.sequence_allocation_advice)(server)
    }

    pub fn deadlocks_keep_latest_only(&self) -> bool {
        self.reporting.deadlocks_keep_latest_only
    }

    pub fn unstable_query_guidance(&self) -> UnstableQueryGuidance {
        self.reporting.unstable_query_guidance
    }

    pub fn connection_churn_spec(&self, server: ServerPolicyInput<'_>) -> Option<ConnectionChurnSpec> {
        (self.reporting.connection_churn_spec)(server)
    }

    pub fn replica_lag_kind(&self) -> ReplicaLagKind {
        self.reporting.replica_lag_kind
    }

    pub fn storage_file_grouping(&self) -> StorageFileGrouping {
        self.reporting.storage_file_grouping
    }

    pub fn connection_slot_uses_processes(&self) -> Option<bool> {
        self.reporting.connection_slot_uses_processes
    }

    pub fn session_wait_reports_lock_type(&self) -> bool {
        self.reporting.session_wait_reports_lock_type
    }

    pub fn idle_in_transaction_prevention_advice(&self) -> String {
        self.reporting.idle_in_transaction_prevention_advice.render()
    }

    pub fn reader_lock_rcsi_advice(&self) -> Option<String> {
        self.reporting.reader_lock_rcsi_advice.as_ref().map(TextSpec::render)
    }

    pub fn session_activity(&self, state: &str, has_transaction_ms: bool) -> SessionActivity {
        (self.reporting.session_activity)(state, has_transaction_ms)
    }

    pub fn classify_blocking_lock_code(
        &self,
        wait_type: Option<&str>,
        mode: Option<&str>,
        resource: Option<&str>,
    ) -> Option<(u8, u8, Option<String>)> {
        (self.reporting.blocking_lock_kind)(wait_type, mode, resource)
    }

    pub fn is_lock_wait_type(&self, wait_type: &str) -> bool {
        (self.reporting.is_lock_wait_type)(wait_type)
    }

    pub fn is_reader_lock_wait(&self, wait_type: &str) -> bool {
        (self.reporting.is_reader_lock_wait)(wait_type)
    }

    pub fn retained_interval_coverage(&self, share: &str) -> Option<String> {
        (self.reporting.native_readings?.retained_interval_coverage)(share)
    }

    pub fn retained_interval_incomplete(&self) -> Option<String> {
        (self.reporting.native_readings?.retained_interval_incomplete)()
    }

    pub fn retained_interval_plan_switch(&self, from: &str, to: &str, what: Option<&str>) -> Option<String> {
        (self.reporting.native_readings?.retained_interval_plan_switch)(from, to, what)
    }

    pub fn wait_log_category_meaning(&self) -> String {
        self.reporting.wait_log_category_meaning.render()
    }

    pub fn wait_log_category_gist(&self) -> String {
        self.reporting.wait_log_category_gist.render()
    }

    pub fn nested_loop_conditions_support_cross_join_inference(&self) -> bool {
        self.plan.nested_loop_conditions_support_cross_join_inference
    }

    pub fn redact_database_qualifiers(&self) -> bool {
        self.plan.redact_database_qualifiers
    }

    pub fn preserve_subplan_references(&self) -> bool {
        self.plan.preserve_subplan_references
    }

    pub fn redact_function_to_two_parts(&self) -> bool {
        self.plan.redact_function_to_two_parts
    }

    pub fn redact_parameter_type_schema(&self) -> bool {
        self.plan.redact_parameter_type.is_some()
    }

    pub fn redact_xml_plan(&self) -> bool {
        self.plan.xml_plan_redaction.is_some()
    }

    pub fn character_types_share_fk_text_family(&self) -> bool {
        self.capabilities.character_types_share_fk_text_family
    }

    pub fn explain_aggregate_run_variation(&self) -> bool {
        self.reporting.explain_aggregate_run_variation
    }

    pub fn compilation_recheck_directive(&self) -> Option<&'static CompilationDirective> {
        self.grammar.compilation_recheck_directive.as_ref()
    }

    pub fn retains_statement_family_entries(&self) -> bool {
        self.reporting.retains_statement_family_entries
    }

    pub fn reporting(&self) -> &'static ReportingProfile {
        self.reporting
    }

    pub fn session_states(&self) -> &'static [&'static str] {
        self.reporting.session_states
    }

    pub fn is_public_session_state(&self, state: &str) -> bool {
        let trimmed = state.trim();
        !trimmed.is_empty() && self.reporting.session_states.contains(&trimmed)
    }

    pub fn is_public_progress_phase(&self, phase: &str) -> bool {
        let trimmed = phase.trim();
        !trimmed.is_empty() && (self.reporting.is_public_progress_phase)(trimmed)
    }

    pub fn is_public_progress_phase_basis(&self, basis: &str) -> bool {
        let trimmed = basis.trim();
        !trimmed.is_empty() && (self.reporting.is_public_progress_phase_basis)(trimmed)
    }

    pub fn is_public_progress_wait(&self, wait: &str) -> bool {
        let trimmed = wait.trim();
        !trimmed.is_empty() && (self.reporting.is_public_progress_wait)(trimmed)
    }

    pub fn connection_display(&self) -> &'static ConnectionDisplay {
        &self.connection.display
    }

    pub fn is_file_engine(&self) -> bool {
        self.connection.connect.file.is_some()
    }

    pub fn accepts_wire_engine(&self, other: &EngineId) -> bool {
        self.connection.display.compatible_wire_engines.iter().any(|tag| *tag == other.as_str())
    }

    pub fn entra_keeps_imported_user(&self) -> bool {
        self.connection.authentication.is_some_and(|auth| auth.entra_username_from_token)
    }

    pub fn matches_inferred_cloud_host(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        self.connection.display.inferred_host_suffixes.iter().any(|suffix| lower.ends_with(suffix))
    }

    pub fn humanize_generated_constraints(&self, text: &str, primary_key_label: &str) -> String {
        crate::dialect::humanize_generated_constraints_with_dialect(self.plan.dialect, text, primary_key_label)
    }

    pub fn monitoring(&self) -> MonitoringProfile {
        self.reporting.monitoring
    }

    pub fn is_monitoring_text(&self, text: &str) -> bool {
        self.monitoring().classifies(text, self.grammar())
    }

    /// Whether this engine's connection policy accepts authentication kind `auth`. Deny by default.
    pub fn supports_auth_kind(&self, auth: &str) -> bool {
        if !crate::auth_kind::valid_auth_kind(auth) {
            return false;
        }
        let Some(policy) = self.connection.authentication else {
            return false;
        };
        if auth == crate::AuthKind::PASSWORD.as_str() {
            policy.password_supported
        } else if auth == crate::AuthKind::NONE.as_str() {
            policy.none_supported
        } else if auth == crate::AuthKind::AWS_IAM.as_str() {
            policy.aws_iam_token_supported
        } else if auth == crate::AuthKind::ENTRA.as_str() {
            policy.entra_resource.is_some()
        } else {
            policy.custom_auth_kinds.contains(&auth)
        }
    }

    /// Require that this engine's connection policy accepts authentication kind `auth`.
    /// Returns the engine's declared refusal when configured, or `Unsupported(unavailable_message)`.
    #[cfg(feature = "native-profile")]
    pub fn require_auth_kind(&self, auth: &str, unavailable_message: &str) -> crate::Result<()> {
        if self.supports_auth_kind(auth) {
            return Ok(());
        }
        if let Some(policy) = self.connection.authentication
            && auth == crate::AuthKind::AWS_IAM.as_str()
        {
            if let Some(key) = policy.aws_iam_connection_refusal {
                return Err(crate::Error::invalid(TextSpec { key, args: &[] }.render()));
            }
            if let Some(refusal) = &policy.aws_iam_token_refusal {
                let mut error = crate::Error::new(
                    crate::ErrorCode::Unsupported,
                    TextSpec { key: refusal.message, args: &[] }.render(),
                );
                if let Some(hint) = refusal.hint {
                    error = error.with_hint(TextSpec { key: hint, args: &[] }.render());
                }
                return Err(error);
            }
        }
        Err(crate::Error::new(crate::ErrorCode::Unsupported, unavailable_message))
    }
}

fn lookup<V: Copy>(rows: &[(&str, V)], key: &str) -> Option<V> {
    rows.iter().find(|(candidate, _)| *candidate == key).map(|(_, value)| *value)
}

pub fn validate_numeric_session_id(session: &str) -> crate::Result<()> {
    crate::session_number(session).map(|_| ())
}

#[cfg(feature = "native-profile")]
pub fn storage_file_name(_: crate::FileKind, _: Option<&str>, name: &str) -> String {
    name.to_owned()
}

pub fn no_retained_interval_coverage(_: &str) -> Option<String> {
    None
}

pub fn no_retained_interval_incomplete() -> Option<String> {
    None
}

pub fn no_retained_interval_plan_switch(_: &str, _: &str, _: Option<&str>) -> Option<String> {
    None
}

#[cfg(feature = "native-profile")]
pub fn no_storage_latency_samples(_: bool, _: bool, _: &str) -> String {
    crate::t!("view.dashboard.storage.none")
}

#[cfg(feature = "native-profile")]
pub fn default_missing_connection_signal_reason(input: ConnectionSignalInput<'_>) -> String {
    if !input.has_sessions && input.default_port.is_none() {
        crate::t!("view.dashboard.connections.serverless", engine = input.label)
    } else {
        crate::t!("view.dashboard.connections.none")
    }
}

#[cfg(feature = "native-profile")]
pub fn default_missing_unfinished_runs_reason(is_slow_log: bool, app_log: Option<&str>, family: &str) -> String {
    if is_slow_log {
        crate::t!("view.dashboard.failures.slow_log", family = family)
    } else if let Some(log) = app_log {
        crate::t!("view.dashboard.failures.app_log", log = log)
    } else {
        crate::t!("view.dashboard.failures.none_reported", family = family)
    }
}

/// A sentence about a period of `hours`, worded whole per unit as [`crate::span_words`] rounds it.
#[cfg(feature = "native-profile")]
pub fn wait_per_unit(hours: f64, keys: [CatalogKey<'static>; 3], args: &[(&str, Arg)]) -> String {
    let (key, n) = match crate::span_length(hours) {
        crate::SpanLength::Days(n) => (keys[0], n),
        crate::SpanLength::Hours(n) => (keys[1], n),
        crate::SpanLength::Minutes(n) => (keys[2], n),
    };
    let mut all = vec![("n", Arg::Number(n)), ("count", Arg::Text(crate::format::digits(format!("{n}"))))];
    all.extend(args.iter().cloned());
    i18n::t(key, &all)
}

/// An engine’s activity classification, independent of how its native session state is displayed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionActivity {
    Running,
    Idle,
    IdleInTransaction,
}

pub fn default_session_activity(state: &str, has_transaction_ms: bool) -> SessionActivity {
    let lower = state.to_ascii_lowercase();
    if lower.contains("idle in transaction") || (lower == "idle" && has_transaction_ms) {
        SessionActivity::IdleInTransaction
    } else if lower == "idle" {
        SessionActivity::Idle
    } else {
        SessionActivity::Running
    }
}

/// Native lock classification codes keep ReportingProfile independent of protocol-layer lock types.
pub mod blocking_codes {
    pub const SCOPE_NONE: u8 = 0;
    pub const SCOPE_INSERT_INTENTION: u8 = 1;
    pub const SCOPE_GAP: u8 = 2;
    pub const SCOPE_ROW: u8 = 3;
    pub const SCOPE_TABLE: u8 = 4;

    pub const LOCK_EXCLUSIVE: u8 = 1;
    pub const LOCK_SHARED: u8 = 2;
    pub const LOCK_INTENT_EXCLUSIVE: u8 = 3;
    pub const LOCK_INTENT_SHARED: u8 = 4;
    pub const LOCK_UPDATE: u8 = 5;
    pub const LOCK_INTENT_UPDATE: u8 = 6;
    pub const LOCK_SHARED_AND_INTENT: u8 = 7;
    pub const LOCK_SCHEMA_STABILITY: u8 = 8;
    pub const LOCK_SCHEMA_CHANGE: u8 = 9;
    pub const LOCK_BULK_LOAD: u8 = 10;
    pub const LOCK_KEY_RANGE: u8 = 11;
    pub const LOCK_ROW: u8 = 12;
    pub const LOCK_TABLE_WIDE_EXCLUSIVE: u8 = 13;
    pub const LOCK_ANY: u8 = 14;
    pub const LOCK_NAMED: u8 = 15;
    pub const LOCK_NAMED_MODE: u8 = 16;

    pub fn no_lock_kind(_: Option<&str>, _: Option<&str>, _: Option<&str>) -> Option<(u8, u8, Option<String>)> {
        None
    }

    pub fn no_wait_match(_: &str) -> bool {
        false
    }
}
