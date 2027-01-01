//! SQL Server Query Store and automatic tuning presentation models.

use crate::query_store::replicas::{PRIMARY, is_of_the_primary_alone};
use culprit_model::{WorkloadKind, workload::Workload};
use culprit_mssql_portable::query_store_advice::{Command, canonical_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// SQL Server's own tuning state from Query Store and automatic tuning.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_mssql_portable::ID)]
pub struct TuningAdvice {
    /// Native runtime population of recommendations and global plan-forcing facts. A database target, primary role,
    /// or matching query ID alone does not qualify this relation. Query hints retain their own independent scope.
    pub plan_scope: QueryStoreScope,
    pub automatic_tuning: Vec<AutomaticTuningOption>,
    pub recommendations: Vec<TuningRecommendation>,
    /// Plans forced in Query Store, with how often forcing failed.
    pub forced_plans: Vec<ForcedPlan>,
    /// Query Store hints (SQL Server 2022+, Azure SQL).
    pub hints: Vec<QueryHint>,
}

impl TuningAdvice {
    pub(super) const PLAN_CORRECTION: &str = "FORCE_LAST_GOOD_PLAN";

    pub(super) fn plan_correction_option(&self) -> Option<&AutomaticTuningOption> {
        let mut options =
            self.automatic_tuning.iter().filter(|row| row.name.eq_ignore_ascii_case(Self::PLAN_CORRECTION));
        let option = options.next()?;
        options.next().is_none().then_some(option)
    }

    /// Whether the recommendations and the forced plans are about the statements of this workload.
    pub fn covers<P, C, V, W>(&self, workload: &Workload<P, C, V, W>) -> bool {
        self.plan_scope.covers(workload)
    }

    /// The desired state is not evidence that SQL Server is correcting plans.
    pub fn automatic_plan_correction(&self) -> Option<bool> {
        let actual = &self.plan_correction_option()?.actual;
        if actual.eq_ignore_ascii_case("ON") {
            Some(true)
        } else if actual.eq_ignore_ascii_case("OFF") {
            Some(false)
        } else {
            None
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct AutomaticTuningOption {
    /// e.g. FORCE_LAST_GOOD_PLAN.
    pub name: String,
    pub desired: String,
    pub actual: String,
    /// Why the actual state differs from the desired one, when it does.
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TuningRecommendation {
    pub name: String,
    /// FORCE_LAST_GOOD_PLAN for plan-choice regressions; CreateIndex and DropIndex on Azure SQL Database.
    pub kind: String,
    pub reason: Option<String>,
    /// Active, Verifying, Success, Reverted, Expired…
    pub state: Option<String>,
    pub query_id: Option<String>,
    pub regressed_plan_id: Option<String>,
    pub recommended_plan_id: Option<String>,
    /// SQL Server's estimate of how much faster the recommended plan is, 0–1.
    pub estimated_gain: Option<f64>,
    pub error_prone: bool,
    /// The T-SQL SQL Server would run to apply it.
    pub script: Option<String>,
    pub valid_since: Option<String>,
    /// When the query last ran, by Query Store (UTC). A recommendation outlives the query a deploy replaced.
    pub last_execution: Option<String>,
    /// SQL Server's estimate of its value, 0–100.
    pub score: Option<f64>,
    /// When SQL Server applied it itself (UTC): automatic tuning forced the plan, or created the index.
    pub applied_at: Option<String>,
    /// The index a CreateIndex or DropIndex recommendation is about.
    pub index: Option<RecommendedIndex>,
}

/// An index Azure SQL Database recommends creating or dropping.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RecommendedIndex {
    pub schema: String,
    pub table: String,
    pub name: Option<String>,
    /// Key columns, as the recommendation lists them.
    pub columns: Vec<String>,
    pub include: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ForcedPlan {
    pub query_id: String,
    pub plan_id: String,
    pub failures: f64,
    pub last_failure_reason: Option<String>,
    pub last_execution: Option<String>,
    /// MANUAL (someone ran sp_query_store_force_plan) or AUTO (automatic plan correction), where the server says.
    pub forcing: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryHint {
    pub hint_id: String,
    pub query_id: String,
    pub scope: QueryStoreScope,
    pub hint: String,
    pub failures: f64,
    pub last_failure_reason: Option<String>,
}

/// Closed set of documented SQL Server Query Store plan-forcing and query-hint failure codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryStoreFailureCode {
    None,
    NoDb,
    NoIndex,
    NoPlan,
    GeneralFailure,
    TimeOut,
    CompileTimeout,
    MemoryLimitExceeded,
    CompilationAborted,
    Aborted,
    NoPlanForce,
    PlanDbIdMismatch,
    DuplicatePlan,
    InvalidPlan,
    QueryStoreNotActive,
    QueryHintError,
    SyntaxError,
    InvalidHint,
    ConflictingHint,
    CompilationAbortedByClient,
    OnlineIndexBuild,
    OptimizationReplayFailed,
    InvalidStarJoin,
    HintConflict,
    SetOptionConflict,
    DistributedQueryForcingUnsupported,
    ViewCompileFailed,
}

impl QueryStoreFailureCode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "NONE" => Some(Self::None),
            "NO_DB" => Some(Self::NoDb),
            "NO_INDEX" => Some(Self::NoIndex),
            "NO_PLAN" => Some(Self::NoPlan),
            "GENERAL_FAILURE" => Some(Self::GeneralFailure),
            "TIME_OUT" => Some(Self::TimeOut),
            "COMPILE_TIMEOUT" => Some(Self::CompileTimeout),
            "MEMORY_LIMIT_EXCEEDED" => Some(Self::MemoryLimitExceeded),
            "COMPILATION_ABORTED" => Some(Self::CompilationAborted),
            "ABORTED" => Some(Self::Aborted),
            "NO_PLAN_FORCE" => Some(Self::NoPlanForce),
            "PLAN_DB_ID_MISMATCH" => Some(Self::PlanDbIdMismatch),
            "DUPLICATE_PLAN" => Some(Self::DuplicatePlan),
            "INVALID_PLAN" => Some(Self::InvalidPlan),
            "QUERY_STORE_NOT_ACTIVE" => Some(Self::QueryStoreNotActive),
            "QUERY_HINT_ERROR" => Some(Self::QueryHintError),
            "SYNTAX_ERROR" => Some(Self::SyntaxError),
            "INVALID_HINT" => Some(Self::InvalidHint),
            "CONFLICTING_HINT" => Some(Self::ConflictingHint),
            "COMPILATION_ABORTED_BY_CLIENT" => Some(Self::CompilationAbortedByClient),
            "ONLINE_INDEX_BUILD" => Some(Self::OnlineIndexBuild),
            "OPTIMIZATION_REPLAY_FAILED" => Some(Self::OptimizationReplayFailed),
            "INVALID_STARJOIN" => Some(Self::InvalidStarJoin),
            "HINT_CONFLICT" => Some(Self::HintConflict),
            "SETOPT_CONFLICT" => Some(Self::SetOptionConflict),
            "DQ_NO_FORCING_SUPPORTED" => Some(Self::DistributedQueryForcingUnsupported),
            "VIEW_COMPILE_FAILED" => Some(Self::ViewCompileFailed),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::NoDb => "NO_DB",
            Self::NoIndex => "NO_INDEX",
            Self::NoPlan => "NO_PLAN",
            Self::GeneralFailure => "GENERAL_FAILURE",
            Self::TimeOut => "TIME_OUT",
            Self::CompileTimeout => "COMPILE_TIMEOUT",
            Self::MemoryLimitExceeded => "MEMORY_LIMIT_EXCEEDED",
            Self::CompilationAborted => "COMPILATION_ABORTED",
            Self::Aborted => "ABORTED",
            Self::NoPlanForce => "NO_PLAN_FORCE",
            Self::PlanDbIdMismatch => "PLAN_DB_ID_MISMATCH",
            Self::DuplicatePlan => "DUPLICATE_PLAN",
            Self::InvalidPlan => "INVALID_PLAN",
            Self::QueryStoreNotActive => "QUERY_STORE_NOT_ACTIVE",
            Self::QueryHintError => "QUERY_HINT_ERROR",
            Self::SyntaxError => "SYNTAX_ERROR",
            Self::InvalidHint => "INVALID_HINT",
            Self::ConflictingHint => "CONFLICTING_HINT",
            Self::CompilationAbortedByClient => "COMPILATION_ABORTED_BY_CLIENT",
            Self::OnlineIndexBuild => "ONLINE_INDEX_BUILD",
            Self::OptimizationReplayFailed => "OPTIMIZATION_REPLAY_FAILED",
            Self::InvalidStarJoin => "INVALID_STARJOIN",
            Self::HintConflict => "HINT_CONFLICT",
            Self::SetOptionConflict => "SETOPT_CONFLICT",
            Self::DistributedQueryForcingUnsupported => "DQ_NO_FORCING_SUPPORTED",
            Self::ViewCompileFailed => "VIEW_COMPILE_FAILED",
        }
    }
}

/// Typed classification of a Query Store forcing/hint failure reason: a documented state code
/// (which survives redaction) or arbitrary engine text (passed at granted level, withheld on redaction).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailureReason {
    Code(QueryStoreFailureCode),
    Other(String),
}

impl FailureReason {
    pub fn classify(raw: &str) -> Self {
        match QueryStoreFailureCode::parse(raw) {
            Some(code) => Self::Code(code),
            None => Self::Other(raw.to_owned()),
        }
    }

    pub fn to_message_value(&self) -> culprit_model::i18n::MessageValue {
        match self {
            Self::Code(code) => culprit_model::i18n::MessageValue::Message(Box::new(culprit_model::message!(
                "view.tuning.failure_code",
                code = culprit_model::i18n::MessageValue::keyword(code.as_str())
            ))),
            Self::Other(text) => culprit_model::i18n::MessageValue::EngineError(text.clone()),
        }
    }
}

/// Closed set of documented `sys.database_automatic_tuning_options.reason_desc` state codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutomaticTuningReasonCode {
    Default,
    Disabled,
    AutoConfigured,
    AutoConfiguredOff,
    InheritedFromServer,
    QueryStoreOff,
    QueryStoreReadOnly,
    NotSupported,
    MutuallyExclusive,
}

impl AutomaticTuningReasonCode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "DEFAULT" => Some(Self::Default),
            "DISABLED" => Some(Self::Disabled),
            "AUTO_CONFIGURED" => Some(Self::AutoConfigured),
            "AUTO_CONFIGURED_OFF" => Some(Self::AutoConfiguredOff),
            "INHERITED_FROM_SERVER" => Some(Self::InheritedFromServer),
            "QUERY_STORE_OFF" => Some(Self::QueryStoreOff),
            "QUERY_STORE_READ_ONLY" => Some(Self::QueryStoreReadOnly),
            "NOT_SUPPORTED" => Some(Self::NotSupported),
            "MUTUALLY_EXCLUSIVE" => Some(Self::MutuallyExclusive),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "DEFAULT",
            Self::Disabled => "DISABLED",
            Self::AutoConfigured => "AUTO_CONFIGURED",
            Self::AutoConfiguredOff => "AUTO_CONFIGURED_OFF",
            Self::InheritedFromServer => "INHERITED_FROM_SERVER",
            Self::QueryStoreOff => "QUERY_STORE_OFF",
            Self::QueryStoreReadOnly => "QUERY_STORE_READ_ONLY",
            Self::NotSupported => "NOT_SUPPORTED",
            Self::MutuallyExclusive => "MUTUALLY_EXCLUSIVE",
        }
    }
}

/// Typed classification of an automatic-tuning option reason: a known state code or other text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutomaticTuningReason {
    Code(AutomaticTuningReasonCode),
    Other(String),
}

impl AutomaticTuningReason {
    pub fn classify(raw: &str) -> Self {
        match AutomaticTuningReasonCode::parse(raw) {
            Some(code) => Self::Code(code),
            None => Self::Other(raw.to_owned()),
        }
    }

    pub fn to_message_value(&self) -> culprit_model::i18n::MessageValue {
        match self {
            Self::Code(code) => culprit_model::i18n::MessageValue::Message(Box::new(culprit_model::message!(
                "view.tuning.option_reason_code",
                code = culprit_model::i18n::MessageValue::keyword(code.as_str())
            ))),
            Self::Other(text) => culprit_model::i18n::MessageValue::EngineError(text.clone()),
        }
    }
}

pub use culprit_mssql_portable::reports::tuning::QueryStoreScope;

pub trait QueryStorePolicy {
    fn is_valid(&self) -> bool;

    fn qualifies(
        &self,
        catalog: &culprit_model::workload::RuntimePopulationCatalog,
        population: Option<&culprit_model::NativeIdentity>,
    ) -> bool;

    /// Whether this workload is what the scope recorded. A tuning fact may join runtime statistics only within the same
    /// positively identified native population.
    fn covers<P, C, V, W>(&self, workload: &Workload<P, C, V, W>) -> bool;

    fn force_command(&self, action: PlanCommand, query: &str, plan: &str) -> Option<culprit_model::AdviceSql>;
}

impl QueryStorePolicy for QueryStoreScope {
    fn is_valid(&self) -> bool {
        match self {
            Self::Local | Self::Unknown => true,
            Self::ReplicaGroup { id } => canonical_id(id),
        }
    }
    fn qualifies(
        &self,
        catalog: &culprit_model::workload::RuntimePopulationCatalog,
        population: Option<&culprit_model::NativeIdentity>,
    ) -> bool {
        if catalog.source != "query_store" || !catalog.is_valid() || !self.is_valid() {
            return false;
        }
        match self {
            Self::Local => !catalog.partitioned && population.is_none(),
            Self::ReplicaGroup { id } => {
                let identity = culprit_model::NativeIdentity::new(id);
                catalog.partitioned && population == Some(&identity) && catalog.contains(&identity)
            }
            Self::Unknown => false,
        }
    }
    fn covers<P, C, V, W>(&self, workload: &Workload<P, C, V, W>) -> bool {
        workload.kind() == Some(WorkloadKind::IntervalHistory)
            && workload
                .population_catalog
                .as_ref()
                .is_some_and(|catalog| self.qualifies(catalog, workload.population.as_ref()))
    }
    fn force_command(&self, action: PlanCommand, query: &str, plan: &str) -> Option<culprit_model::AdviceSql> {
        let command = match action {
            PlanCommand::Force => Command::Force(plan),
            PlanCommand::Unforce => Command::Unforce(plan),
        };
        render_command(self, command, query)
    }
}

pub(super) trait ScopeManagement {
    fn can_manage(
        &self,
        fields: &culprit_model::SnapshotBaseFields,
        workload: Option<&culprit_model::workload::Workload>,
    ) -> bool;

    fn can_target_plan(&self, query: &str, plan: &str) -> bool;

    /// Whether this server can remove a hint of this scope and leave the others.
    fn can_clear_hints(&self, server: &culprit_model::ServerInfo) -> bool;

    fn clear_hints(&self, query: &str, server: &culprit_model::ServerInfo) -> Option<culprit_model::AdviceSql>;
}

impl ScopeManagement for QueryStoreScope {
    fn can_manage(
        &self,
        fields: &culprit_model::SnapshotBaseFields,
        workload: Option<&culprit_model::workload::Workload>,
    ) -> bool {
        read_write(fields)
            && workload.is_some_and(|work| {
                work.kind() == Some(culprit_model::WorkloadKind::IntervalHistory)
                    && work.population_catalog.as_ref().is_some_and(|catalog| {
                        (catalog.has_complete_membership() || is_of_the_primary_alone(catalog))
                            && self.qualifies(catalog, work.population.as_ref())
                    })
            })
    }
    fn can_target_plan(&self, query: &str, plan: &str) -> bool {
        !matches!(self, Self::Unknown) && self.is_valid() && canonical_id(query) && canonical_id(plan)
    }
    fn clear_hints(&self, query: &str, server: &culprit_model::ServerInfo) -> Option<culprit_model::AdviceSql> {
        self.can_clear_hints(server).then(|| render_command(self, Command::ClearHints, query)).flatten()
    }
    fn can_clear_hints(&self, server: &culprit_model::ServerInfo) -> bool {
        match self {
            Self::ReplicaGroup { id } if id != PRIMARY => clears_hints_of_a_group(server),
            Self::ReplicaGroup { .. } | Self::Local | Self::Unknown => true,
        }
    }
}

/// `sp_query_store_clear_hints` of SQL Server 2022 refuses `@replica_group_id` with error 8144. Both procedures about forced
/// plans take it there. No catalog view lists the parameters of these procedures, so only the release can say it.
pub fn clears_hints_of_a_group(server: &culprit_model::ServerInfo) -> bool {
    server.platform().is_some_and(|platform| platform.is_azure_sql())
        || culprit_model::version_at_least(&server.version, [17, 0, 0])
}

fn render_command(scope: &QueryStoreScope, command: Command<'_>, query: &str) -> Option<culprit_model::AdviceSql> {
    let group = match scope {
        QueryStoreScope::Local => None,
        // Microsoft's pages about these procedures name the primary as the default. Older releases know no number.
        QueryStoreScope::ReplicaGroup { id } => (id != PRIMARY).then_some(id.as_str()),
        QueryStoreScope::Unknown => return None,
    };
    command.advice(query, group)
}

#[cfg(test)]
mod query_store_scope_tests {
    use super::*;
    use crate::{
        query_store::{population::Population, replicas::observed_catalog, settings::ACTUAL_STATE},
        tests::healthy,
    };
    use culprit_model::{NativeIdentity, Platform, workload::RuntimePopulationMembership};

    #[test]
    fn unknown_is_the_default_plan_authority_and_shared_hint_wire_scope_is_explicit() {
        assert_eq!(TuningAdvice::default().plan_scope, QueryStoreScope::Unknown);
        assert_eq!(QueryHint::default().scope, QueryStoreScope::Unknown);
        let scope = QueryStoreScope::ReplicaGroup { id: "7".into() };
        assert_eq!(serde_json::to_value(&scope).unwrap(), serde_json::json!({ "kind": "replica-group", "id": "7" }));
        assert!(scope.is_valid());
    }

    /// A number that the server doesn't need could be one that its release doesn't know.
    #[test]
    fn a_command_names_a_group_only_if_it_is_not_the_primary() {
        let sql = |scope: QueryStoreScope| {
            let advice = scope.force_command(PlanCommand::Force, "7", "8")?;
            let profile = &culprit_mssql_portable::PROFILE;
            advice.render(culprit_model::AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).ok()
        };
        let group = |id: &str| QueryStoreScope::ReplicaGroup { id: id.into() };
        let plain = "EXEC sp_query_store_force_plan @query_id = 7, @plan_id = 8;";
        assert_eq!(sql(QueryStoreScope::Local).as_deref(), Some(plain));
        assert_eq!(sql(group("1")).as_deref(), Some(plain));
        let of_the_secondary = "EXEC sp_query_store_force_plan @query_id = 7, @plan_id = 8, @replica_group_id = 2;";
        assert_eq!(sql(group("2")).as_deref(), Some(of_the_secondary));
        assert_eq!(sql(QueryStoreScope::Unknown), None);
    }

    /// Whether the plans of the group `chosen` can be forced when the workload is of `read`. The server lists the groups, or
    /// they come from the rows of a window.
    fn can_manage(chosen: &str, read: i64, groups: &[i64], is_listed: bool) -> bool {
        let groups = groups.iter().map(|id| Population::ReplicaGroup(*id));
        let mut catalog = observed_catalog(groups, "2026-10-11T07:00:00Z", "2026-10-11T08:00:00Z").unwrap();
        if is_listed {
            catalog.membership = RuntimePopulationMembership::NativeCatalog;
        }
        let writes = healthy().setting(ACTUAL_STATE, "READ_WRITE").admit();
        let fields = writes.base().fields();
        let mut workload = fields.workload.clone().unwrap();
        workload.kind = Some(WorkloadKind::IntervalHistory);
        workload.population = Some(NativeIdentity::new(read.to_string()));
        workload.population_catalog = Some(catalog);
        QueryStoreScope::ReplicaGroup { id: chosen.into() }.can_manage(fields, Some(&workload))
    }

    #[test]
    fn plans_are_forced_only_for_the_group_that_was_read_and_only_if_all_groups_are_known() {
        assert!(can_manage("2", 2, &[1, 2], true));
        assert!(!can_manage("1", 2, &[1, 2], true), "the numbers are of another group");
        assert!(can_manage("1", 1, &[1], false), "without a list only the primary writes");
        assert!(!can_manage("2", 2, &[2], false), "nobody knows which other groups there are");
        assert!(!can_manage("1", 1, &[1, 2], false));
    }

    #[test]
    fn a_hint_of_one_group_is_only_cleared_where_the_procedure_takes_a_group() {
        let clears = |version: &str, platform, id: &str| {
            let mut server = healthy().admit().base().fields().server.clone();
            (server.version, server.platform) = (version.into(), platform);
            QueryStoreScope::ReplicaGroup { id: id.into() }.can_clear_hints(&server)
        };
        let azure = [Platform::AzureSqlDatabase, Platform::AzureSqlManagedInstance].map(Some);
        assert!(clears("16.0.4150.1", None, "1"), "the primary needs no group");
        assert!(!clears("16.0.4150.1", None, "2"));
        assert!(clears("17.0.1000.7", None, "2"));
        assert!(azure.into_iter().all(|platform| clears("12.0.2000.8", platform, "2")));
    }

    #[test]
    fn native_scope_ids_cannot_turn_into_unqualified_or_executable_fragments() {
        for id in ["", "-1", "07", "+7", "7; EXEC other", "18446744073709551616"] {
            assert!(!QueryStoreScope::ReplicaGroup { id: id.into() }.is_valid());
        }
        assert!(QueryStoreScope::Local.is_valid());
        assert!(QueryStoreScope::Unknown.is_valid());
    }
}

#[derive(Clone, Copy)]
pub enum PlanCommand {
    Force,
    Unforce,
}

pub(super) fn read_write(fields: &culprit_model::SnapshotBaseFields) -> bool {
    use crate::{query_store::QueryStoreReadMode, query_store::settings::ACTUAL_STATE};
    fields
        .settings
        .iter()
        .find(|setting| setting.name.eq_ignore_ascii_case(ACTUAL_STATE))
        .and_then(|setting| QueryStoreReadMode::from_native(&setting.value))
        == Some(QueryStoreReadMode::ReadWrite)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_correction_requires_one_observed_actual_state() {
        let option = |name: &str, desired: &str, actual: &str| AutomaticTuningOption {
            name: name.into(),
            desired: desired.into(),
            actual: actual.into(),
            reason: None,
        };
        let observed =
            |options| TuningAdvice { automatic_tuning: options, ..Default::default() }.automatic_plan_correction();
        let on = option("force_last_good_plan", "OFF", "on");
        let off = option("FORCE_LAST_GOOD_PLAN", "ON", "OFF");
        let unrelated = option("CREATE_INDEX", "ON", "ON");
        assert_eq!(observed(vec![unrelated.clone()]), None);
        assert_eq!(observed(vec![on.clone()]), Some(true));
        assert_eq!(observed(vec![unrelated, off.clone()]), Some(false));
        assert_eq!(observed(vec![option("FORCE_LAST_GOOD_PLAN", "ON", "UNKNOWN")]), None);
        assert_eq!(observed(vec![on.clone(), off.clone()]), None);
        assert_eq!(observed(vec![off, on]), None);
    }
}
