use crate::{
    DateCastIndexUse, Dialect, EngineId, GrammarProfile, ParallelWorkerRows, PlanCatalogNumbers, PlanCostInput,
    PlanCoverageWording, PlanProfile, ProductDescriptor, ReadUnit,
};

#[derive(Clone, Copy)]
pub struct PlanPolicy {
    pub id: &'static EngineId,
    pub plan: &'static PlanProfile,
    pub label: &'static str,
    pub native_plan_extension: Option<&'static str>,
    pub preserves_generated_index_name_case: bool,
    pub requires_sharding_for_index_catalog: bool,
    pub grammar: &'static GrammarProfile,
    pub system_databases: &'static [&'static str],
    pub products: &'static [ProductDescriptor],
    pub read_unit: ReadUnit,
    pub read_per_run_key: &'static str,
    pub monitoring: crate::MonitoringProfile,
}

impl PlanPolicy {
    pub fn id(self) -> EngineId {
        self.id.clone()
    }

    pub fn dialect(self) -> &'static dyn Dialect {
        self.plan.dialect
    }

    pub fn label(self) -> &'static str {
        self.label
    }

    pub fn table_dialect(self, kind: Option<&str>) -> &'static dyn Dialect {
        kind.and_then(|kind| {
            self.plan.table_dialects.iter().find(|(name, _)| *name == kind).map(|(_, dialect)| *dialect)
        })
        .unwrap_or(self.dialect())
    }

    /// Build advice from decoded names. Object positions are retained until presentation.
    pub fn index_advice(
        self,
        parts: &[&str],
        keys: &[String],
        include: &[String],
        table_kind: Option<&str>,
    ) -> Option<crate::AdviceSql> {
        let table = parts.last()?;
        if keys.is_empty()
            || parts
                .iter()
                .copied()
                .chain(keys.iter().chain(include).map(String::as_str))
                .any(|name| !crate::dialect::is_valid_quoted_identifier_content(name))
        {
            return None;
        }
        let name: String = std::iter::once(format!("IX_{table}"))
            .chain(keys.iter().cloned())
            .collect::<Vec<_>>()
            .join("_")
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_')
            .take(60)
            .collect();
        let name = if self.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() };
        self.table_dialect(table_kind).create_index_advice(&crate::NewIndexSpec {
            target: crate::AdviceRelation::Parts(parts),
            unique: false,
            name: &name,
            keys: crate::AdviceIndexKeys::Columns(keys),
            include,
            filter: None,
            online: crate::dialect::Online::Unknown,
        })
    }

    pub fn preserves_generated_index_name_case(self) -> bool {
        self.preserves_generated_index_name_case
    }

    pub fn requires_sharding_for_index_catalog(self) -> bool {
        self.requires_sharding_for_index_catalog
    }

    pub fn native_plan_extension(self) -> Option<&'static str> {
        self.native_plan_extension
    }

    pub fn supports_plan_trigger_timings(self) -> bool {
        self.plan.supports_plan_trigger_timings
    }

    pub fn plan_omits_filter_predicates(self) -> bool {
        self.plan.plan_omits_filter_predicates
    }

    pub fn supports_memory_grant_feedback(self) -> bool {
        self.plan.supports_memory_grant_feedback
    }

    pub fn redact_database_qualifiers(self) -> bool {
        self.plan.redact_database_qualifiers
    }

    pub fn preserve_subplan_references(self) -> bool {
        self.plan.preserve_subplan_references
    }

    pub fn redact_function_to_two_parts(self) -> bool {
        self.plan.redact_function_to_two_parts
    }

    pub fn redact_parameter_type_schema(self) -> bool {
        self.plan.redact_parameter_type.is_some()
    }

    pub fn redact_xml_plan(self) -> bool {
        self.plan.xml_plan_redaction.is_some()
    }

    pub fn plan_ident_keep_parts(self) -> usize {
        usize::from(self.plan.plan_ident_keep_parts.max(1))
    }

    pub fn plan_profile(self) -> &'static PlanProfile {
        self.plan
    }

    pub fn catalog_numbers(self) -> PlanCatalogNumbers {
        self.plan.catalog_numbers
    }

    pub fn plan_work_threshold(self, input: PlanCostInput<'_>) -> Option<f64> {
        self.plan.plan_work_threshold(input)
    }

    pub fn has_uncosted_plan_sort_and_temp_steps(self) -> bool {
        self.plan.has_uncosted_plan_sort_and_temp_steps
    }

    pub fn infer_unqualified_catalog_objects(self) -> bool {
        self.plan.infer_unqualified_catalog_objects
    }

    pub fn date_cast_index_use(self) -> DateCastIndexUse {
        self.plan.date_cast_index_use
    }

    pub fn parallel_worker_rows(self) -> Option<ParallelWorkerRows> {
        self.plan.parallel_worker_rows
    }

    pub fn label_for_saved_flavor(self, flavor: Option<&str>) -> &'static str {
        self.plan.label_for_saved_flavor(flavor, self.label)
    }

    pub fn coverage_wording(self) -> PlanCoverageWording {
        self.plan.coverage_wording
    }

    pub fn leading_wildcard_advice(self) -> Option<crate::LeadingWildcardAdvice> {
        self.plan.leading_wildcard_advice
    }

    pub fn non_sargable_advice(self, input: crate::NonSargableAdviceInput<'_>) -> crate::i18n::Message {
        (self.plan.non_sargable_advice)(input)
    }

    pub fn statistics_advice(
        self,
        input: crate::StatisticsAdviceInput<'_>,
    ) -> (crate::i18n::Message, Option<crate::AdviceSql>) {
        match self.plan.statistics_advice {
            Some(advice) => advice(input),
            None => (crate::message!("insight.misestimate.fix.refresh", table = input.table_label()), input.refresh()),
        }
    }

    pub fn spill_advice(self) -> Option<crate::PlanSpillAdvice> {
        self.plan.spill_advice
    }

    pub fn query_work(self) -> &'static crate::PlanQueryWork {
        self.plan.query_work
    }

    pub fn unsupported_format(self, text: &str) -> Option<crate::i18n::CatalogKey<'static>> {
        self.plan.unsupported_format.and_then(|describe| describe(text))
    }

    pub fn nested_loop_conditions_support_cross_join_inference(self) -> bool {
        self.plan.nested_loop_conditions_support_cross_join_inference
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.grammar
    }

    pub fn is_system_object(self, object: &str) -> bool {
        let Some(parts) = crate::sql::identifier_parts(object) else { return false };
        let schema = parts.len().checked_sub(2).and_then(|at| parts.get(at)).map(String::as_str);
        let catalog = (parts.len() >= 3).then(|| parts[0].as_str());
        self.is_system_relation(catalog, schema, parts.last().map_or("", String::as_str))
    }

    /// The displayed object can omit the schema. Either the original names or
    /// the display label can rule out advice on an engine-owned relation.
    pub fn is_system_node(self, node: &crate::plan::PlanNode) -> bool {
        node.names.relation.iter().chain(&node.names.partition_parent).any(|name| {
            self.is_system_relation(
                name.catalog.as_ref().map(crate::SqlIdent::as_str),
                name.schema.as_ref().map(crate::SqlIdent::as_str),
                name.relation.as_str(),
            )
        }) || node.object.as_deref().is_some_and(|object| self.is_system_object(object))
    }

    fn is_system_relation(self, catalog: Option<&str>, schema: Option<&str>, relation: &str) -> bool {
        [schema, catalog].into_iter().flatten().any(|name| {
            name.eq_ignore_ascii_case("information_schema")
                || self.system_databases.iter().any(|entry| name.eq_ignore_ascii_case(entry))
        }) || (self.plan.system_relation)(catalog, schema, relation)
    }

    pub fn system_databases(self) -> &'static [&'static str] {
        self.system_databases
    }

    pub fn products(self) -> &'static [ProductDescriptor] {
        self.products
    }

    pub fn is_monitoring_text(self, text: &str) -> bool {
        self.monitoring.classifies(text, self.grammar())
    }

    pub fn read_unit(self) -> ReadUnit {
        self.read_unit
    }

    pub fn read_per_run_key(self) -> &'static str {
        self.read_per_run_key
    }
}
