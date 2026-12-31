//! One public option roster supplies both the native projection and each setting's meaning.
use crate::rights::HAS_DEFINITION;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionNature {
    Configuration,
    State,
    Measurement,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Availability {
    Base,
    WaitCapture,
    CapturePolicy,
}

struct Field {
    name: &'static str,
    native_type: &'static str,
    nature: OptionNature,
    availability: Availability,
}

// Public catalog columns: SQL Server 2016+; wait capture is 2017+, CUSTOM policy is 2019+.
// Catalog presence, rather than a boxed major-version assumption, also supports Azure SQL and MI.
// https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-database-query-store-options-transact-sql
const FIELDS: &[Field] = &[
    field("desired_state", "smallint", OptionNature::Configuration, Availability::Base),
    field("desired_state_desc", "nvarchar(60)", OptionNature::Configuration, Availability::Base),
    field("actual_state", "smallint", OptionNature::State, Availability::Base),
    field("actual_state_desc", "nvarchar(60)", OptionNature::State, Availability::Base),
    field("readonly_reason", "int", OptionNature::State, Availability::Base),
    field("current_storage_size_mb", "bigint", OptionNature::Measurement, Availability::Base),
    field("flush_interval_seconds", "bigint", OptionNature::Configuration, Availability::Base),
    field("interval_length_minutes", "bigint", OptionNature::Configuration, Availability::Base),
    field("max_storage_size_mb", "bigint", OptionNature::Configuration, Availability::Base),
    field("stale_query_threshold_days", "bigint", OptionNature::Configuration, Availability::Base),
    field("max_plans_per_query", "bigint", OptionNature::Configuration, Availability::Base),
    field("query_capture_mode", "smallint", OptionNature::Configuration, Availability::Base),
    field("query_capture_mode_desc", "nvarchar(60)", OptionNature::Configuration, Availability::Base),
    field("size_based_cleanup_mode", "smallint", OptionNature::Configuration, Availability::Base),
    field("size_based_cleanup_mode_desc", "nvarchar(60)", OptionNature::Configuration, Availability::Base),
    field("wait_stats_capture_mode", "smallint", OptionNature::Configuration, Availability::WaitCapture),
    field("wait_stats_capture_mode_desc", "nvarchar(60)", OptionNature::Configuration, Availability::WaitCapture),
    field("capture_policy_execution_count", "int", OptionNature::Configuration, Availability::CapturePolicy),
    field(
        "capture_policy_total_compile_cpu_time_ms",
        "bigint",
        OptionNature::Configuration,
        Availability::CapturePolicy,
    ),
    field(
        "capture_policy_total_execution_cpu_time_ms",
        "bigint",
        OptionNature::Configuration,
        Availability::CapturePolicy,
    ),
    field("capture_policy_stale_threshold_hours", "int", OptionNature::Configuration, Availability::CapturePolicy),
];

const fn field(
    name: &'static str,
    native_type: &'static str,
    nature: OptionNature,
    availability: Availability,
) -> Field {
    Field { name, native_type, nature, availability }
}

pub fn fields() -> impl Iterator<Item = (&'static str, OptionNature)> {
    FIELDS.iter().map(|field| (field.name, field.nature))
}

/// One result set and dispatch. Absent or hidden versioned cohorts retain typed NULL, never a default.
pub fn query(
    context_columns: &str,
    execution_parameters: &str,
    layout_columns: &str,
    mark_batch: impl Fn(&str) -> String,
) -> String {
    let wait_capture = availability(Availability::WaitCapture);
    let capture_policy = availability(Availability::CapturePolicy);
    let mut batch = format!(
        "DECLARE /* culprit */ @culprit_query_store_options nvarchar(max),\n\
         @culprit_query_store_wait_capture bit=CASE WHEN {wait_capture} THEN 1 ELSE 0 END,\n\
         @culprit_query_store_capture_policy bit=CASE WHEN {capture_policy} THEN 1 ELSE 0 END;\n"
    );
    for (branch, waits, policy) in [("IF", true, true), ("ELSE IF", true, false), ("ELSE IF", false, true)] {
        let query =
            crate::sql_parameter::nested_sql(&mark_batch(&statement(context_columns, layout_columns, waits, policy)));
        batch.push_str(&format!(
            "{branch} @culprit_query_store_wait_capture={} AND @culprit_query_store_capture_policy={}\n\
             SET /* culprit */ @culprit_query_store_options={query};\n",
            u8::from(waits),
            u8::from(policy),
        ));
    }
    let oldest =
        crate::sql_parameter::nested_sql(&mark_batch(&statement(context_columns, layout_columns, false, false)));
    batch.push_str(&format!(
        "ELSE SET /* culprit */ @culprit_query_store_options={oldest};\n\
         EXEC /* culprit */ sys.sp_executesql @culprit_query_store_options{execution_parameters};"
    ));
    batch
}

fn availability(cohort: Availability) -> String {
    FIELDS
        .iter()
        .filter(|field| field.availability == cohort)
        .map(|field| format!("COL_LENGTH(N'sys.database_query_store_options',N'{}') IS NOT NULL", field.name))
        .collect::<Vec<_>>()
        .join(" AND ")
}

fn statement(context_columns: &str, layout_columns: &str, wait_capture: bool, capture_policy: bool) -> String {
    let fields = FIELDS
        .iter()
        .map(|field| match field.availability {
            Availability::WaitCapture if !wait_capture => unavailable(field),
            Availability::CapturePolicy if !capture_policy => unavailable(field),
            _ => format!("o.[{}]", field.name),
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "SELECT /* culprit */ {context_columns}{layout_columns},{fields},\
         {HAS_DEFINITION} AS metadata_visibility \
         FROM sys.database_query_store_options o OPTION(MAXDOP 1)"
    )
}

fn unavailable(field: &Field) -> String {
    format!("CAST(NULL AS {}) AS [{}]", field.native_type, field.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_optional_cohorts_are_independently_visible_and_absence_is_typed_null() {
        assert_eq!(FIELDS.len(), 21);
        let unique = FIELDS.iter().map(|field| field.name).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), FIELDS.len());
        let batch = query("", "", "layout", str::to_owned);
        for field in FIELDS {
            if field.availability == Availability::Base {
                continue;
            }
            assert!(
                batch.contains(&format!(
                    "COL_LENGTH(N'sys.database_query_store_options',N'{}') IS NOT NULL",
                    field.name
                ))
            );
        }
        for (waits, policy, available) in [(false, false, 15), (true, false, 17), (false, true, 19), (true, true, 21)] {
            let sql = statement("", "layout", waits, policy);
            assert_eq!(sql.matches("o.[").count(), available);
            for field in FIELDS {
                let present = match field.availability {
                    Availability::Base => true,
                    Availability::WaitCapture => waits,
                    Availability::CapturePolicy => policy,
                };
                assert_eq!(sql.contains(&format!("o.[{}]", field.name)), present, "{}", field.name);
                assert_eq!(sql.contains(&unavailable(field)), !present, "{}", field.name);
            }
        }
        assert!(!batch.contains("o.*"));
        assert!(!batch.contains("actual_state_additional_info"), "the documented unused field has no setting meaning");
        assert_eq!(batch.matches("EXEC /* culprit */ sys.sp_executesql").count(), 1);
        assert!(
            !batch.contains("BEGIN CATCH"),
            "native errors stay source failures without retries or fallback defaults"
        );
    }
}
