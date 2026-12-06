//! SQL Server Showplan `StatisticsInfo` references kept in raw plan XML.
use culprit_model::plan::PortablePlan;

/// A statistic a plan was compiled with, as SQL Server's plan XML names it (`StatisticsInfo`): unquoted names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStatistic {
    pub schema: String,
    pub table: String,
    pub name: String,
}

/// The statistics `plan` was compiled with ([`PlanStatistic`]): none for a plan without raw XML, or another engine's.
pub fn plan_statistics(plan: &PortablePlan) -> Vec<PlanStatistic> {
    plan_statistics_from_raw(plan.raw.as_deref())
}

pub fn plan_statistics_from_raw(raw: Option<&str>) -> Vec<PlanStatistic> {
    let Some(raw) = raw else { return Vec::new() };
    let attr = |tag: &str, key: &str| -> Option<String> {
        let at = tag.find(&format!(" {key}=\""))? + key.len() + 3;
        Some(tag[at..].split('"').next()?.trim_matches(['[', ']']).to_string())
    };
    raw.split("<StatisticsInfo ")
        .skip(1)
        .filter_map(|rest| {
            let tag = format!(" {}", rest.split('>').next()?);
            Some(PlanStatistic {
                schema: attr(&tag, "Schema")?,
                table: attr(&tag, "Table")?,
                name: attr(&tag, "Statistics")?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_statistics_extracts_unquoted_schema_table_and_name_from_showplan_xml() {
        assert!(plan_statistics_from_raw(None).is_empty());

        let xml = r#"<ShowPlanXML><OptimizerStatsUsage><StatisticsInfo Database="[app]" Schema="[dbo]" Table="[orders]" Statistics="[_WA_Sys_00000001]" /><StatisticsInfo Schema="sales" Table="items" Statistics="IX_items_sku" /></OptimizerStatsUsage></ShowPlanXML>"#;
        assert_eq!(
            plan_statistics_from_raw(Some(xml)),
            vec![
                PlanStatistic { schema: "dbo".into(), table: "orders".into(), name: "_WA_Sys_00000001".into() },
                PlanStatistic { schema: "sales".into(), table: "items".into(), name: "IX_items_sku".into() },
            ]
        );
    }
}
