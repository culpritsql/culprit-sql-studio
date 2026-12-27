//! Decode bounded native columns directly. A missing required column and a native NULL are distinct.

use std::str::FromStr;

use super::*;

struct Columns<F>(F);

impl<'a, F: Fn(&str) -> Option<Option<&'a str>>> Columns<F> {
    fn value(&self, name: &str) -> Result<Option<&'a str>> {
        (self.0)(name).ok_or_else(invalid)
    }

    fn exact<T>(&self, name: &str, parse: impl FnOnce(&'a str) -> Result<T>) -> Result<Option<T>> {
        self.value(name)?.map(parse).transpose()
    }

    fn text(&self, name: &str) -> Result<String> {
        self.value(name)?.filter(|value| !value.is_empty()).map(str::to_owned).ok_or_else(invalid)
    }

    fn number<T: FromStr>(&self, name: &str) -> Result<Option<T>> {
        self.exact(name, |value| value.parse().map_err(|_| invalid()))
    }

    fn required<T: FromStr>(&self, name: &str) -> Result<T> {
        self.number(name)?.ok_or_else(invalid)
    }

    fn finite(&self, name: &str) -> Result<Option<f64>> {
        self.number::<f64>(name)?.map(|value| value.is_finite().then_some(value).ok_or_else(invalid)).transpose()
    }

    fn real(&self, name: &str) -> Result<Option<f64>> {
        self.finite(name)?.map(|value| (value >= 0.0).then_some(value).ok_or_else(invalid)).transpose()
    }

    fn at(&self, name: &str) -> Result<Option<UtcInstant>> {
        self.exact(name, UtcInstant::parse)
    }

    fn counter(&self, name: &str) -> Result<Option<Counter>> {
        self.exact(name, Counter::parse)
    }
}

impl crate::DocdbRead {
    /// The provider supplies the exact alias lookup on a row from this read's SQL projection.
    pub fn decode<'a>(self, column: impl Fn(&str) -> Option<Option<&'a str>>) -> Result<crate::YugabyteRow> {
        use crate::YugabyteRow;
        let row = Columns(column);
        Ok(match self {
            Self::CounterEpochs => YugabyteRow::CounterEpochs(CounterEpoch {
                node: row.exact("node", NodeId::parse)?.ok_or_else(invalid)?,
                reset: row.at("reset")?,
            }),
            Self::IndexUsage => YugabyteRow::IndexUsage(IndexUsage {
                schemaname: row.text("schemaname")?,
                relname: row.text("relname")?,
                indexrelname: row.text("indexrelname")?,
                reads: row.counter("reads")?,
                nodes: row.required("nodes")?,
            }),
            Self::PlanHistory => YugabyteRow::PlanHistory(PlanHistoryRow {
                query: row.required("query")?,
                id: row.required("id")?,
                calls: row.counter("calls")?.filter(|calls| calls.get() > 0).ok_or_else(invalid)?,
                total_ms: row.finite("total_ms")?.filter(|value| *value >= 0.0),
                mean_ms: row.finite("mean_ms")?.filter(|value| *value >= 0.0),
                max_ms: row.finite("max_ms")?.filter(|value| *value >= 0.0),
                first: row.at("first")?,
                last: row.at("last")?,
            }),
            Self::ActivityHistory => YugabyteRow::ActivityHistory(ActivityRow {
                at: row.at("at")?.ok_or_else(invalid)?,
                query: row.number("query")?,
                node: row.exact("node", NodeId::parse)?.ok_or_else(invalid)?,
                component: row.text("component")?,
                kind: row.value("kind")?.map(str::to_owned),
                event: row.text("event")?,
                weight: row.real("weight")?.filter(|weight| *weight > 0.0).ok_or_else(invalid)?,
                root_request: (row.0)("root_request").flatten().map(str::to_owned),
                origin_node: (row.0)("origin_node").flatten().map(NodeId::parse).transpose()?,
                process: (row.0)("process").flatten().map(|pid| pid.parse().map_err(|_| invalid())).transpose()?,
            }),
            Self::Terminations => YugabyteRow::Terminations(TerminationRow {
                query: row.number("query")?,
                node: row.exact("node", NodeId::parse)?.ok_or_else(invalid)?,
                started: row.at("started")?,
                ended: row.at("ended")?.ok_or_else(invalid)?,
                reason: match row.value("reason")? {
                    Some("sigkill") => TerminationReason::Sigkill,
                    Some("sigsegv") => TerminationReason::Sigsegv,
                    Some("temp-file-limit") => TerminationReason::TempFileLimit,
                    Some("other") => TerminationReason::Other,
                    _ => return Err(invalid()),
                },
            }),
            Self::NodeResources => YugabyteRow::NodeResources(node_resources(&row)?),
        })
    }
}

fn node_resources<'a>(row: &Columns<impl Fn(&str) -> Option<Option<&'a str>>>) -> Result<NodeResourceRow> {
    let uuid = row.exact("uuid", NodeId::parse)?.ok_or_else(invalid)?;
    let status = row.text("status")?;
    if status != "OK" {
        return Ok(NodeResourceRow {
            uuid,
            status,
            cpu_user: None,
            cpu_system: None,
            total: None,
            available: None,
            free: None,
            tracked: None,
            hard_limit: None,
            soft_limit: None,
        });
    }
    let cpu_user = row.real("cpu_user")?;
    let cpu_system = row.real("cpu_system")?;
    if cpu_user.unwrap_or(0.0) + cpu_system.unwrap_or(0.0) > 1.000001
        || [cpu_user, cpu_system].into_iter().flatten().any(|fraction| fraction > 1.0)
    {
        return Err(invalid());
    }
    let total = row.counter("total")?.filter(|total| total.get() > 0);
    let available = row.counter("available")?;
    let free = row.counter("free")?;
    if [available, free].into_iter().flatten().any(|value| total.is_some_and(|total| value > total)) {
        return Err(invalid());
    }
    Ok(NodeResourceRow {
        uuid,
        status,
        cpu_user,
        cpu_system,
        total,
        available,
        free,
        tracked: row.counter("tracked")?,
        hard_limit: row.value("hard_limit")?.map(str::to_owned),
        soft_limit: row.value("soft_limit")?.map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use crate::{DocdbRead, YugabyteRow};
    use culprit_model::Counter;

    #[test]
    fn exact_index_count_parses_without_a_json_or_float_intermediate() {
        let read = DocdbRead::IndexUsage;
        let decoded = read
            .decode(|column| match column {
                "schemaname" => Some(Some("public")),
                "relname" => Some(Some("orders")),
                "indexrelname" => Some(Some("orders_key")),
                "reads" => Some(Some("9007199254740993")),
                "nodes" => Some(Some("2")),
                _ => None,
            })
            .unwrap();
        let YugabyteRow::IndexUsage(row) = decoded else { panic!("index row expected") };
        assert_eq!(row.reads, Some(Counter::new(9_007_199_254_740_993)));
        assert!(read.decode(|_| None).is_err());
    }

    #[test]
    fn history_uses_the_plan_id_and_distinguishes_null_from_zero() {
        let decoded = DocdbRead::PlanHistory
            .decode(|column| match column {
                "query" => Some(Some("8")),
                "id" => Some(Some("13")),
                "calls" => Some(Some("3")),
                "total_ms" => Some(Some("0")),
                "mean_ms" | "max_ms" | "first" | "last" => Some(None),
                _ => None,
            })
            .unwrap();
        let YugabyteRow::PlanHistory(row) = decoded else { panic!("plan history row expected") };
        assert_eq!(row.id, 13);
        assert_eq!(row.total_ms, Some(0.0));
        assert_eq!(row.mean_ms, None);
    }
}
