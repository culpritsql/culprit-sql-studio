//! Every read of a Query Store interval publishes all of its counters again. These functions count one read per
//! interval, by the rule of `original_projection::window::revisions`, and say what they left out.
use super::{split, string};
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::{
    query_helpers::{QueryExample, QueryHelperBinding, render_friendly_query},
    semantics::EligibilityScope,
};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;

const PARAMETERS: &str = "resource:string,window_from:datetime,window_until:datetime,asof:datetime";
const ARGS: &str = "resource,window_from,window_until,asof";

pub(super) fn commands(catalog: &SchemaCatalog, binding: &QueryHelperBinding) -> Result<Vec<String>> {
    let n = &binding.policy.name;
    let contract = string(&binding.contract_id)?;
    let rows = |stream, function: &str| -> Result<String> {
        let command = eligibility::eligible_among(
            catalog.get(stream)?,
            &format!("{n}{function}(Ranges:(RangeId:string),since:datetime,asof:datetime)"),
            &format!("{n}ChosenReads(Ranges,asof)"),
            &format!(
                "ContractId == {contract} and CollectedUntil >= since and CollectedUntil <= asof and RangeId in ((Ranges | project RangeId))"
            ),
        );
        Ok(command.trim_end().into())
    };
    let text = render_friendly_query(
        include_str!("../kql/query_store.kql"),
        &[
            ("$RUNTIME_ROWS", rows(TelemetryStream::QueryRuntime, "QueryStoreRuntimeRows")?),
            ("$WAIT_ROWS", rows(TelemetryStream::QueryWaits, "QueryStoreWaitRows")?),
            ("$N", n.clone()),
            ("$CONTRACT", contract.clone()),
            ("$STORE", string(&binding.recovery_store_id)?),
            ("$FROM", format!("datetime({})", binding.policy.history_from)),
            ("$PARAMETERS", PARAMETERS.into()),
            ("$ARGS", ARGS.into()),
        ],
    )?;
    Ok(split(&text).collect())
}

/// A total says nothing without the intervals that it leaves out, so the example prints both.
pub(super) fn executions(name: &str) -> QueryExample {
    QueryExample {
        name: "query-store-executions",
        query: format!(
            "declare query_parameters(resource:string,window_from:datetime,window_until:datetime);
let Total=toscalar({name}QueryStoreRuntimeDuring(resource,window_from,window_until) | summarize sum(Executions));
{name}QueryStoreIntervalsDuring(resource,window_from,window_until)
| summarize IntervalsCounted=countif(RuntimeIncluded),
    RowsMissing=countif(State == \"rows-missing\" and not(RuntimeIncluded)),
    Ambiguous=countif(State == \"ambiguous\"),
    NotPublished=countif(State == \"not-published\"),
    DatabaseNotIdentified=countif(State == \"database-not-identified\")
| project Executions=iff(IntervalsCounted == 0,decimal(null),Total),IntervalsCounted,RowsMissing,Ambiguous,NotPublished,DatabaseNotIdentified"
        ),
    }
}

/// The same functions as one read-only query that needs only the tables, to try them before anything is installed.
pub(super) fn standalone(catalog: &SchemaCatalog, name: &str, commands: &[String]) -> Result<Vec<QueryExample>> {
    let base = eligibility::published(catalog, EligibilityScope::Resource);
    let functions =
        commands.iter().chain([&base]).map(|command| Function::parse(command)).collect::<Result<Vec<_>>>()?;
    [
        ("answer-standalone", "Answers"),
        ("query-store-interval-standalone", "QueryStoreIntervalsDuring"),
        ("query-store-runtime-standalone", "QueryStoreRuntimeDuring"),
        ("query-store-wait-standalone", "QueryStoreWaitsDuring"),
    ]
    .into_iter()
    .map(|(label, function)| {
        let function = format!("{name}{function}");
        let mut declared = Vec::new();
        declare(&functions, &function, &mut declared)?;
        let bodies = declared.iter().map(|function| function.inline()).collect::<String>();
        let query = format!(
            "declare query_parameters(resource:string,window_from:datetime,window_until:datetime);\n{bodies}{function}(resource,window_from,window_until)"
        );
        Ok(QueryExample { name: label, query })
    })
    .collect()
}

pub(super) struct Function<'a> {
    name: &'a str,
    signature: &'a str,
    body: &'a str,
}

impl<'a> Function<'a> {
    pub(super) fn parse(command: &'a str) -> Result<Self> {
        let parts = || {
            let (_, declaration) = command.split_once(" function ")?;
            let (head, body) = declaration.trim_end().strip_suffix('}')?.split_once('{')?;
            let (name, _) = head.split_once('(')?;
            Some(Self { name, signature: head[name.len()..].trim_end(), body: body.trim() })
        };
        parts().ok_or_else(|| DeliveryProblem::InvalidContract.error())
    }
    fn calls(&self, name: &str) -> bool {
        self.body.match_indices(name).any(|(at, _)| {
            let continues = |text: char| text.is_ascii_alphanumeric() || text == '_';
            !self.body[..at].ends_with(continues) && self.body[at + name.len()..].starts_with('(')
        })
    }
    pub(super) fn inline(&self) -> String {
        format!("let {}={} {{\n{}\n}};\n", self.name, self.signature, self.body)
    }
}

/// Kusto reads top to bottom, so every function follows the ones that it calls.
fn declare<'a, 'b>(functions: &'b [Function<'a>], name: &str, declared: &mut Vec<&'b Function<'a>>) -> Result<()> {
    if declared.iter().any(|function| function.name == name) {
        return Ok(());
    }
    let function = functions
        .iter()
        .find(|function| function.name == name)
        .ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
    for called in functions.iter().filter(|other| other.name != name && function.calls(other.name)) {
        declare(functions, called.name, declared)?;
    }
    declared.push(function);
    Ok(())
}
