//! The queue and historical policy checks share one validated Query Store population.
//! Native observations are independent of workload admission and execution counters.
use std::collections::HashMap;

use culprit_check_kit::Scan;
use culprit_model::{
    CheckPlans, DatabaseIdentity, NativeQueryIdentity, SectionProvenance, SourceState, workload::QueryStat,
};

use super::{
    compilation_policy::{CompilationPolicyDiagnosis, RecordedRecompilation},
    compilation_queue::{CompilationQueueDiagnosis, RecentCompiler},
};
use crate::query_store::compilation::{
    capture::{CompilationSample, CompilationSnapshot},
    report::bind_cases,
    view::coverage,
};

/// Ambiguous incarnations remain ambiguous even when only one copy would pass
/// the plan owner's monitoring rule. Display IDs never participate in the join.
fn unique_positions(queries: &[QueryStat]) -> HashMap<&NativeQueryIdentity, Option<usize>> {
    let mut positions = HashMap::new();
    for (position, query) in queries.iter().enumerate() {
        if let Some(identity) = query.native_identity.as_ref() {
            positions.entry(identity).and_modify(|slot| *slot = None).or_insert(Some(position));
        }
    }
    positions
}

pub fn bind<'a, Row: CompilationSample>(
    origin: SectionProvenance,
    read: Option<&'a CompilationSnapshot<Row>>,
    database: &DatabaseIdentity,
    scan: &Scan<'a>,
    plans: CheckPlans<'_>,
) -> (CompilationQueueDiagnosis<'a>, CompilationPolicyDiagnosis<'a>) {
    let captured = read.filter(|read| read.is_valid() && read.fits_database(database)).and_then(|read| {
        let source = scan.base().source_outcome(&read.source);
        let cases = bind_cases(read.observations.iter(), None, source).ok()?;
        Some((read, source, cases))
    });
    let mut candidates = Vec::new();
    let mut policies = Vec::new();
    if let Some((read, source, cases)) = captured {
        let coverage = coverage(
            cases.iter().map(|case| case.native),
            source,
            cases.iter().any(|case| !case.native.statement.is_available()),
        );
        let queries = scan.base().queries();
        let positions = read.matches_database_namespace(database).then(|| unique_positions(queries));
        // Only a native clock can qualify a recent candidate. Neither the client
        // read bounds nor an execution projection can substitute for this context.
        let observed_until = read
            .context
            .as_ref()
            .filter(|_| {
                source.is_some_and(|source| matches!(source.state, SourceState::Collected | SourceState::Partial))
            })
            .map(|context| context.observed_until.as_str());
        for case in cases {
            let position =
                positions.as_ref().and_then(|positions| positions.get(&case.native.identity).copied().flatten());
            if let (Some(until), Some(position)) = (observed_until, position)
                && scan.application_query_profile(position, plans).is_some()
                && let Some(candidate) = RecentCompiler::observed(&case, until, &queries[position].id)
            {
                candidates.push(candidate);
            }
            if let Some(policy) =
                RecordedRecompilation::observed(case, position.map(|position| &queries[position]), coverage)
            {
                policies.push(policy);
            }
        }
    }
    (CompilationQueueDiagnosis::bind(origin.clone(), candidates), CompilationPolicyDiagnosis::bind(origin, policies))
}
