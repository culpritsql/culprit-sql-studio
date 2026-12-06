use super::MssqlAnswer;
mod compilation;
mod relational_inputs;
mod temporary_resources;

impl MssqlAnswer {
    pub(crate) fn append_history(&self, reasons: &mut Vec<String>) {
        match self {
            MssqlAnswer::TemporaryResources(value) => reasons.extend(temporary_resources::explain(value)),
            MssqlAnswer::QueryCompilation(value) => compilation::append(value, reasons),
            MssqlAnswer::RelationalInputs(value) => relational_inputs::append(value, reasons),
            MssqlAnswer::OutputGrantRetention(_) => reasons.push(culprit_mssql::incident_history::output_retention()),
            MssqlAnswer::WorkerStarvation(value) => {
                reasons.push(crate::analysis::views::worker_starvation::summary(value));
                reasons.extend(crate::analysis::views::worker_starvation::limitations(&value.evidence));
            }
            MssqlAnswer::CurrentExecutionProfile(value) => {
                reasons.push(crate::analysis::views::current_execution_profile::summary(value));
                reasons.extend(crate::analysis::views::current_execution_profile::limitations(value));
            }
        }
    }
}
