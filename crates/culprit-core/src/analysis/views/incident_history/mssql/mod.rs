use super::MssqlAnswer;
use culprit_model::i18n::Message;
use culprit_mssql::request_work::workers::report as workers;

mod relational_inputs;
impl MssqlAnswer {
    pub(crate) fn append_history(&self, reasons: &mut Vec<Message>) {
        match self {
            MssqlAnswer::TemporaryResources(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::QueryCompilation(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::RelationalInputs(value) => relational_inputs::append(value, reasons),
            MssqlAnswer::OutputGrantRetention(_) => reasons.push(culprit_mssql::incident_history::output_retention()),
            MssqlAnswer::WorkerStarvation(value) => {
                reasons.push(workers::summary(&value.evidence));
                reasons.extend(workers::limitations(&value.evidence, crate::telemetry::MAX_PRESENTED_WORKER_ACTORS));
            }
            MssqlAnswer::CurrentExecutionProfile(value) => {
                reasons.extend(value.evidence.incident_history_words(value.profiles, value.source_state));
            }
        }
    }
}

#[cfg(test)]
mod temporary_resources {
    mod tests;
}
