use super::MssqlAnswer;
use culprit_model::i18n::Message;
mod relational_inputs;
impl MssqlAnswer {
    pub(crate) fn append_history(&self, reasons: &mut Vec<Message>) {
        match self {
            MssqlAnswer::TemporaryResources(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::QueryCompilation(value) => reasons.extend(value.incident_history_words()),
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

#[cfg(test)]
mod temporary_resources {
    mod tests;
}
