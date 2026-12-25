use crate::telemetry::MssqlAnswer;
use culprit_model::i18n::Message;

impl MssqlAnswer {
    pub(crate) fn append_history(&self, reasons: &mut Vec<Message>) {
        match self {
            MssqlAnswer::TemporaryResources(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::QueryCompilation(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::RecentCompilations(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::LogRate(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::RelationalInputs(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::OutputGrantRetention(_) => reasons.push(culprit_mssql::incident_history::output_retention()),
            MssqlAnswer::StatementDefinitions(_) => {}
            MssqlAnswer::WorkerStarvation(value) => reasons.extend(value.incident_history_words()),
            MssqlAnswer::CurrentExecutionProfile(value) => reasons.extend(value.incident_history_words()),
        }
    }
}

#[cfg(test)]
mod temporary_resources {
    mod tests;
}
