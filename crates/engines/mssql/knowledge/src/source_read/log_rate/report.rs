//! The words of a log rate answer: what allowed the least, against the configured rate, and what to do about it.
use super::{LogRateAnswer, LogRateLimit};
use crate::resources::hyperscale_log_components::{HyperscaleLogComponent, role};
use crate::source_read::unknown_role;
use culprit_model::{
    Counter,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;

const SECONDARY_COMPUTE: u8 = 4;
const GEO_SECONDARY: u8 = 10;

fn size(value: Counter) -> MessageValue {
    MessageValue::Bytes(value.get() as f64)
}

/// A component slows the writes down only when it allows less than the database may write.
fn is_below_configured(component: &HyperscaleLogComponent) -> Option<bool> {
    component.configured_max_log_rate_bps.map(|configured| component.current_max_log_rate_bps < configured)
}

impl LogRateLimit {
    fn mechanism(&self) -> Vec<Message> {
        let Self::Component { component, others, .. } = self else {
            return vec![message!("view.hyperscale_log_components.answer.not_reported")];
        };
        let (name, current) = (role(component.role), size(component.current_max_log_rate_bps));
        let mut words = vec![match component.configured_max_log_rate_bps {
            None => message!("view.hyperscale_log_components.answer.unknown", component = name, current = current),
            Some(configured) if is_below_configured(component) == Some(true) => message!(
                "view.hyperscale_log_components.answer.component",
                component = name,
                current = current,
                configured = size(configured)
            ),
            Some(configured) => {
                return vec![message!(
                    "view.hyperscale_log_components.answer.configured",
                    configured = size(configured)
                )];
            }
        }];
        if let Some(file) = &component.file_id {
            words.push(message!("view.hyperscale_log_components.answer.file", file = file.as_str()));
        } else if let Some(replica) = &component.replica_id {
            words.push(message!("view.hyperscale_log_components.answer.replica", replica = replica.as_str()));
        }
        if component.catchup_distance_bytes.get() > 0 {
            words.push(message!(
                "view.hyperscale_log_components.answer.behind",
                distance = size(component.catchup_distance_bytes),
                rate = size(component.catchup_rate_bps)
            ));
        }
        if *others > 0 {
            words.push(message!("view.hyperscale_log_components.answer.others", n = *others));
        }
        words
    }

    fn action(&self) -> Message {
        let Self::Component { component, .. } = self else {
            return message!("view.hyperscale_log_components.action.ask_again");
        };
        if is_below_configured(component) == Some(false) {
            return message!("view.hyperscale_log_components.action.configured");
        }
        match component.role {
            SECONDARY_COMPUTE | GEO_SECONDARY => message!("view.hyperscale_log_components.action.secondary"),
            _ => message!("view.hyperscale_log_components.action.component"),
        }
    }
}

impl LogRateAnswer {
    fn limitations(&self) -> impl Iterator<Item = Message> {
        [
            message!(
                "view.hyperscale_log_components.answer.read_at",
                at = MessageValue::Timestamp(self.result_context.observed_from.clone())
            ),
            message!("view.hyperscale_log_components.limit.cause"),
        ]
        .into_iter()
        .chain(unknown_role(&self.basis_context, &self.result_context))
    }

    pub fn retained_explanation(&self) -> IncidentExplanation {
        let mut incident = IncidentExplanation::from_messages(
            DerivedClaimKind::Observed,
            Message::paragraph(self.limit.mechanism()),
            self.limit.action(),
            message!("view.hyperscale_log_components.action.verify"),
        );
        incident.limitations.extend(self.limitations());
        incident
    }

    pub fn incident_history_words(&self) -> impl Iterator<Item = Message> {
        self.limit.mechanism().into_iter().chain(self.limitations())
    }
}
