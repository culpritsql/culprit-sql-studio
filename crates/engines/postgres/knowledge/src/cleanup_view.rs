//! Words for a selected cleanup retainer. Identity and source receipts stay with the caller.
use culprit_model::{Metric, format, key, resources::CleanupHolder, t};

pub struct RetentionReading<'a> {
    pub holder: CleanupHolder,
    pub name: &'a str,
    pub observed_at: &'a str,
    pub age_seconds: Option<f64>,
    pub current_query: Option<bool>,
    pub session_unresolved: bool,
    pub horizons: &'a mut dyn Iterator<Item = (&'a str, &'a str, Option<&'a str>)>,
}

pub struct CleanupWords {
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
}

pub fn explain(row: RetentionReading<'_>) -> CleanupWords {
    let detail = match row.holder {
        CleanupHolder::Session => t!("view.cleanup.retainer.session"),
        CleanupHolder::ReplicationSlot => t!("view.cleanup.retainer.slot"),
        CleanupHolder::PreparedTransaction => {
            t!("view.cleanup.retainer.prepared")
        }
    };
    let mut explanation = vec![detail];
    if let Some(current) = row.current_query {
        explanation.push(match current {
            true => t!("view.cleanup.retainer.current_context"),
            false => t!("view.cleanup.retainer.previous_context"),
        });
    } else if row.session_unresolved {
        explanation.push(t!("view.cleanup.retainer.unresolved_session"));
    }
    let mut metrics = vec![Metric::said_text(key!("view.cleanup.metric.observed"), row.observed_at)];
    if let Some(age) = row.age_seconds {
        metrics.push(Metric::said_text(
            key!("view.cleanup.metric.age"),
            t!("common.duration.s", n = format::digits(age.to_string())),
        ));
    }
    for (name, value, distance) in row.horizons {
        metrics.push(
            Metric::text(t!("view.cleanup.metric.horizon", name = name), value)
                .keyed(&format!("native-horizon:{}", name)),
        );
        if let Some(distance) = distance {
            metrics.push(
                Metric::text(t!("view.cleanup.metric.distance", name = name), format::digits(distance.to_owned()))
                    .keyed(&format!("native-distance:{}", name)),
            );
        }
    }
    CleanupWords {
        title: t!("view.cleanup.retainer.title", name = row.name),
        explanation: explanation.join(" "),
        metrics,
        investigation: t!("view.cleanup.retainer.investigate"),
        verify: t!("view.cleanup.retainer.verify"),
    }
}

pub fn boundary_complete(
    metadata_complete: bool,
    source_complete: bool,
    canonical_complete: bool,
    distances_known: bool,
    qualified: bool,
) -> bool {
    metadata_complete && source_complete && canonical_complete && distances_known && qualified
}
