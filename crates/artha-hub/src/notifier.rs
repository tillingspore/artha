use artha_common::{AlertSeverity, SecurityAlert};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::process::Command;

pub struct DesktopNotifier {
    enabled: bool,
    sent: Mutex<HashMap<String, Instant>>,
}
impl DesktopNotifier {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            sent: Mutex::new(HashMap::new()),
        }
    }
    pub(crate) fn should_notify(&self, alert: &SecurityAlert) -> bool {
        if !self.enabled
            || !matches!(
                alert.severity,
                AlertSeverity::High | AlertSeverity::Critical
            )
        {
            return false;
        }
        let now = Instant::now();
        let mut sent = self.sent.lock().unwrap_or_else(|e| e.into_inner());
        if sent
            .get(&alert.id)
            .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60))
        {
            return false;
        }
        sent.insert(alert.id.clone(), now);
        true
    }
    pub fn notify(&self, alert: &SecurityAlert) {
        if !self.should_notify(alert) {
            return;
        }
        let title = alert.title.clone();
        let body = alert.description.clone();
        let urgency = if alert.severity == AlertSeverity::Critical {
            "critical"
        } else {
            "normal"
        };
        tokio::spawn(async move {
            let _ = Command::new("notify-send")
                .args(["-a", "Artha", "-u", urgency, &title, &body])
                .status()
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use artha_common::AlertKind;
    use chrono::Utc;
    use serde_json::json;

    fn alert(id: &str, severity: AlertSeverity) -> SecurityAlert {
        let now = Utc::now();
        SecurityAlert {
            id: id.into(),
            device_id: "dev-1".into(),
            device_name: "pc".into(),
            kind: AlertKind::PortScan,
            severity,
            title: "t".into(),
            description: "d".into(),
            source_ip: None,
            source_rdns: None,
            process_name: None,
            evidence: json!({}),
            event_count: 1,
            first_seen: now,
            last_seen: now,
            acknowledged: false,
        }
    }

    #[test]
    fn should_notify_respects_enabled_severity_cooldown_and_id() {
        let disabled = DesktopNotifier::new(false);
        assert!(!disabled.should_notify(&alert("a", AlertSeverity::Critical)));

        let notifier = DesktopNotifier::new(true);
        assert!(!notifier.should_notify(&alert("low", AlertSeverity::Low)));
        assert!(!notifier.should_notify(&alert("med", AlertSeverity::Medium)));
        assert!(notifier.should_notify(&alert("high", AlertSeverity::High)));
        assert!(!notifier.should_notify(&alert("high", AlertSeverity::High)));
        assert!(notifier.should_notify(&alert("crit", AlertSeverity::Critical)));
        assert!(!notifier.should_notify(&alert("crit", AlertSeverity::Critical)));
        assert!(notifier.should_notify(&alert("other-high", AlertSeverity::High)));
    }
}
