use artha_common::AuthFailureEvent;
use chrono::Utc;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

pub struct AuthWatcher {
    active: Arc<AtomicBool>,
    rx: mpsc::Receiver<AuthFailureEvent>,
}

impl AuthWatcher {
    pub fn try_start() -> Self {
        let (tx, rx) = mpsc::channel(256);
        let active = Arc::new(AtomicBool::new(false));
        let active_flag = Arc::clone(&active);

        let spawned = Command::new("journalctl")
            .args(["-f", "-n", "0", "-o", "short-iso", "--no-pager"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn();

        if let Ok(mut child) = spawned {
            if let Some(stdout) = child.stdout.take() {
                active_flag.store(true, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if let Some(ev) = parse_auth_failure_line(&line) {
                            if tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                    }
                    active_flag.store(false, Ordering::Relaxed);
                    let _ = child.wait().await;
                });
            }
        }

        Self { active, rx }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn drain(&mut self) -> Vec<AuthFailureEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            events.push(ev);
        }
        events
    }
}

pub fn parse_auth_failure_line(line: &str) -> Option<AuthFailureEvent> {
    let lower = line.to_ascii_lowercase();
    let is_failure = lower.contains("failed password")
        || lower.contains("invalid user")
        || lower.contains("authentication failure");
    if !is_failure {
        return None;
    }

    let service = if lower.contains("sshd") {
        "sshd"
    } else if lower.contains("sudo") {
        "sudo"
    } else if lower.contains("login") {
        "login"
    } else {
        "pam"
    }
    .to_string();

    let source_ip = extract_value_after(line, "from ")
        .or_else(|| extract_kv(line, "rhost="))
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok());

    let username = extract_value_after(line, "for invalid user ")
        .or_else(|| extract_value_after(line, "Invalid user "))
        .or_else(|| extract_value_after(line, "for "))
        .or_else(|| extract_kv(line, "user="))
        .filter(|u| !u.is_empty() && u != "invalid");

    let raw_line = if line.len() > 300 {
        line[..300].to_string()
    } else {
        line.to_string()
    };

    Some(AuthFailureEvent {
        source_ip,
        username,
        service,
        raw_line,
        timestamp: Utc::now(),
    })
}

fn extract_value_after(line: &str, marker: &str) -> Option<String> {
    let idx = line.find(marker)?;
    let rest = &line[idx + marker.len()..];
    let token = rest
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .next()?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn extract_kv(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let token = rest
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .next()?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ssh_failed_password() {
        let line = "2026-12-30T15:00:01-0300 workstation sshd[1234]: Failed password for invalid user admin from 198.51.100.42 port 55211 ssh2";
        let ev = parse_auth_failure_line(line).expect("should match");
        assert_eq!(ev.service, "sshd");
        assert_eq!(ev.source_ip.as_deref(), Some("198.51.100.42"));
        assert_eq!(ev.username.as_deref(), Some("admin"));
    }

    #[test]
    fn test_parse_pam_auth_failure() {
        let line = "2026-12-30T15:00:01-0300 workstation sudo[4321]: pam_unix(sudo:auth): authentication failure; logname=alice uid=1000 rhost= user=alice";
        let ev = parse_auth_failure_line(line).expect("should match");
        assert_eq!(ev.service, "sudo");
        assert_eq!(ev.source_ip, None);
        assert_eq!(ev.username.as_deref(), Some("alice"));
    }

    #[test]
    fn test_ignore_unrelated_journal_line() {
        let line = "2026-12-30T15:00:01-0300 workstation dockerd[1372]: level=info msg=\"restarting container\"";
        assert!(parse_auth_failure_line(line).is_none());
    }
}
