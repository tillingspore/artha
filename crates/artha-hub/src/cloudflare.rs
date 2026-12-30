use anyhow::{ensure, Context, Result};
use axum::http::HeaderMap;
use std::net::IpAddr;

pub struct CloudflarePolicy {
    pub enabled: bool,
    pub bypass_localhost: bool,
    pub trusted_proxies: Vec<(IpAddr, u8)>,
    pub access_email_domain: Option<String>,
}

impl Default for CloudflarePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            bypass_localhost: false,
            trusted_proxies: vec![
                (IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 32),
                (IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 128),
            ],
            access_email_domain: None,
        }
    }
}

pub fn parse_proxy(value: &str) -> Result<(IpAddr, u8)> {
    let (address, prefix) = value
        .split_once('/')
        .with_context(|| format!("Proxy inválido (esperado IP/prefixo): {value}"))?;
    let ip: IpAddr = address
        .parse()
        .with_context(|| format!("IP de proxy inválido: {value}"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("Prefixo de proxy inválido: {value}"))?;
    ensure!(
        prefix <= if ip.is_ipv4() { 32 } else { 128 },
        "Prefixo de proxy inválido: {value}"
    );
    Ok((ip, prefix))
}

fn contains(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            (u32::from(a) ^ u32::from(b)).leading_zeros() >= u32::from(prefix)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            (u128::from(a) ^ u128::from(b)).leading_zeros() >= u32::from(prefix)
        }
        _ => false,
    }
}

impl CloudflarePolicy {
    pub fn evaluate(
        &self,
        peer_ip: Option<IpAddr>,
        headers: &HeaderMap,
        is_dashboard_route: bool,
    ) -> Result<Option<String>, &'static str> {
        if !self.enabled {
            return Ok(None);
        }
        let peer_ip = peer_ip.map(|ip| ip.to_canonical());
        if self.bypass_localhost
            && peer_ip.is_some_and(|ip| ip.is_loopback())
            && !headers.contains_key("cf-connecting-ip")
        {
            return Ok(None);
        }
        if !peer_ip.is_some_and(|ip| {
            self.trusted_proxies
                .iter()
                .any(|&(network, prefix)| contains(network, prefix, ip))
        }) {
            return Err("acesso direto bloqueado: somente Cloudflare");
        }
        let header = |name| {
            let all = headers.get_all(name);
            let mut values = all.iter();
            let value = values.next()?.to_str().ok()?.trim();
            (!value.is_empty() && values.next().is_none()).then_some(value)
        };
        let ip: IpAddr = header("cf-connecting-ip")
            .and_then(|value| value.parse().ok())
            .ok_or("CF-Connecting-IP inválido ou ausente")?;
        header("cf-ray").ok_or("CF-Ray inválido ou ausente")?;

        if let Some(domain) = self
            .access_email_domain
            .as_deref()
            .filter(|_| is_dashboard_route)
        {
            let allowed = header("cf-access-authenticated-user-email")
                .and_then(|email| email.split_once('@'))
                .is_some_and(|(user, host)| !user.is_empty() && host.eq_ignore_ascii_case(domain));
            if !allowed {
                return Err("domínio de e-mail do Cloudflare Access não autorizado");
            }
        }
        Ok(Some(ip.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_and_loopback_bypass() {
        let headers = HeaderMap::new();
        let loopback = Some("::1".parse().unwrap());
        let mut policy = CloudflarePolicy::default();
        assert_eq!(policy.evaluate(None, &headers, true), Ok(None));
        policy.enabled = true;
        policy.bypass_localhost = true;
        assert_eq!(policy.evaluate(loopback, &headers, true), Ok(None));
        assert!(policy.evaluate(None, &headers, false).is_err());
    }

    #[test]
    fn requires_trusted_peer_and_valid_cloudflare_headers() {
        let mut policy = CloudflarePolicy {
            enabled: true,
            ..Default::default()
        };
        policy
            .trusted_proxies
            .push(parse_proxy("10.0.0.0/24").unwrap());
        let mut headers = HeaderMap::new();
        let peer = Some("10.0.0.20".parse().unwrap());
        assert!(policy.evaluate(peer, &headers, false).is_err());
        headers.insert("cf-connecting-ip", "198.51.100.5".parse().unwrap());
        assert!(policy.evaluate(peer, &headers, false).is_err());
        headers.insert("cf-ray", "abc".parse().unwrap());
        assert_eq!(
            policy.evaluate(peer, &headers, false),
            Ok(Some("198.51.100.5".into()))
        );
        let outside = Some("10.0.1.20".parse().unwrap());
        assert_eq!(
            policy.evaluate(outside, &headers, false),
            Err("acesso direto bloqueado: somente Cloudflare")
        );
        headers.insert("cf-connecting-ip", "invalid".parse().unwrap());
        assert!(policy.evaluate(peer, &headers, false).is_err());
    }

    #[test]
    fn access_email_domain_applies_to_dashboard() {
        let policy = CloudflarePolicy {
            enabled: true,
            access_email_domain: Some("example.test".into()),
            ..Default::default()
        };
        let peer = Some("127.0.0.1".parse().unwrap());
        let mut headers = HeaderMap::new();
        headers.insert("cf-ray", "abc".parse().unwrap());
        headers.insert("cf-connecting-ip", "203.0.113.2".parse().unwrap());
        assert!(policy.evaluate(peer, &headers, false).is_ok());
        assert!(policy.evaluate(peer, &headers, true).is_err());
        headers.insert(
            "cf-access-authenticated-user-email",
            "a@EXAMPLE.test".parse().unwrap(),
        );
        assert!(policy.evaluate(peer, &headers, true).is_ok());
        headers.insert(
            "cf-access-authenticated-user-email",
            "a@badexample.test".parse().unwrap(),
        );
        assert!(policy.evaluate(peer, &headers, true).is_err());
    }
}
