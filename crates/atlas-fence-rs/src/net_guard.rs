#![forbid(unsafe_code)]
//! Fail-closed SSRF URL & IP destination validator for Atlas (`net-guard`).
//!
//! Parity with `Project-Sophos/atlas/server/web/net-guard.mjs`, plus native
//! enforcement against obfuscated IPv4 literals, IPv4-mapped IPv6, protocol-relative
//! bypasses, and host allowlists.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::json;

pub const CODE_BAD_SCHEME: &str = "net_guard_bad_scheme";
pub const CODE_CREDENTIALS: &str = "net_guard_credentials_in_url";
pub const CODE_BAD_HOST: &str = "net_guard_bad_host";
pub const CODE_FORBIDDEN_ADDRESS: &str = "net_guard_forbidden_address";
pub const CODE_HOST_NOT_ALLOWED: &str = "net_guard_host_not_allowed";

#[derive(Debug, Clone)]
pub struct NetGuardResult {
    pub ok: bool,
    pub verdict: &'static str,
    pub code: Option<&'static str>,
    pub reason: Option<String>,
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub is_ip: bool,
}

impl NetGuardResult {
    fn refuse(
        code: &'static str,
        reason: impl Into<String>,
        scheme: Option<String>,
        host: Option<String>,
        port: Option<u16>,
        is_ip: bool,
    ) -> Self {
        Self {
            ok: false,
            verdict: "REFUSE",
            code: Some(code),
            reason: Some(reason.into()),
            scheme,
            host,
            port,
            is_ip,
        }
    }

    fn allow(scheme: String, host: String, port: Option<u16>, is_ip: bool) -> Self {
        Self {
            ok: true,
            verdict: "ALLOW",
            code: None,
            reason: None,
            scheme: Some(scheme),
            host: Some(host),
            port,
            is_ip,
        }
    }

    pub fn to_json(&self) -> String {
        let port_str = match self.port {
            Some(p) => p.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"ok\":{},\"verdict\":{},\"code\":{},\"reason\":{},\"scheme\":{},\"host\":{},\"port\":{},\"is_ip\":{}}}",
            self.ok,
            json::quote(self.verdict),
            json::opt_str(self.code),
            json::opt_str(self.reason.as_deref()),
            json::opt_str(self.scheme.as_deref()),
            json::opt_str(self.host.as_deref()),
            port_str,
            self.is_ip,
        )
    }
}

/// True if an IPv4 address is in a non-public/forbidden SSRF range.
pub fn is_forbidden_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let [a, b, c, _d] = ip.octets();
    if allow_loopback && a == 127 {
        return false;
    }
    if a == 0 {
        return true; // 0.0.0.0/8 "this network"
    }
    if a == 10 {
        return true; // 10.0.0.0/8 RFC 1918 private
    }
    if a == 127 {
        return true; // 127.0.0.0/8 loopback
    }
    if a == 169 && b == 254 {
        return true; // 169.254.0.0/16 link-local / cloud metadata
    }
    if a == 100 && (64..=127).contains(&b) {
        return true; // 100.64.0.0/10 CGNAT / Tailscale
    }
    if a == 172 && (16..=31).contains(&b) {
        return true; // 172.16.0.0/12 RFC 1918 private
    }
    if a == 192 && b == 168 {
        return true; // 192.168.0.0/16 RFC 1918 private
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return true; // 192.0.0.0/24 IETF protocol assignments / 192.0.2.0/24 TEST-NET-1
    }
    if a == 198 && (b == 18 || b == 19) {
        return true; // 198.18.0.0/15 benchmarking
    }
    if a == 198 && b == 51 && c == 100 {
        return true; // 198.51.100.0/24 TEST-NET-2
    }
    if a == 203 && b == 0 && c == 113 {
        return true; // 203.0.113.0/24 TEST-NET-3
    }
    if a >= 224 {
        return true; // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255 broadcast
    }
    false
}

/// True if an IPv6 address (including IPv4-mapped / IPv4-compatible / NAT64) is forbidden.
pub fn is_forbidden_ipv6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    // IPv4-mapped ::ffff:a.b.c.d (also catches hex form ::ffff:7f00:0001)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4, allow_loopback);
    }
    if ip.is_loopback() || ip.is_unspecified() {
        return !allow_loopback;
    }
    let seg = ip.segments();
    // Deprecated IPv4-compatible ::a.b.c.d (non-zero, non-::1)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_forbidden_ipv4(v4, allow_loopback);
    }
    // Link-local fe80::/10
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Unique Local Address (ULA) fc00::/7
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Multicast ff00::/8
    if (seg[0] & 0xff00) == 0xff00 {
        return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        return true;
    }
    false
}

/// Parse a numeric IPv4 component supporting decimal, `0x` hex, and leading-`0` octal.
fn parse_ipv4_part(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        u32::from_str_radix(part, 8).ok()
    } else {
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse::<u32>().ok()
    }
}

/// Detect standard or obfuscated IPv4 literals (`127.0.0.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `127.1`).
/// Returns `Some(Ok(ip))` if valid IPv4, `Some(Err(()))` if numeric-looking but malformed, `None` if hostname.
fn try_parse_ipv4_obfuscated(host: &str) -> Option<Result<Ipv4Addr, ()>> {
    if let Ok(ip) = Ipv4Addr::from_str(host) {
        return Some(Ok(ip));
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    // Check if the final label looks numeric (WHATWG URL spec IPv4 trigger)
    let last = *parts.last()?;
    let last_looks_numeric = !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .or_else(|| last.strip_prefix("0X"))
                .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())));
    if !last_looks_numeric {
        return None;
    }

    let mut nums = Vec::with_capacity(parts.len());
    for p in &parts {
        match parse_ipv4_part(p) {
            Some(v) => nums.push(v),
            None => return Some(Err(())),
        }
    }

    match nums.len() {
        1 => Some(Ok(Ipv4Addr::from(nums[0]))),
        2 => {
            if nums[0] > 0xff || nums[1] > 0x00ff_ffff {
                return Some(Err(()));
            }
            Some(Ok(Ipv4Addr::from((nums[0] << 24) | nums[1])))
        }
        3 => {
            if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff {
                return Some(Err(()));
            }
            Some(Ok(Ipv4Addr::from((nums[0] << 24) | (nums[1] << 16) | nums[2])))
        }
        4 => {
            if nums.iter().any(|&v| v > 0xff) {
                return Some(Err(()));
            }
            Some(Ok(Ipv4Addr::new(
                nums[0] as u8,
                nums[1] as u8,
                nums[2] as u8,
                nums[3] as u8,
            )))
        }
        _ => Some(Err(())),
    }
}

fn host_matches_allowlist(host: &str, allowed_hosts: &[String]) -> bool {
    if allowed_hosts.is_empty() {
        return true;
    }
    for entry in allowed_hosts {
        let pat = entry.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            {
                return true;
            }
        } else if host == pat {
            return true;
        }
    }
    false
}

/// Fail-closed URL & SSRF validator.
pub fn check_url(raw: &str, allowed_hosts: &[String], allow_loopback: bool) -> NetGuardResult {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return NetGuardResult::refuse(
            CODE_BAD_SCHEME,
            "empty URL",
            None,
            None,
            None,
            false,
        );
    }

    // Reject ASCII control characters anywhere in URL
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return NetGuardResult::refuse(
            CODE_BAD_SCHEME,
            "URL contains control characters",
            None,
            None,
            None,
            false,
        );
    }

    // Reject protocol-relative bypasses (//evil.com, \\evil.com)
    if trimmed.starts_with("//") || trimmed.starts_with("\\\\") {
        return NetGuardResult::refuse(
            CODE_BAD_SCHEME,
            "protocol-relative URL is forbidden",
            None,
            None,
            None,
            false,
        );
    }

    let Some(scheme_sep) = trimmed.find("://") else {
        return NetGuardResult::refuse(
            CODE_BAD_SCHEME,
            "not a valid absolute http(s) URL",
            None,
            None,
            None,
            false,
        );
    };

    let scheme = trimmed[..scheme_sep].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return NetGuardResult::refuse(
            CODE_BAD_SCHEME,
            format!("scheme {}: is not http(s)", scheme),
            Some(scheme),
            None,
            None,
            false,
        );
    }

    let rest = &trimmed[scheme_sep + 3..];
    // Authority ends at first '/', '?', or '#'
    let auth_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];

    if authority.is_empty() {
        return NetGuardResult::refuse(
            CODE_BAD_HOST,
            "URL has no host",
            Some(scheme),
            None,
            None,
            false,
        );
    }

    // Reject backslash in authority (parser differential bypass: http://good.com\@127.0.0.1/)
    if authority.contains('\\') {
        return NetGuardResult::refuse(
            CODE_BAD_HOST,
            "backslash in URL authority is forbidden",
            Some(scheme),
            None,
            None,
            false,
        );
    }

    // Reject credentials in URL
    if authority.contains('@') {
        return NetGuardResult::refuse(
            CODE_CREDENTIALS,
            "URL carries credentials",
            Some(scheme),
            None,
            None,
            false,
        );
    }

    // Parse host and optional port
    let (raw_host, port, bracketed_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return NetGuardResult::refuse(
                CODE_BAD_HOST,
                "unclosed IPv6 bracket in host",
                Some(scheme),
                None,
                None,
                false,
            );
        };
        let host_part = &after_open[..close_idx];
        let after_close = &after_open[close_idx + 1..];
        let port = if after_close.is_empty() {
            None
        } else if let Some(p_str) = after_close.strip_prefix(':') {
            match p_str.parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => {
                    return NetGuardResult::refuse(
                        CODE_BAD_HOST,
                        "invalid port",
                        Some(scheme),
                        Some(host_part.to_ascii_lowercase()),
                        None,
                        true,
                    );
                }
            }
        } else {
            return NetGuardResult::refuse(
                CODE_BAD_HOST,
                "unexpected characters after IPv6 bracket",
                Some(scheme),
                Some(host_part.to_ascii_lowercase()),
                None,
                true,
            );
        };
        (host_part, port, true)
    } else {
        let mut colon_iter = authority.match_indices(':');
        let first_colon = colon_iter.next();
        if colon_iter.next().is_some() {
            return NetGuardResult::refuse(
                CODE_BAD_HOST,
                "unbracketed IPv6 or malformed host:port",
                Some(scheme),
                None,
                None,
                false,
            );
        }
        if let Some((idx, _)) = first_colon {
            let host_part = &authority[..idx];
            let p_str = &authority[idx + 1..];
            let port = match p_str.parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => {
                    return NetGuardResult::refuse(
                        CODE_BAD_HOST,
                        "invalid port",
                        Some(scheme),
                        Some(host_part.to_ascii_lowercase()),
                        None,
                        false,
                    );
                }
            };
            (host_part, port, false)
        } else {
            (authority, None, false)
        }
    };

    if raw_host.is_empty() || raw_host.contains('%') || raw_host.bytes().any(|b| b.is_ascii_whitespace()) {
        return NetGuardResult::refuse(
            CODE_BAD_HOST,
            "malformed or percent-encoded host",
            Some(scheme),
            None,
            port,
            false,
        );
    }

    let host_lower = raw_host.to_ascii_lowercase();
    let host_norm = host_lower.strip_suffix('.').unwrap_or(&host_lower);
    if host_norm.is_empty() {
        return NetGuardResult::refuse(
            CODE_BAD_HOST,
            "empty host",
            Some(scheme),
            None,
            port,
            false,
        );
    }

    // 1. IPv6 check (bracketed)
    if bracketed_ipv6 {
        let Ok(v6) = Ipv6Addr::from_str(host_norm) else {
            return NetGuardResult::refuse(
                CODE_BAD_HOST,
                format!("invalid IPv6 literal: {}", host_norm),
                Some(scheme),
                Some(host_norm.to_string()),
                port,
                true,
            );
        };
        if is_forbidden_ipv6(v6, allow_loopback) {
            return NetGuardResult::refuse(
                CODE_FORBIDDEN_ADDRESS,
                format!("{} is a private, loopback, link-local or reserved address", host_norm),
                Some(scheme),
                Some(host_norm.to_string()),
                port,
                true,
            );
        }
        if !host_matches_allowlist(host_norm, allowed_hosts) {
            return NetGuardResult::refuse(
                CODE_HOST_NOT_ALLOWED,
                format!("{} is not in allowed-hosts", host_norm),
                Some(scheme),
                Some(host_norm.to_string()),
                port,
                true,
            );
        }
        return NetGuardResult::allow(scheme, host_norm.to_string(), port, true);
    }

    // 2. IPv4 check (standard + obfuscated decimal/hex/octal/shorthand)
    if let Some(res) = try_parse_ipv4_obfuscated(host_norm) {
        let Ok(v4) = res else {
            return NetGuardResult::refuse(
                CODE_BAD_HOST,
                format!("malformed numeric IPv4 host: {}", host_norm),
                Some(scheme),
                Some(host_norm.to_string()),
                port,
                true,
            );
        };
        if is_forbidden_ipv4(v4, allow_loopback) {
            return NetGuardResult::refuse(
                CODE_FORBIDDEN_ADDRESS,
                format!(
                    "{} ({}) is a private, loopback, link-local or reserved address",
                    host_norm, v4
                ),
                Some(scheme),
                Some(host_norm.to_string()),
                port,
                true,
            );
        }
        if !host_matches_allowlist(host_norm, allowed_hosts) {
            return NetGuardResult::refuse(
                CODE_HOST_NOT_ALLOWED,
                format!("{} is not in allowed-hosts", host_norm),
                Some(scheme),
                Some(host_norm.to_string()),
                port,
                true,
            );
        }
        return NetGuardResult::allow(scheme, host_norm.to_string(), port, true);
    }

    // 3. Hostname checks: reject invalid chars, single-label local names, and .localhost
    if !host_norm
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        || host_norm.starts_with('.')
        || host_norm.contains("..")
    {
        return NetGuardResult::refuse(
            CODE_BAD_HOST,
            format!("invalid hostname: {}", host_norm),
            Some(scheme),
            Some(host_norm.to_string()),
            port,
            false,
        );
    }

    if !host_norm.contains('.') {
        return NetGuardResult::refuse(
            CODE_BAD_HOST,
            format!("{} is a local (single-label) host name", host_norm),
            Some(scheme),
            Some(host_norm.to_string()),
            port,
            false,
        );
    }

    if host_norm == "localhost" || host_norm.ends_with(".localhost") {
        if !allow_loopback {
            return NetGuardResult::refuse(
                CODE_FORBIDDEN_ADDRESS,
                format!("{} resolves to loopback", host_norm),
                Some(scheme),
                Some(host_norm.to_string()),
                port,
                false,
            );
        }
    }

    if !host_matches_allowlist(host_norm, allowed_hosts) {
        return NetGuardResult::refuse(
            CODE_HOST_NOT_ALLOWED,
            format!("{} is not in allowed-hosts", host_norm),
            Some(scheme),
            Some(host_norm.to_string()),
            port,
            false,
        );
    }

    NetGuardResult::allow(scheme, host_norm.to_string(), port, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_ssrf_targets() {
        for url in [
            "http://127.0.0.1/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/",
            "http://100.95.37.49:5432/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:7f00:0001]/",
            "//127.0.0.1/secret",
            "file:///etc/passwd",
            "gopher://127.0.0.1/",
            "http://user:pass@example.com/",
            "http://2130706433/",
            "http://0x7f.0.0.1/",
            "http://localhost/",
            "http://sub.localhost/",
        ] {
            let r = check_url(url, &[], false);
            assert!(!r.ok, "expected REFUSE for {url}");
        }
    }

    #[test]
    fn allows_public_urls_and_enforces_allowlist() {
        assert!(check_url("https://example.com/path", &[], false).ok);
        assert!(check_url("https://1.1.1.1/dns-query", &[], false).ok);
        assert!(check_url("https://[2606:4700:4700::1111]/", &[], false).ok);

        let allow = vec!["example.com".to_string(), "*.trusted.org".to_string()];
        assert!(check_url("https://example.com/a", &allow, false).ok);
        assert!(check_url("https://api.trusted.org/v1", &allow, false).ok);
        assert!(!check_url("https://evil.com/a", &allow, false).ok);
    }
}
