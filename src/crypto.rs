//! crypto.rs
//! Cryptographic helpers: djb2 hash, deterministic MAC generation, HTTP Digest MD5.

use md5::{Digest, Md5};

const HASH_MULTIPLIER: u64 = 33;
pub const DEFAULT_HOSTNAME: &str = "JioLaptopClient";

// ─── djb2 hash ───────────────────────────────────────────────────────────────

/// djb2 hash matching Jio firmware verification algorithm.
pub fn djb2_hash(input: &str) -> u32 {
    let mut hval: u64 = 0;
    for b in input.bytes() {
        hval = hval.wrapping_mul(HASH_MULTIPLIER).wrapping_add(b as u64);
        hval &= 0xFFFF_FFFF;
    }
    hval as u32
}

/// Convert 32-bit hash to reverse-byte 8-character hex string (Jio convention).
pub fn hash_to_reverse_hex(val: u32) -> String {
    let hex = format!("{:08X}", val);
    hex.as_bytes()
        .chunks(2)
        .rev()
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<String>()
}

/// Format a hex string into a colon-separated MAC address.
pub fn hex_to_mac(hex: &str) -> String {
    let cleaned: String = hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase();
    let padded = format!("{:0>12}", cleaned);
    padded
        .as_bytes()
        .chunks(2)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join(":")
}

/// Generate a deterministic MAC address from a hostname string.
pub fn generate_deterministic_mac(hostname: &str) -> String {
    let h = djb2_hash(hostname);
    let rev_hex = hash_to_reverse_hex(h);
    hex_to_mac(&rev_hex)
}

/// Generate the default client MAC (using the hardcoded client hostname).
pub fn default_client_mac() -> String {
    generate_deterministic_mac(DEFAULT_HOSTNAME)
}

/// Convert a MAC address (e.g. `00:00:b1:bf:c2:49`) into Jio's non-standard
/// uppercase SIP instance UUID (`00000000-0000-1000-8000-0000B1BFC249`).
pub fn mac_to_uuid(mac: &str) -> Option<String> {
    let hex_only: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if hex_only.len() == 12 {
        Some(format!("00000000-0000-1000-8000-{}", hex_only))
    } else if hex_only.len() == 8 {
        Some(format!("00000000-0000-1000-8000-0000{}", hex_only))
    } else {
        None
    }
}

/// Generate a deterministic Jio SIP instance UUID from a hostname string.
/// Matches `arnab8820/jf-landline`: `00000000-0000-1000-8000-0000%02X%02X%02X%02X`.
pub fn generate_deterministic_uuid(hostname: &str) -> String {
    let h = djb2_hash(hostname);
    let rev_hex = hash_to_reverse_hex(h);
    format!("00000000-0000-1000-8000-0000{}", rev_hex)
}

/// Generate the default Jio SIP instance UUID (using the hardcoded client hostname).
pub fn default_client_uuid() -> String {
    generate_deterministic_uuid(DEFAULT_HOSTNAME)
}

/// Normalize a UUID/instance string to Jio's required raw uppercase `<UUID>` form
/// (strips any `<`, `>`, or `urn:uuid:` wrapper — Jio's Juice core rejects `urn:uuid:`).
pub fn format_jio_sip_instance(raw_uuid: &str, client_mac: &str) -> String {
    let trimmed = raw_uuid.trim().trim_matches(|c| c == '<' || c == '>');
    let stripped = if trimmed
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("urn:uuid:"))
    {
        &trimmed[9..]
    } else {
        trimmed
    };

    let uuid = if !stripped.is_empty() {
        stripped.to_ascii_uppercase()
    } else {
        mac_to_uuid(client_mac).unwrap_or_else(default_client_uuid)
    };
    format!("<{}>", uuid)
}

// ─── HTTP Digest MD5 auth (RFC 2617 / RFC 3261) ───────────────────────────────

fn md5_hex(input: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compute the RFC 2617 Digest MD5 response (without qop):
/// HA1 = MD5(username:realm:password)
/// HA2 = MD5(method:uri)
/// response = MD5(HA1:nonce:HA2)
#[cfg(test)]
pub fn digest_md5_response(
    username: &str,
    realm: &str,
    password: &str,
    method: &str,
    uri: &str,
    nonce: &str,
) -> String {
    digest_md5_response_full(
        username, realm, password, method, uri, nonce, None, None, None,
    )
}

/// Compute the RFC 2617 Digest MD5 response with optional `qop=auth` support:
/// - Without qop: MD5(HA1:nonce:HA2)
/// - With qop:    MD5(HA1:nonce:nc:cnonce:qop:HA2)
#[allow(clippy::too_many_arguments)]
pub fn digest_md5_response_full(
    username: &str,
    realm: &str,
    password: &str,
    method: &str,
    uri: &str,
    nonce: &str,
    qop: Option<&str>,
    nc: Option<&str>,
    cnonce: Option<&str>,
) -> String {
    let ha1 = md5_hex(&format!("{}:{}:{}", username, realm, password));
    let ha2 = md5_hex(&format!("{}:{}", method, uri));
    match (qop, nc, cnonce) {
        (Some(q), Some(n), Some(cn)) => {
            md5_hex(&format!("{}:{}:{}:{}:{}:{}", ha1, nonce, n, cn, q, ha2))
        }
        _ => md5_hex(&format!("{}:{}:{}", ha1, nonce, ha2)),
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mac_format() {
        let mac = generate_deterministic_mac("JioLaptopClient");
        let parts: Vec<&str> = mac.split(':').collect();
        assert_eq!(parts.len(), 6);
        for p in &parts {
            assert_eq!(p.len(), 2);
        }
        assert_eq!(mac, "00:00:b1:bf:c2:49");
    }

    #[test]
    fn test_sip_instance_format() {
        assert_eq!(
            generate_deterministic_uuid("JioLaptopClient"),
            "00000000-0000-1000-8000-0000B1BFC249"
        );
        assert_eq!(
            format_jio_sip_instance("", "00:00:b1:bf:c2:49"),
            "<00000000-0000-1000-8000-0000B1BFC249>"
        );
        assert_eq!(
            format_jio_sip_instance("<urn:uuid:00000000-0000-1000-8000-0000b1bfc249>", ""),
            "<00000000-0000-1000-8000-0000B1BFC249>"
        );
    }

    #[test]
    fn test_digest_md5() {
        // Known good RFC 2617 test vector (qop=auth)
        let r = digest_md5_response_full(
            "Mufasa",
            "testrealm@host.com",
            "Circle Of Life",
            "GET",
            "/dir/index.html",
            "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            Some("auth"),
            Some("00000001"),
            Some("0a4f113b"),
        );
        assert_eq!(r, "6629fae49393a05397450978507c4ef1");

        // Without qop
        let r2 = digest_md5_response(
            "Mufasa",
            "testrealm@host.com",
            "Circle Of Life",
            "GET",
            "/dir/index.html",
            "dcd98b7102dd2f0e8b11d0f600bfb0c093",
        );
        assert_eq!(r2.len(), 32);
    }
}
