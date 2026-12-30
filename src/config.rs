//! config.rs
//! In-memory SIP configuration model (credentials are never persisted to disk).

#[derive(Debug, Clone, Default)]
pub struct SipConfig {
    pub username: String,
    pub password: String,
    pub realm: String,
    pub proxy: String,
    pub proxy_port: u16,
    pub domain: String,
    pub public_id: String,
    pub private_id: String,
    pub router_ip: String,
    pub client_mac: String,
    pub msisdn: String,
    pub uuid_value: String,
}

impl SipConfig {
    /// Display-friendly landline number (msisdn preferred over raw username).
    pub fn display_number(&self) -> &str {
        if !self.msisdn.is_empty() {
            &self.msisdn
        } else if !self.username.is_empty() {
            &self.username
        } else {
            "Not Provisioned"
        }
    }

    /// User part of `username` without any trailing `@domain` (prevents double `@realm` in SIP URIs).
    pub fn sip_user_part(&self) -> &str {
        self.username
            .split('@')
            .next()
            .unwrap_or(&self.username)
    }

    /// Public SIP URI (`public_user_identity` from provisioning, e.g. `sip:+91...@mu.wln.ims.jio.com`).
    /// Falls back to `sip:<sip_user_part>@<realm>` if `public_id` is empty.
    pub fn public_sip_uri(&self) -> String {
        let trimmed = self.public_id.trim().trim_matches(|c| c == '<' || c == '>');
        if !trimmed.is_empty() {
            if trimmed.starts_with("sip:")
                || trimmed.starts_with("sips:")
                || trimmed.starts_with("tel:")
            {
                trimmed.to_string()
            } else {
                format!("sip:{}", trimmed)
            }
        } else {
            format!("sip:{}@{}", self.sip_user_part(), self.realm)
        }
    }

    /// User part of `public_id` (e.g. `+912200001111`), falling back to `sip_user_part()`.
    pub fn public_user_part(&self) -> String {
        let trimmed = self.public_id.trim().trim_matches(|c| c == '<' || c == '>');
        let without_scheme = trimmed
            .strip_prefix("sip:")
            .or_else(|| trimmed.strip_prefix("sips:"))
            .or_else(|| trimmed.strip_prefix("tel:"));
        if let Some(rest) = without_scheme {
            if let Some(user) = rest.split('@').next().filter(|s| !s.is_empty()) {
                return user.to_string();
            }
        }
        self.sip_user_part().to_string()
    }

    /// Whether this config has the minimum required fields to attempt SIP registration.
    pub fn is_valid(&self) -> bool {
        !self.username.is_empty() && !self.password.is_empty() && !self.proxy.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_sip_uri_and_user_part() {
        let cfg = SipConfig {
            username: "912200001111@mu.wln.ims.jio.com".to_string(),
            realm: "mu.wln.ims.jio.com".to_string(),
            public_id: "sip:+912200001111@mu.wln.ims.jio.com".to_string(),
            ..Default::default()
        };
        assert_eq!(cfg.public_sip_uri(), "sip:+912200001111@mu.wln.ims.jio.com");
        assert_eq!(cfg.public_user_part(), "+912200001111");

        let fallback = SipConfig {
            username: "912200001111@mu.wln.ims.jio.com".to_string(),
            realm: "mu.wln.ims.jio.com".to_string(),
            ..Default::default()
        };
        assert_eq!(fallback.public_sip_uri(), "sip:912200001111@mu.wln.ims.jio.com");
        assert_eq!(fallback.public_user_part(), "912200001111");
    }
}
