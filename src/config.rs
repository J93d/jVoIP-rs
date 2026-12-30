//! config.rs
//! SIP credential persistence — load/save jio_sip_config.json + .env

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const CONFIG_FILE: &str = "jio_sip_config.json";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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
    #[serde(default)]
    pub msisdn: String,
    #[serde(default)]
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

/// Locate config file: checks CWD, then executable directory, then parent directory.
pub fn find_config_path(filename: &str) -> Option<PathBuf> {
    let cwd_path = PathBuf::from(filename);
    if cwd_path.exists() {
        return Some(cwd_path);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(filename);
            if p.exists() {
                return Some(p);
            }
            if let Some(parent) = dir.parent() {
                let p2 = parent.join(filename);
                if p2.exists() {
                    return Some(p2);
                }
            }
        }
    }
    None
}

/// Load config from JSON file. Returns None if file missing or parse fails.
pub fn load_config(filename: &str) -> Option<SipConfig> {
    let path = find_config_path(filename).unwrap_or_else(|| PathBuf::from(filename));
    if !path.exists() {
        return None;
    }
    let data = std::fs::read_to_string(&path).ok()?;
    let mut cfg: SipConfig = serde_json::from_str(&data).ok()?;

    // Sanitize proxy if it was saved as unresolvable hostname
    if cfg.proxy.to_lowercase().contains("local") || cfg.proxy.parse::<std::net::IpAddr>().is_err() {
        cfg.proxy = if !cfg.router_ip.is_empty() {
            cfg.router_ip.clone()
        } else {
            "192.168.29.1".to_string()
        };
    }

    // Backfill Jio SIP instance UUID from client_mac if missing in older config files
    if cfg.uuid_value.trim().is_empty() {
        if let Some(uuid) = crate::crypto::mac_to_uuid(&cfg.client_mac) {
            cfg.uuid_value = uuid;
        }
    }

    Some(cfg)
}

/// Strip CR/LF from `.env` values to prevent injecting extra keys.
fn sanitize_env_value(val: &str) -> String {
    val.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

/// Save SIP config as JSON and also write a .env companion file.
/// Returns an error if saving the JSON config fails at all target locations.
pub fn save_config(cfg: &SipConfig, filename: &str) -> Result<()> {
    let json = serde_json::to_string_pretty(cfg).context("Serialising config")?;

    let mut targets: Vec<PathBuf> = vec![PathBuf::from(filename)];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let exe_cfg = dir.join(filename);
            if !targets.iter().any(|p| p == &exe_cfg) {
                targets.push(exe_cfg);
            }
        }
    }

    let mut saved_any = false;
    let mut last_err: Option<std::io::Error> = None;
    for path in &targets {
        match std::fs::write(path, &json) {
            Ok(()) => saved_any = true,
            Err(e) => {
                log::warn!("Could not write config to {}: {}", path.display(), e);
                last_err = Some(e);
            }
        }
    }
    if !saved_any {
        return Err(anyhow::anyhow!(
            "Failed to save {}: {}",
            filename,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no writable location".to_string())
        ));
    }

    let env_content = format!(
        "# Jio SIP Credentials (Generated by jVoIP-rs)\n\
         JIO_ROUTER_IP={}\n\
         JIO_SIP_USERNAME={}\n\
         JIO_SIP_PASSWORD={}\n\
         JIO_SIP_REALM={}\n\
         JIO_SIP_PROXY={}\n\
         JIO_SIP_PORT={}\n\
         JIO_CLIENT_MAC={}\n",
        sanitize_env_value(&cfg.router_ip),
        sanitize_env_value(&cfg.username),
        sanitize_env_value(&cfg.password),
        sanitize_env_value(&cfg.realm),
        sanitize_env_value(&cfg.proxy),
        cfg.proxy_port,
        sanitize_env_value(&cfg.client_mac),
    );
    if let Err(e) = std::fs::write(".env", &env_content) {
        log::warn!("Could not write .env in CWD: {}", e);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let exe_env = dir.join(".env");
            if let Err(e) = std::fs::write(&exe_env, &env_content) {
                log::warn!("Could not write .env to {}: {}", exe_env.display(), e);
            }
        }
    }

    Ok(())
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
