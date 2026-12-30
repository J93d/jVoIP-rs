//! provisioner.rs
//! Reverse-engineered Jio IMS provisioning client.
//! Supports Zero-OTP STB mode (nwk_intf=eth) and stateful two-step SMS OTP
//! verification (nwk_intf=wifi&op_type=add -> Set-Cookie -> /?OTP=<code> with Cookie)
//! via HTTPS to the router on port 8443.

use anyhow::{anyhow, Context, Result};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use quick_xml::XmlVersion;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::config::SipConfig;
use crate::crypto::{default_client_mac, default_client_uuid, mac_to_uuid, DEFAULT_HOSTNAME};

pub const ROUTER_DEFAULT_IP: &str = "192.168.29.1";
const ROUTER_HTTP_PORT: u16 = 8080;
const ROUTER_HTTPS_IMS_PORT: u16 = 8443;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB safety cap

/// Validate and normalize a user-entered router IP/hostname (blocks CRLF/whitespace/path chars).
pub fn normalize_router_host(raw: &str) -> Result<String> {
    let host = raw.trim();
    if host.is_empty() {
        return Ok(ROUTER_DEFAULT_IP.to_string());
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@' | '\r' | '\n'))
    {
        return Err(anyhow!("Invalid router address: '{}'", host));
    }
    Ok(host.to_string())
}

/// Session state captured from the initial OTP trigger response (`Set-Cookie`)
/// so the subsequent OTP verification request reuses the router's cookie instead
/// of triggering another SMS OTP.
#[derive(Debug, Clone)]
pub struct OtpSession {
    pub router_ip: String,
    pub client_mac: String,
    pub cookie: String,
    pub msisdn_hint: Option<String>,
}

/// Result of the initial SMS OTP trigger call.
#[derive(Debug, Clone)]
pub enum OtpTriggerResult {
    OtpSent(OtpSession),
    AlreadyProvisioned(SipConfig),
}

#[derive(Debug, Clone)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k == &target)
            .map(|(_, v)| v.as_str())
    }

    fn cookie_header(&self) -> Option<String> {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (k, v) in &self.headers {
            if k != "set-cookie" {
                continue;
            }
            if let Some(pair) = v.split(';').next() {
                let pair = pair.trim();
                if let Some((name, val)) = pair.split_once('=') {
                    let name = name.trim().to_string();
                    let val = val.trim().to_string();
                    if name.is_empty() {
                        continue;
                    }
                    if let Some(existing) = pairs.iter_mut().find(|(n, _)| n == &name) {
                        existing.1 = val;
                    } else {
                        pairs.push((name, val));
                    }
                }
            }
        }
        if pairs.is_empty() {
            None
        } else {
            Some(
                pairs
                    .into_iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
    }

    fn is_wap_doc(&self) -> bool {
        self.body.contains("<wap-provisioningdoc")
    }

    fn body_preview(&self, max_len: usize) -> String {
        let trimmed = self.body.trim();
        if trimmed.is_empty() {
            "<empty body>".to_string()
        } else if trimmed.len() <= max_len {
            trimmed.to_string()
        } else {
            format!("{}...", &trimmed[..trimmed.floor_char_boundary(max_len)])
        }
    }
}

/// Check Jio router voice service status via http://<ip>:8080/request_account
pub async fn check_router_status(router_ip: &str) -> Result<serde_json::Value> {
    let host = normalize_router_host(router_ip)?;
    let url = format!("http://{}:{}/request_account", host, ROUTER_HTTP_PORT);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;
    let resp = client
        .get(&url)
        .send()
        .await
        .context("Reaching router HTTP")?;
    let val: serde_json::Value = resp.json().await.context("Parsing router JSON")?;
    Ok(val)
}

/// Build the provisioning query string with GSMA/OMA RCS parameters.
/// Passes `op_type=add` when `add_req` is true so the router's Juice server
/// initiates adding this device's `mac_address` to its internal SIP whitelist.
fn build_prov_url(router_ip: &str, mac: &str, no_otp: bool, add_req: bool) -> String {
    let nwk_intf = if no_otp { "eth" } else { "wifi" };
    let mut params = vec![
        ("terminal_sw_version", "RCSAndrd".to_string()),
        ("terminal_vendor", DEFAULT_HOSTNAME.to_string()),
        ("terminal_model", DEFAULT_HOSTNAME.to_string()),
        ("SMS_port", "0".to_string()),
        ("act_type", "volatile".to_string()),
        ("IMSI", String::new()),
        ("msisdn", String::new()),
        ("IMEI", String::new()),
        ("vers", "0".to_string()),
        ("token", String::new()),
        ("rcs_state", "0".to_string()),
        ("rcs_version", "5.1B".to_string()),
        ("rcs_profile", "joyn_blackbird".to_string()),
        ("client_vendor", "JUIC".to_string()),
        ("default_sms_app", "2".to_string()),
        ("default_vvm_app", "0".to_string()),
        ("device_type", "vvm".to_string()),
        ("client_version", "JSEAndrd-1.0".to_string()),
        ("mac_address", mac.to_string()),
        ("alias", DEFAULT_HOSTNAME.to_string()),
        ("nwk_intf", nwk_intf.to_string()),
    ];
    if add_req {
        params.push(("op_type", "add".to_string()));
    }

    let qs: String = params
        .iter()
        .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    format!("https://{}:{}/?{}", router_ip, ROUTER_HTTPS_IMS_PORT, qs)
}

/// Build the stateful OTP verification URL.
/// Must be sent with the `Cookie` header returned by the OTP trigger request,
/// and without `op_type=add` (otherwise the router dispatches a new OTP).
fn build_otp_verify_url(router_ip: &str, otp: &str) -> String {
    format!(
        "https://{}:{}/?OTP={}",
        router_ip,
        ROUTER_HTTPS_IMS_PORT,
        urlencoding::encode(otp.trim())
    )
}

/// Parse the end of HTTP headers and return `(header_end_byte_idx, body_start_byte_idx)`.
fn find_http_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some((idx, idx + 4))
    } else {
        buf.windows(2)
            .position(|w| w == b"\n\n")
            .map(|idx| (idx, idx + 2))
    }
}

/// Check whether `buf` already holds a complete HTTP response (either by
/// `Content-Length` or by terminating chunk `0\r\n\r\n`).
fn is_http_response_complete(buf: &[u8]) -> bool {
    let Some((head_end, body_start)) = find_http_header_end(buf) else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in head.split('\n').skip(1) {
        if let Some((k, v)) = line.trim_end_matches('\r').split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }
    let body = &buf[body_start..];
    if let Some(cl) = content_length {
        return body.len() >= cl;
    }
    if is_chunked {
        return is_chunked_body_complete(body);
    }
    false
}

/// Properly parse chunk sizes to detect the terminating zero-length chunk,
/// avoiding false positives when a payload happens to contain `0\r\n\r\n`.
fn is_chunked_body_complete(body: &[u8]) -> bool {
    let mut pos = 0;
    loop {
        let rest = &body[pos..];
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let size_line = String::from_utf8_lossy(&rest[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            return false;
        };
        pos += line_end + 2;
        if chunk_len == 0 {
            // Terminating empty line (or end of trailers)
            let tail = &body[pos..];
            return tail.starts_with(b"\r\n")
                || tail.starts_with(b"\n")
                || tail.windows(4).any(|w| w == b"\r\n\r\n");
        }
        if pos.saturating_add(chunk_len).saturating_add(2) > body.len() {
            return false;
        }
        pos += chunk_len;
        if body.get(pos..pos + 2) != Some(b"\r\n") {
            return false;
        }
        pos += 2;
    }
}

/// Summarize response headers for diagnostic logging (masks cookie values).
fn format_headers_for_log(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .map(|(k, v)| {
            if k == "set-cookie" {
                let name = v
                    .split(';')
                    .next()
                    .and_then(|p| p.split_once('='))
                    .map(|(n, _)| n.trim())
                    .unwrap_or("<cookie>");
                format!("{}: {}=<present>", k, name)
            } else {
                format!("{}: {}", k, v)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn decode_chunked(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut pos = 0;
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());

    loop {
        let rest = &bytes[pos..];
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
            return input.to_string();
        };
        let size_line = String::from_utf8_lossy(&rest[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            return input.to_string();
        };
        pos += line_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > bytes.len() {
            return input.to_string();
        }
        out.extend_from_slice(&bytes[pos..pos + chunk_len]);
        pos += chunk_len;
        if bytes.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else {
            return input.to_string();
        }
    }

    String::from_utf8_lossy(&out).to_string()
}

fn parse_http_response(raw: &str) -> Result<HttpResponse> {
    if raw.is_empty() {
        return Err(anyhow!(
            "Router closed TLS connection without sending a response"
        ));
    }

    let (head, raw_body) = if let Some(idx) = raw.find("\r\n\r\n") {
        (&raw[..idx], &raw[idx + 4..])
    } else if let Some(idx) = raw.find("\n\n") {
        (&raw[..idx], &raw[idx + 2..])
    } else {
        return Err(anyhow!(
            "Malformed HTTP response from router: {}",
            &raw[..raw.floor_char_boundary(raw.len().min(200))]
        ));
    };

    let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r'));
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let body = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_string()
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// Low-level raw TLS client for Jio ONT port 8443.
/// Used directly (instead of reqwest) because Jio's Juice server sends
/// non-standard HTTP headers that hyper/reqwest rejects with
/// "invalid HTTP header parsed" — retrying after reqwest would send
/// `op_type=add` twice and overwrite the active OTP session cookie.
fn raw_tls_get_blocking(
    host: &str,
    port: u16,
    path_and_query: &str,
    cookie: Option<&str>,
) -> Result<HttpResponse> {
    let connector = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .min_protocol_version(Some(native_tls::Protocol::Tlsv10))
        .build()
        .context("TLS connector build")?;

    let host = normalize_router_host(host)?;
    let addr: SocketAddr = (host.as_str(), port)
        .to_socket_addrs()
        .context("Resolving router address")?
        .next()
        .ok_or_else(|| anyhow!("Could not resolve router address: {}:{}", host, port))?;
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).context("TCP connect")?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.set_write_timeout(Some(Duration::from_secs(8)))?;

    let mut tls_stream = connector.connect(&host, stream).context("TLS handshake")?;

    let cookie_line = match cookie.filter(|s| !s.trim().is_empty()) {
        Some(c) => format!("Cookie: {}\r\n", c),
        None => String::new(),
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\n{}Connection: close\r\nUser-Agent: JioLaptopClient/1.0\r\n\r\n",
        path_and_query, host, port, cookie_line
    );
    log::info!(
        "[*] HTTPS(raw TLS) GET {}:{}{} (cookie={})",
        host,
        port,
        path_and_query,
        if cookie.is_some() { "yes" } else { "no" }
    );
    tls_stream.write_all(request.as_bytes())?;
    tls_stream.flush()?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        match tls_stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                    return Err(anyhow!(
                        "Router response exceeded safety limit ({} bytes)",
                        MAX_HTTP_RESPONSE_BYTES
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
                if is_http_response_complete(&buf) {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if !buf.is_empty() {
                    break;
                }
                return Err(anyhow!(
                    "Timed out waiting for response from router ({}:{})",
                    host,
                    port
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                // Common on older TLS servers closing without close_notify.
                break;
            }
            Err(e) => {
                if !buf.is_empty() {
                    log::debug!("TLS read ended after {} bytes: {}", buf.len(), e);
                    break;
                }
                return Err(anyhow!("TLS read error: {}", e));
            }
        }
    }

    let response = String::from_utf8_lossy(&buf).to_string();
    let parsed = parse_http_response(&response)?;
    log::info!(
        "[*] Router HTTP {} ({} bytes body) | headers=[{}]\n{}",
        parsed.status,
        parsed.body.len(),
        format_headers_for_log(&parsed.headers),
        if parsed.body.trim().is_empty() {
            "<empty body>"
        } else {
            parsed.body.trim_end()
        }
    );
    Ok(parsed)
}

/// Send an HTTPS GET directly via raw TLS to avoid double-sending stateful
/// requests (like `op_type=add`) when the router returns non-standard headers.
async fn https_get_with_fallback(
    router_ip: &str,
    url: &str,
    cookie: Option<&str>,
) -> Result<HttpResponse> {
    let host = router_ip.to_string();
    let path_query = format!("/?{}", url.split_once('?').map(|(_, q)| q).unwrap_or(""));
    let cookie_owned = cookie.map(|s| s.to_string());
    tokio::task::spawn_blocking(move || {
        raw_tls_get_blocking(
            &host,
            ROUTER_HTTPS_IMS_PORT,
            &path_query,
            cookie_owned.as_deref(),
        )
    })
    .await
    .context("spawn_blocking join")?
}

/// A single `<parm name="..." value="..."/>` entry with its enclosing `<characteristic>` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WapParam {
    pub path: String,
    pub name: String,
    pub value: String,
}

/// Parse the OMA/WAP XML provisioning document into an ordered list of entries,
/// preserving `<characteristic type="...">` nesting and duplicate `<parm>` names.
pub fn parse_wap_provisioning_entries(xml: &str) -> Result<Vec<WapParam>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut entries: Vec<WapParam> = Vec::new();
    let mut section_stack: Vec<String> = Vec::new();
    let mut buf = Vec::new();

    let extract_attr = |e: &quick_xml::events::BytesStart<'_>, target: &str| -> Option<String> {
        for attr in e.attributes().flatten() {
            let key = std::str::from_utf8(attr.key.local_name().as_ref())
                .unwrap_or("")
                .to_ascii_lowercase();
            if key == target {
                return Some(
                    attr.normalized_value(XmlVersion::Implicit1_0)
                        .unwrap_or_default()
                        .to_string(),
                );
            }
        }
        None
    };

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"characteristic") {
                    let section = extract_attr(e, "type").unwrap_or_else(|| "?".to_string());
                    section_stack.push(section);
                } else if local.as_ref().eq_ignore_ascii_case(b"parm") {
                    if let (Some(name), Some(value)) =
                        (extract_attr(e, "name"), extract_attr(e, "value"))
                    {
                        entries.push(WapParam {
                            path: section_stack.join("/"),
                            name,
                            value,
                        });
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"parm") {
                    if let (Some(name), Some(value)) =
                        (extract_attr(e, "name"), extract_attr(e, "value"))
                    {
                        entries.push(WapParam {
                            path: section_stack.join("/"),
                            name,
                            value,
                        });
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                if e.local_name()
                    .as_ref()
                    .eq_ignore_ascii_case(b"characteristic")
                {
                    section_stack.pop();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow!("XML parse error: {}", e)),
            _ => {}
        }
        buf.clear();
    }
    Ok(entries)
}

/// Parse the OMA/WAP XML provisioning document to extract SIP credentials.
#[cfg(test)]
pub fn parse_wap_provisioning_doc(xml: &str) -> Result<HashMap<String, String>> {
    let entries = parse_wap_provisioning_entries(xml)?;
    let mut params: HashMap<String, String> = HashMap::new();
    for entry in entries {
        params.insert(entry.name.to_lowercase(), entry.value);
    }
    Ok(params)
}

fn format_wap_entries_for_log(entries: &[WapParam]) -> String {
    let mut out = format!(
        "[*] Parsed WAP provisioning doc ({} params):",
        entries.len()
    );
    let mut seen: HashMap<String, String> = HashMap::new();
    for entry in entries {
        let key = entry.name.to_lowercase();
        let path = if entry.path.is_empty() {
            "<root>"
        } else {
            entry.path.as_str()
        };
        if let Some(prev) = seen.insert(key, entry.value.clone()) {
            out.push_str(&format!(
                "\n  [{}] {} = {}  [!] overwrites previous value '{}'",
                path, entry.name, entry.value, prev
            ));
        } else {
            out.push_str(&format!("\n  [{}] {} = {}", path, entry.name, entry.value));
        }
    }
    out
}

/// Build a SipConfig from the parsed WAP provisioning parameters.
pub fn build_sip_config(
    params: &HashMap<String, String>,
    router_ip: &str,
    client_mac: &str,
    msisdn_hint: Option<String>,
) -> SipConfig {
    let default_realm = "ims.mnc861.mcc405.3gppnetwork.org".to_string();

    let realm = params
        .get("realm")
        .or_else(|| params.get("home_network_domain_name"))
        .cloned()
        .unwrap_or_else(|| default_realm.clone());

    let proxy_raw = params
        .get("address")
        .cloned()
        .unwrap_or_else(|| router_ip.to_string());

    let (mut proxy, proxy_port) = if proxy_raw.contains(':') {
        let mut parts = proxy_raw.splitn(2, ':');
        let h = parts.next().unwrap_or(router_ip).to_string();
        let p: u16 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(5068);
        (h, p)
    } else {
        (proxy_raw, 5068u16)
    };

    // If proxy is an unresolvable domain like Jiofiber.local.html, fall back to router_ip
    if proxy.to_lowercase().contains("local") || proxy.parse::<std::net::IpAddr>().is_err() {
        proxy = router_ip.to_string();
    }

    SipConfig {
        username: params
            .get("username")
            .or_else(|| params.get("public_user_identity"))
            .cloned()
            .unwrap_or_default(),
        password: params.get("userpwd").cloned().unwrap_or_default(),
        realm: realm.clone(),
        proxy,
        proxy_port,
        domain: params
            .get("home_network_domain_name")
            .cloned()
            .unwrap_or(realm),
        public_id: params
            .get("public_user_identity")
            .cloned()
            .unwrap_or_default(),
        private_id: params
            .get("private_user_identity")
            .cloned()
            .unwrap_or_default(),
        router_ip: router_ip.to_string(),
        client_mac: client_mac.to_string(),
        msisdn: msisdn_hint.unwrap_or_default(),
        uuid_value: params
            .get("uuid_value")
            .cloned()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| mac_to_uuid(client_mac))
            .unwrap_or_else(default_client_uuid),
    }
}

async fn fetch_msisdn_hint(
    router_ip: &str,
    progress: &(impl Fn(String) + Send + Sync),
) -> Option<String> {
    match check_router_status(router_ip).await {
        Ok(info) => {
            if let Some(msisdn) = info.get("msisdn").and_then(|v| v.as_str()) {
                progress(format!("[+] Router detected! Landline: {}", msisdn));
                Some(msisdn.to_string())
            } else {
                progress("[!] Router status: could not read MSISDN".to_string());
                None
            }
        }
        Err(e) => {
            progress(format!("[!] Could not reach router status endpoint: {}", e));
            None
        }
    }
}

fn parse_config_from_xml(
    xml: &str,
    router_ip: &str,
    mac: &str,
    msisdn_hint: Option<String>,
) -> Result<SipConfig> {
    let entries = parse_wap_provisioning_entries(xml)?;
    if entries.is_empty() {
        return Err(anyhow!(
            "WAP provisioning doc parsed but contained no parameters."
        ));
    }

    log::info!("{}", format_wap_entries_for_log(&entries));

    let mut params: HashMap<String, String> = HashMap::new();
    for entry in &entries {
        params.insert(entry.name.to_lowercase(), entry.value.clone());
    }

    let cfg = build_sip_config(&params, router_ip, mac, msisdn_hint);
    log::info!(
        "[*] Built SipConfig:\n  username={}\n  password=<redacted>\n  realm={}\n  proxy={}:{}\n  domain={}\n  public_id={}\n  private_id={}\n  router_ip={}\n  client_mac={}\n  msisdn={}\n  uuid_value={}",
        cfg.username,
        cfg.realm,
        cfg.proxy,
        cfg.proxy_port,
        cfg.domain,
        cfg.public_id,
        cfg.private_id,
        cfg.router_ip,
        cfg.client_mac,
        cfg.msisdn,
        cfg.uuid_value,
    );
    if cfg.username.is_empty() || cfg.password.is_empty() {
        return Err(anyhow!(
            "Provisioning succeeded but SIP username/password are empty. Got params: {:?}",
            params.keys().collect::<Vec<_>>()
        ));
    }

    Ok(cfg)
}

/// Zero-OTP provisioning via STB emulation (`nwk_intf=eth`).
/// Tries without `op_type=add` first (direct credential fetch without triggering OTP),
/// then retries with `op_type=add` if the first response does not contain a WAP doc.
pub async fn provision_zero_otp(
    router_ip: &str,
    progress: impl Fn(String) + Send + Sync + 'static,
) -> Result<SipConfig> {
    let router_ip = normalize_router_host(router_ip)?;
    let router_ip = router_ip.as_str();
    let mac = default_client_mac();
    progress(format!("[*] Generated client MAC: {}", mac));

    let msisdn_hint = fetch_msisdn_hint(router_ip, &progress).await;

    progress("[*] Attempting Zero-Touch Auto-Provisioning (STB nwk_intf=eth)…".to_string());
    let url_plain = build_prov_url(router_ip, &mac, true, false);
    let resp_plain = https_get_with_fallback(router_ip, &url_plain, None).await?;

    if resp_plain.is_wap_doc() {
        let cfg = parse_config_from_xml(&resp_plain.body, router_ip, &mac, msisdn_hint)?;
        progress(format!(
            "[+] Provisioning success! Username: {}",
            cfg.username
        ));
        return Ok(cfg);
    }

    progress(format!(
        "[!] eth request returned HTTP {} without WAP doc ({}); retrying with op_type=add…",
        resp_plain.status,
        resp_plain.body_preview(120)
    ));

    let url_add = build_prov_url(router_ip, &mac, true, true);
    let resp_add = https_get_with_fallback(router_ip, &url_add, None).await?;

    if resp_add.is_wap_doc() {
        let cfg = parse_config_from_xml(&resp_add.body, router_ip, &mac, msisdn_hint)?;
        progress(format!(
            "[+] Provisioning success! Username: {}",
            cfg.username
        ));
        return Ok(cfg);
    }

    Err(anyhow!(
        "Router did not return a WAP provisioning document. \
         First response (HTTP {}): {} | With op_type=add (HTTP {}): {}",
        resp_plain.status,
        resp_plain.body_preview(160),
        resp_add.status,
        resp_add.body_preview(160)
    ))
}

/// Step 1 of OTP provisioning: send `nwk_intf=wifi&op_type=add` and capture the
/// router's `Set-Cookie` header (e.g. `WITRCSeConfigCookie=...`) for step 2.
pub async fn trigger_otp(
    router_ip: &str,
    progress: impl Fn(String) + Send + Sync + 'static,
) -> Result<OtpTriggerResult> {
    let router_ip = normalize_router_host(router_ip)?;
    let router_ip = router_ip.as_str();
    let mac = default_client_mac();
    progress(format!("[*] Generated client MAC: {}", mac));

    let msisdn_hint = fetch_msisdn_hint(router_ip, &progress).await;

    progress("[*] Sending OTP trigger request (nwk_intf=wifi, op_type=add)…".to_string());
    let url = build_prov_url(router_ip, &mac, false, true);
    let resp = https_get_with_fallback(router_ip, &url, None).await?;

    if resp.is_wap_doc() {
        let cfg = parse_config_from_xml(&resp.body, router_ip, &mac, msisdn_hint)?;
        progress(format!(
            "[+] Device already whitelisted! Username: {}",
            cfg.username
        ));
        return Ok(OtpTriggerResult::AlreadyProvisioned(cfg));
    }

    let Some(cookie) = resp.cookie_header() else {
        return Err(anyhow!(
            "Router did not return a session cookie (HTTP {}). Response: {}",
            resp.status,
            resp.body_preview(200)
        ));
    };

    let masked_number = resp.header("x-amn").map(|s| s.to_string());
    if let Some(ref masked) = masked_number {
        progress(format!(
            "[+] OTP SMS sent to {} (session cookie captured).",
            masked
        ));
    } else {
        progress(format!(
            "[+] OTP trigger accepted (HTTP {}, session cookie captured).",
            resp.status
        ));
    }

    Ok(OtpTriggerResult::OtpSent(OtpSession {
        router_ip: router_ip.to_string(),
        client_mac: mac,
        cookie,
        msisdn_hint,
    }))
}

/// Step 2 of OTP provisioning: send `/?OTP=<code>` with the captured `Cookie` header.
/// Does NOT resend `op_type=add`, preventing the router from sending a new SMS OTP.
pub async fn verify_otp(
    session: &OtpSession,
    otp: &str,
    progress: impl Fn(String) + Send + Sync + 'static,
) -> Result<SipConfig> {
    let trimmed_otp = otp.trim();
    if trimmed_otp.is_empty() {
        return Err(anyhow!("OTP cannot be empty."));
    }

    progress("[*] Verifying OTP with router using captured session cookie…".to_string());
    let url = build_otp_verify_url(&session.router_ip, trimmed_otp);
    let resp = https_get_with_fallback(&session.router_ip, &url, Some(&session.cookie)).await?;

    if !resp.is_wap_doc() {
        return Err(anyhow!(
            "OTP verification did not return a WAP provisioning document (HTTP {}). Response: {}",
            resp.status,
            resp.body_preview(200)
        ));
    }

    let cfg = parse_config_from_xml(
        &resp.body,
        &session.router_ip,
        &session.client_mac,
        session.msisdn_hint.clone(),
    )?;
    progress(format!(
        "[+] Provisioning success! Username: {}",
        cfg.username
    ));
    Ok(cfg)
}

// ── urlencoding helper (avoid extra dep) ─────────────────────────────────────
mod urlencoding {
    pub fn encode(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char);
                }
                _ => out.push_str(&format!("%{:02X}", b)),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_prov_url_flags() {
        let eth_plain = build_prov_url("192.168.29.1", "00:00:b1:bf:c2:49", true, false);
        assert!(eth_plain.contains("nwk_intf=eth"));
        assert!(!eth_plain.contains("op_type=add"));
        assert!(!eth_plain.contains("OTP="));

        let wifi_add = build_prov_url("192.168.29.1", "00:00:b1:bf:c2:49", false, true);
        assert!(wifi_add.contains("nwk_intf=wifi"));
        assert!(wifi_add.contains("op_type=add"));
        assert!(!wifi_add.contains("OTP="));
    }

    #[test]
    fn test_build_otp_verify_url() {
        let url = build_otp_verify_url("192.168.29.1", " 58705 ");
        assert_eq!(url, "https://192.168.29.1:8443/?OTP=58705");
        assert!(!url.contains("op_type=add"));
    }

    #[test]
    fn test_parse_http_response_cookies_and_headers() {
        let raw = "HTTP/1.1 200 OK\r\n\
                   Set-Cookie: WITRCSeConfigCookie=11111111-2222-3333-4444-555555555555; Path=/; HttpOnly\r\n\
                   Set-Cookie: extra=abc; Secure\r\n\
                   x-amn: ******1234\r\n\
                   Content-Length: 0\r\n\
                   \r\n";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("x-amn"), Some("******1234"));
        assert_eq!(
            resp.cookie_header().as_deref(),
            Some("WITRCSeConfigCookie=11111111-2222-3333-4444-555555555555; extra=abc")
        );
    }

    #[test]
    fn test_parse_http_response_chunked_wap_doc() {
        let body = "<wap-provisioningdoc><parm name=\"username\" value=\"912200001111@mu.wln.ims.jio.com\"/></wap-provisioningdoc>";
        let raw = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body.len(),
            body
        );
        let resp = parse_http_response(&raw).unwrap();
        assert!(resp.is_wap_doc());
        let params = parse_wap_provisioning_doc(&resp.body).unwrap();
        assert_eq!(
            params.get("username").map(String::as_str),
            Some("912200001111@mu.wln.ims.jio.com")
        );
    }

    #[test]
    fn test_is_http_response_complete() {
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345";
        assert!(!is_http_response_complete(partial));

        let complete_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345";
        assert!(is_http_response_complete(complete_cl));

        let complete_zero =
            b"HTTP/1.1 200 OK\r\nSet-Cookie: WITRCSeConfigCookie=abc\r\nContent-Length: 0\r\n\r\n";
        assert!(is_http_response_complete(complete_zero));

        let complete_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert!(is_http_response_complete(complete_chunked));
    }

    #[test]
    fn test_parse_wap_provisioning_entries_preserves_sections_and_duplicates() {
        let xml = r#"<?xml version="1.0"?>
        <wap-provisioningdoc version="1.1">
          <characteristic type="application">
            <characteristic type="appauth">
              <parm name="authtype" value="Digest" />
              <parm name="username" value="912200001111@mu.wln.ims.jio.com" />
            </characteristic>
            <characteristic type="lbo_p-cscf_address">
              <parm name="address" value="10.0.0.1:5068" />
            </characteristic>
            <characteristic type="other_app">
              <parm name="address" value="10.0.0.2:5068" />
            </characteristic>
          </characteristic>
        </wap-provisioningdoc>"#;
        let entries = parse_wap_provisioning_entries(xml).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].path, "application/appauth");
        assert_eq!(entries[2].path, "application/lbo_p-cscf_address");
        assert_eq!(entries[2].value, "10.0.0.1:5068");
        assert_eq!(entries[3].path, "application/other_app");
        assert_eq!(entries[3].value, "10.0.0.2:5068");
    }
}
