//! sip_client.rs
//! SIP User Agent for Jio IMS/VoIP.
//! Handles REGISTER, INVITE, PRACK, UPDATE (SDP answer), ACK, CANCEL, BYE
//! over SIPoTLS (TCP + TLS on port 5068).
//! Digest MD5 authentication (RFC 2617 / RFC 3261).
//!
//! Media: negotiates AMR-WB / AMR-NB / PCMA / PCMU over SDP and runs
//! bidirectional RTP + system audio (`cpal`) via `RtpSession`.

use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_native_tls::TlsStream;
use uuid::Uuid;

use crate::config::SipConfig;
use crate::crypto::{digest_md5_response_full, format_jio_sip_instance};
use crate::rtp_audio::{AudioCodec, AudioSelection, LogCallback, RtpConfig, RtpSession};

type TlsWriter = WriteHalf<TlsStream<TcpStream>>;

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

const USER_AGENT: &str = "JUICEJFV-1.3.32";
const DEFAULT_LOCAL_RTP_PORT: u16 = 52000;
const RTP_PORT_RANGE_END: u16 = 52100;
const MAX_CONCURRENT_CALLS: usize = 2;
const SIP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SIP_TLS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SIP_CONTENT_LENGTH: usize = 64 * 1024; // 64 KiB
const MAX_SIP_BUFFER_BYTES: usize = 128 * 1024; // 128 KiB
const MAX_REGISTER_AUTH_RETRIES: u32 = 2;
const DEFAULT_REGISTER_EXPIRES_SECS: u64 = 3600;
const DEREGISTER_TIMEOUT: Duration = Duration::from_secs(2);
const ALLOW_METHODS: &str =
    "PRACK, INVITE, ACK, BYE, CANCEL, UPDATE, INFO, SUBSCRIBE, NOTIFY, REFER, MESSAGE, OPTIONS";
const SUPPORTED_TAGS: &str = "replaces, 100rel, timer, norefersub";
const REGISTER_CONTACT_CAPS: &str =
    ";reg-id=1;ob;+u.jio.jfv;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";+g.gsma.rcs.telephony=\"none\";video;+g.3gpp.iari-ref=\"urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.jio.eucr\"";

// ─── SIP state ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum SipState {
    Offline,
    Registering,
    Online,
    InCall,
    Ringing,
}

/// Events emitted by the SIP client to the main application.
#[derive(Debug)]
pub enum SipEvent {
    StateChanged(SipState),
    Log(String),
    IncomingCall {
        from: String,
        display_name: Option<String>,
        call_id: String,
    },
    CallsUpdated(Vec<CallLegSnapshot>),
    CallConnected,
    CallEnded,
    Error(String),
}

// ─── Public multi-call leg snapshot ──────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegStatus {
    Calling,
    Early,
    IncomingRinging,
    Connected,
    OnHold,
    Terminating,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallLegSnapshot {
    pub leg_id: u64,
    pub call_id: String,
    pub remote_number: String,
    pub remote_cnap: Option<String>,
    pub is_incoming: bool,
    pub status: LegStatus,
    pub local_hold: bool,
    pub remote_hold: bool,
}

// ─── SDP direction ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SdpDirection {
    #[default]
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl SdpDirection {
    fn as_attr(self) -> &'static str {
        match self {
            SdpDirection::SendRecv => "a=sendrecv",
            SdpDirection::SendOnly => "a=sendonly",
            SdpDirection::RecvOnly => "a=recvonly",
            SdpDirection::Inactive => "a=inactive",
        }
    }

    fn answer_for_offer(offer: SdpDirection, local_hold: bool) -> SdpDirection {
        match (offer, local_hold) {
            (SdpDirection::Inactive, _) => SdpDirection::Inactive,
            (SdpDirection::SendOnly, false) => SdpDirection::RecvOnly,
            (SdpDirection::SendOnly, true) => SdpDirection::Inactive,
            (SdpDirection::RecvOnly, false) => SdpDirection::SendOnly,
            (SdpDirection::RecvOnly, true) => SdpDirection::Inactive,
            (SdpDirection::SendRecv, false) => SdpDirection::SendRecv,
            (SdpDirection::SendRecv, true) => SdpDirection::SendOnly,
        }
    }
}

// ─── Internal call info ───────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum CallDirection {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, PartialEq)]
enum CallDialogState {
    Calling,
    Early,
    IncomingRinging,
    Confirmed,
    Terminating,
}

#[derive(Debug, Clone)]
struct PendingReInvite {
    cseq: u32,
    branch: String,
    target_local_hold: bool,
    prev_local_hold: bool,
    auth_sent: bool,
}

#[derive(Debug, Clone)]
struct CallInfo {
    leg_id: u64,
    direction: CallDirection,
    call_id: String,
    remote_number: String,
    remote_cnap: Option<String>,
    #[allow(dead_code)]
    remote_display: String,
    req_uri: String,
    local_uri: String,
    remote_uri: String,
    /// Our local tag (used in `From:` for outbound requests and `To:` for inbound responses).
    from_tag: String,
    /// Remote party's tag (used in `To:` for outbound requests).
    to_tag: Option<String>,
    remote_contact: Option<String>,
    /// Route set ordered for sending outbound in-dialog requests
    /// (reversed for UAC, forward for UAS per RFC 3261 §12.1.1).
    record_routes: Vec<String>,
    cseq: u32,
    invite_cseq: u32,
    invite_branch: String,
    auth_sent: bool,
    state: CallDialogState,
    local_hold: bool,
    remote_hold: bool,
    pending_reinvite: Option<PendingReInvite>,
    local_rtp_port: u16,
    sdp_sess_id: u64,
    sdp_sess_ver: u64,
    // Saved headers from an incoming INVITE so we can reply 180 / 200 / 487 / 603.
    incoming_invite_via: Vec<String>,
    incoming_invite_from: String,
    incoming_invite_to: String,
    incoming_invite_cseq: String,
    #[allow(dead_code)]
    incoming_invite_branch: Option<String>,
    incoming_sdp_offer: Option<String>,
    incoming_require_100rel: bool,
    incoming_rseq: u32,
    incoming_session_expires: Option<String>,
    incoming_require_timer: bool,
    negotiated_rtp: Option<RtpConfig>,
}

impl CallInfo {
    fn to_snapshot(&self) -> CallLegSnapshot {
        let status = match self.state {
            CallDialogState::Calling => LegStatus::Calling,
            CallDialogState::Early => LegStatus::Early,
            CallDialogState::IncomingRinging => LegStatus::IncomingRinging,
            CallDialogState::Confirmed => {
                if self.local_hold || self.remote_hold {
                    LegStatus::OnHold
                } else {
                    LegStatus::Connected
                }
            }
            CallDialogState::Terminating => LegStatus::Terminating,
        };
        CallLegSnapshot {
            leg_id: self.leg_id,
            call_id: self.call_id.clone(),
            remote_number: self.remote_number.clone(),
            remote_cnap: self.remote_cnap.clone(),
            is_incoming: self.direction == CallDirection::Incoming,
            status,
            local_hold: self.local_hold,
            remote_hold: self.remote_hold,
        }
    }

    fn is_audio_active(&self) -> bool {
        self.state == CallDialogState::Confirmed && !self.local_hold && !self.remote_hold
    }
}

type CallMap = Arc<Mutex<HashMap<String, CallInfo>>>;

fn next_leg_id() -> u64 {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn allocate_rtp_port(calls: &HashMap<String, CallInfo>) -> u16 {
    let used: HashSet<u16> = calls.values().map(|c| c.local_rtp_port).collect();
    let mut port = DEFAULT_LOCAL_RTP_PORT;
    while port <= RTP_PORT_RANGE_END {
        if !used.contains(&port) {
            return port;
        }
        port = port.saturating_add(2);
    }
    // Fallback to OS-assigned ephemeral port if pool is somehow exhausted.
    0
}

fn snapshots_from_calls(calls: &HashMap<String, CallInfo>) -> Vec<CallLegSnapshot> {
    let mut list: Vec<CallLegSnapshot> = calls.values().map(CallInfo::to_snapshot).collect();
    list.sort_by_key(|l| l.leg_id);
    list
}

fn aggregate_sip_state(calls: &HashMap<String, CallInfo>) -> SipState {
    if calls.is_empty() {
        return SipState::Online;
    }
    let has_active_non_ringing = calls
        .values()
        .any(|c| c.state != CallDialogState::IncomingRinging);
    if has_active_non_ringing {
        SipState::InCall
    } else {
        SipState::Ringing
    }
}

fn emit_calls_state(calls_arc: &CallMap, event_tx: &mpsc::UnboundedSender<SipEvent>) {
    let (snaps, agg) = {
        let guard = lock_unpoisoned(calls_arc);
        (snapshots_from_calls(&guard), aggregate_sip_state(&guard))
    };
    let _ = event_tx.send(SipEvent::CallsUpdated(snaps));
    let _ = event_tx.send(SipEvent::StateChanged(agg));
}

fn select_audible_rtp(calls: &HashMap<String, CallInfo>) -> Option<RtpConfig> {
    // Prefer a confirmed, unheld leg (latest leg_id wins if somehow more than one).
    if let Some(cfg) = calls
        .values()
        .filter(|c| c.is_audio_active())
        .max_by_key(|c| c.leg_id)
        .and_then(|c| c.negotiated_rtp.clone())
    {
        return Some(cfg);
    }
    // Otherwise let the user hear early media / ringback on an outgoing leg.
    calls
        .values()
        .filter(|c| c.state == CallDialogState::Early)
        .max_by_key(|c| c.leg_id)
        .and_then(|c| c.negotiated_rtp.clone())
}

async fn sync_active_rtp(
    calls_arc: &CallMap,
    rtp_arc: &Arc<Mutex<Option<RtpSession>>>,
    audio_selection: &Arc<Mutex<AudioSelection>>,
    event_tx: &mpsc::UnboundedSender<SipEvent>,
) {
    let desired = {
        let guard = lock_unpoisoned(calls_arc);
        select_audible_rtp(&guard)
    };
    match desired {
        Some(cfg) => start_or_update_rtp(rtp_arc, cfg, audio_selection, event_tx).await,
        None => stop_rtp(rtp_arc),
    }
}

fn find_call_mut_by_leg(
    calls: &mut HashMap<String, CallInfo>,
    leg_id: u64,
) -> Option<&mut CallInfo> {
    calls.values_mut().find(|c| c.leg_id == leg_id)
}

// ─── SIP message parser & framing ────────────────────────────────────────────

#[derive(Debug)]
struct SipMessage {
    start_line: String,
    status_code: Option<u16>,
    status_text: String,
    method: Option<String>,
    headers: HashMap<String, String>,
    header_list: Vec<(String, String)>,
    body: String,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(header_bytes: &[u8]) -> Option<usize> {
    let header_str = String::from_utf8_lossy(header_bytes);
    for line in header_str.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            if key == "content-length" || key == "l" {
                let len = v.trim().parse::<usize>().ok()?;
                if len > MAX_SIP_CONTENT_LENGTH {
                    return None;
                }
                return Some(len);
            }
        }
    }
    Some(0)
}

/// Extract one complete SIP message from a stream buffer (skips CRLF keepalives).
/// Returns `Err` if `Content-Length` is invalid or exceeds `MAX_SIP_CONTENT_LENGTH`.
fn extract_next_sip_message(buf: &mut Vec<u8>) -> Result<Option<String>, &'static str> {
    loop {
        if buf.starts_with(b"\r\n") {
            buf.drain(..2);
            continue;
        }
        let Some(header_end) = find_header_end(buf) else {
            return Ok(None);
        };
        let Some(content_len) = parse_content_length(&buf[..header_end]) else {
            buf.clear();
            return Err("Invalid or oversized SIP Content-Length");
        };
        let total_len = header_end + 4 + content_len;
        if buf.len() < total_len {
            return Ok(None);
        }
        let msg_bytes: Vec<u8> = buf.drain(..total_len).collect();
        return Ok(Some(String::from_utf8_lossy(&msg_bytes).to_string()));
    }
}

fn parse_sip_message(raw: &str) -> SipMessage {
    let (header_block, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));

    let mut lines = header_block.split("\r\n");
    let start_line = lines.next().unwrap_or("").to_string();

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_list: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((last_key, last_val)) = header_list.last_mut() {
                last_val.push(' ');
                last_val.push_str(line.trim());
                headers.insert(last_key.clone(), last_val.clone());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_lowercase();
            let val = v.trim().to_string();
            headers.insert(key.clone(), val.clone());
            header_list.push((key, val));
        }
    }

    let (status_code, status_text, method) = if let Some(rest) = start_line.strip_prefix("SIP/2.0 ")
    {
        let (code_str, text) = rest.split_once(' ').unwrap_or((rest, ""));
        (code_str.parse::<u16>().ok(), text.to_string(), None)
    } else {
        let method = start_line.split_whitespace().next().map(|s| s.to_string());
        (None, String::new(), method)
    };

    SipMessage {
        start_line,
        status_code,
        status_text,
        method,
        headers,
        header_list,
        body: body.to_string(),
    }
}

fn get_all_headers(msg: &SipMessage, name: &str) -> Vec<String> {
    let target = name.to_ascii_lowercase();
    msg.header_list
        .iter()
        .filter(|(k, _)| *k == target)
        .map(|(_, v)| v.clone())
        .collect()
}

fn extract_uri_from_header(hdr_val: &str) -> String {
    if let Some(start) = hdr_val.find('<') {
        if let Some(end_rel) = hdr_val[start + 1..].find('>') {
            return hdr_val[start + 1..start + 1 + end_rel].trim().to_string();
        }
    }
    hdr_val.split(';').next().unwrap_or("").trim().to_string()
}

fn extract_tag(hdr_val: &str) -> Option<String> {
    static RE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex_lite::Regex::new(r"(?i);\s*tag=([^;\s>]+)").expect("valid tag regex")
    });
    re.captures(hdr_val).map(|c| c[1].to_string())
}

fn extract_cseq(hdr_val: &str) -> (u32, String) {
    let mut parts = hdr_val.split_whitespace();
    let num = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let meth = parts.next().unwrap_or("").to_ascii_uppercase();
    (num, meth)
}

fn extract_record_routes_ordered(msg: &SipMessage, reverse: bool) -> Vec<String> {
    static RE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re = RE
        .get_or_init(|| regex_lite::Regex::new(r"<[^>]+>(?:;[^,]+)?").expect("valid route regex"));
    let mut routes = Vec::new();
    for rr in get_all_headers(msg, "record-route") {
        for m in re.find_iter(&rr) {
            routes.push(m.as_str().trim().to_string());
        }
    }
    if reverse {
        routes.reverse();
    }
    routes
}

fn extract_record_routes(msg: &SipMessage) -> Vec<String> {
    extract_record_routes_ordered(msg, true)
}

fn extract_branch(via_hdr: &str) -> Option<String> {
    static RE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex_lite::Regex::new(r"(?i);\s*branch=([^;\s,]+)").expect("valid branch regex")
    });
    re.captures(via_hdr).map(|c| c[1].to_string())
}

fn ensure_to_tag(to_hdr: &str, tag: &str) -> String {
    if extract_tag(to_hdr).is_some() {
        to_hdr.to_string()
    } else {
        format!("{};tag={}", to_hdr.trim(), tag)
    }
}

const MAX_CNAP_NAME_CHARS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CallerIdentity {
    /// Calling number / URI user (used for contact matching and fallback display).
    number: String,
    /// Network-provided CNAP / SIP display name, if present and not withheld or placeholder.
    display_name: Option<String>,
}

fn extract_user_from_uri(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    let (scheme, rest) = trimmed.split_once(':')?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "sip" | "sips" | "tel") {
        return None;
    }
    let user_part = rest.split('@').next()?.split(';').next()?.trim();
    if user_part.is_empty() {
        None
    } else {
        Some(user_part.to_string())
    }
}

fn split_sip_addr_specs(hdr_val: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_depth = 0usize;

    for (idx, ch) in hdr_val.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            ',' if angle_depth == 0 => {
                let piece = hdr_val[start..idx].trim();
                if !piece.is_empty() {
                    parts.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = hdr_val[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn extract_sip_param(hdr_val: &str, name: &str) -> Option<String> {
    let params = if let Some(gt) = hdr_val.rfind('>') {
        &hdr_val[gt + 1..]
    } else {
        hdr_val
    };
    for part in params.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().trim_matches('"').to_ascii_lowercase());
            }
        }
    }
    None
}

fn parse_privacy_tokens(msg: &SipMessage) -> HashSet<String> {
    let mut tokens = HashSet::new();
    for raw in get_all_headers(msg, "privacy") {
        for part in raw.split([';', ',']) {
            let token = part.trim().to_ascii_lowercase();
            if !token.is_empty() {
                tokens.insert(token);
            }
        }
    }
    tokens
}

fn is_anonymous_identity(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "anonymous"
            | "unknown"
            | "unavailable"
            | "restricted"
            | "private"
            | "private number"
            | "withheld"
            | "blocked"
            | "hidden"
            | "no caller id"
            | "no name"
            | "none"
            | "null"
            | "n/a"
    )
}

fn is_phone_number_like(s: &str) -> bool {
    let mut has_digit = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            has_digit = true;
        } else if !ch.is_whitespace() && !matches!(ch, '+' | '-' | '(' | ')' | '.' | '/') {
            return false;
        }
    }
    has_digit
}

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202F}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn sanitize_cnap_name(raw: &str) -> Option<String> {
    let mut buf = String::with_capacity(raw.len().min(MAX_CNAP_NAME_CHARS * 4));
    let mut prev_space = true;
    let mut count = 0usize;

    for ch in raw.chars() {
        if is_invisible_or_bidi(ch) {
            continue;
        }
        if ch.is_ascii_control() || ch.is_whitespace() {
            if !prev_space && count < MAX_CNAP_NAME_CHARS {
                buf.push(' ');
                count += 1;
                prev_space = true;
            }
            continue;
        }
        if count >= MAX_CNAP_NAME_CHARS {
            break;
        }
        buf.push(ch);
        count += 1;
        prev_space = false;
    }

    let cleaned = buf.trim().to_string();
    if cleaned.is_empty()
        || !cleaned.chars().any(|c| c.is_alphanumeric())
        || is_anonymous_identity(&cleaned)
        || is_phone_number_like(&cleaned)
    {
        return None;
    }
    Some(cleaned)
}

fn extract_display_name_from_header(hdr_val: &str) -> Option<String> {
    let lt = hdr_val.find('<')?;
    let before = hdr_val[..lt].trim();
    if before.is_empty() {
        return None;
    }
    let unquoted = if let Some(rest) = before.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut escaped = false;
        for ch in rest.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                break;
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        before.to_string()
    };
    sanitize_cnap_name(&unquoted)
}

/// Extract caller number and CNAP display name separately for contact lookup and UI display.
///
/// Precedence:
/// - `P-Asserted-Identity` (skipped if `Privacy: id` is present)
/// - `Remote-Party-ID` (`party=calling` or omitted, respecting `privacy=`)
/// - `From` (display name skipped if `Privacy: user` or `Privacy: name` is present)
fn extract_caller_identity(msg: &SipMessage) -> CallerIdentity {
    let privacy = parse_privacy_tokens(msg);
    let hide_pai = privacy.contains("id");
    let hide_from_name = privacy.contains("user") || privacy.contains("name");
    let hide_all_names = privacy.contains("name");

    let mut number: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut saw_anonymous = false;

    if !hide_pai {
        for pai in get_all_headers(msg, "p-asserted-identity") {
            for spec in split_sip_addr_specs(&pai) {
                if display_name.is_none() && !hide_all_names {
                    display_name = extract_display_name_from_header(spec);
                }
                if number.is_none() {
                    if let Some(user) = extract_user_from_uri(&extract_uri_from_header(spec)) {
                        if is_anonymous_identity(&user) {
                            saw_anonymous = true;
                        } else {
                            number = Some(user);
                        }
                    }
                }
            }
        }

        if number.is_none() || (display_name.is_none() && !hide_all_names) {
            for rpid in get_all_headers(msg, "remote-party-id") {
                for spec in split_sip_addr_specs(&rpid) {
                    if let Some(party) = extract_sip_param(spec, "party") {
                        if party != "calling" {
                            continue;
                        }
                    }
                    let rpid_privacy = extract_sip_param(spec, "privacy").unwrap_or_default();
                    let rpid_tokens: Vec<&str> = rpid_privacy.split(',').map(str::trim).collect();
                    let rpid_hide_full =
                        rpid_tokens.iter().any(|t| matches!(*t, "full" | "yes"));
                    let rpid_hide_uri = rpid_hide_full || rpid_tokens.contains(&"uri");
                    let rpid_hide_name = rpid_hide_full || rpid_tokens.contains(&"name");

                    if rpid_hide_uri || rpid_hide_name {
                        saw_anonymous = true;
                    }
                    if display_name.is_none() && !hide_all_names && !rpid_hide_name {
                        display_name = extract_display_name_from_header(spec);
                    }
                    if number.is_none() && !rpid_hide_uri {
                        if let Some(user) = extract_user_from_uri(&extract_uri_from_header(spec)) {
                            if is_anonymous_identity(&user) {
                                saw_anonymous = true;
                            } else {
                                number = Some(user);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(from_hdr) = msg.headers.get("from") {
        if display_name.is_none() && !hide_from_name {
            display_name = extract_display_name_from_header(from_hdr);
        }
        if number.is_none() {
            if let Some(user) = extract_user_from_uri(&extract_uri_from_header(from_hdr)) {
                if is_anonymous_identity(&user) {
                    saw_anonymous = true;
                } else {
                    number = Some(user);
                }
            } else if !saw_anonymous {
                let trimmed = from_hdr.trim();
                if !trimmed.is_empty() && !trimmed.contains('<') {
                    number = Some(trimmed.to_string());
                }
            }
        }
    }

    let final_number = number.unwrap_or_else(|| {
        if saw_anonymous {
            "Anonymous".to_string()
        } else {
            "Unknown".to_string()
        }
    });

    CallerIdentity {
        number: final_number,
        display_name,
    }
}

fn format_session_expires_answer(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().contains("refresher=") {
        trimmed.to_string()
    } else {
        format!("{};refresher=uas", trimmed)
    }
}

fn update_dialog_headers(call: &mut CallInfo, msg: &SipMessage) {
    if call.direction == CallDirection::Outgoing {
        if let Some(to_hdr) = msg.headers.get("to") {
            if let Some(tag) = extract_tag(to_hdr) {
                call.to_tag = Some(tag);
            }
        }
        let rr = extract_record_routes(msg);
        if !rr.is_empty() {
            call.record_routes = rr;
        }
    }
    if let Some(contact_hdr) = msg.headers.get("contact") {
        let uri = extract_uri_from_header(contact_hdr);
        if !uri.is_empty() {
            call.remote_contact = Some(uri);
        }
    }
}

fn log_parsed_sip_message(msg: &SipMessage) {
    let kind = if let Some(code) = msg.status_code {
        format!("Response {} {}", code, msg.status_text)
    } else if let Some(ref method) = msg.method {
        format!("Request {} ({})", method, msg.start_line)
    } else {
        format!("Unknown ({})", msg.start_line)
    };

    let mut out = format!(
        "[SIP PARSED] {} | {} headers | body={} bytes",
        kind,
        msg.header_list.len(),
        msg.body.len()
    );
    for (k, v) in &msg.header_list {
        out.push_str(&format!("\n  {}: {}", k, v));
    }
    for auth_key in ["www-authenticate", "proxy-authenticate"] {
        if let Some(raw_auth) = msg.headers.get(auth_key) {
            let parsed_auth = parse_auth_header(raw_auth);
            let mut items: Vec<_> = parsed_auth.iter().collect();
            items.sort_by_key(|(k, _)| *k);
            let formatted = items
                .into_iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("\n  [parsed {}] {}", auth_key, formatted));
        }
    }
    let body = msg.body.trim_end();
    if !body.is_empty() {
        let (sdp_ip, sdp_port) = parse_sdp(body);
        if sdp_ip.is_some() || sdp_port.is_some() {
            out.push_str(&format!(
                "\n  [parsed sdp] ip={:?} port={:?}",
                sdp_ip, sdp_port
            ));
        }
        out.push_str(&format!("\n  [body]\n{}", body));
    }
    log::info!("{}", out);
}

fn parse_auth_header(header_val: &str) -> HashMap<String, String> {
    static RE_QUOTED: OnceLock<regex_lite::Regex> = OnceLock::new();
    static RE_BARE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re_quoted = RE_QUOTED.get_or_init(|| {
        regex_lite::Regex::new(r#"(\w+)="([^"]+)""#).expect("valid quoted auth regex")
    });
    let re_bare = RE_BARE
        .get_or_init(|| regex_lite::Regex::new(r"(\w+)=([^\s,]+)").expect("valid bare auth regex"));
    let mut map = HashMap::new();
    for cap in re_quoted.captures_iter(header_val) {
        map.insert(cap[1].to_lowercase(), cap[2].to_string());
    }
    for cap in re_bare.captures_iter(header_val) {
        let key = cap[1].to_lowercase();
        map.entry(key).or_insert_with(|| cap[2].to_string());
    }
    map
}

fn parse_sdp(sdp: &str) -> (Option<String>, Option<u16>) {
    let mut session_ip = None;
    let mut media_ip = None;
    let mut port = None;
    let mut in_audio = false;
    for line in sdp.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("m=audio ") {
            in_audio = true;
            if let Some(port_str) = rest.split_whitespace().next() {
                port = port_str.parse::<u16>().ok();
            }
        } else if line.starts_with("m=") {
            in_audio = false;
        } else if let Some(rest) = line.strip_prefix("c=IN IP4 ") {
            let ip = rest.trim().to_string();
            if in_audio {
                media_ip = Some(ip);
            } else {
                session_ip = Some(ip);
            }
        }
    }
    (media_ip.or(session_ip), port)
}

#[derive(Debug, Default)]
struct ParsedSdp {
    ip: Option<String>,
    port: Option<u16>,
    pts: Vec<String>,
    rtpmaps: HashMap<String, String>,
    fmtps: HashMap<String, String>,
    direction: SdpDirection,
}

fn parse_sdp_direction_attr(line: &str) -> Option<SdpDirection> {
    match line {
        "a=sendrecv" => Some(SdpDirection::SendRecv),
        "a=sendonly" => Some(SdpDirection::SendOnly),
        "a=recvonly" => Some(SdpDirection::RecvOnly),
        "a=inactive" => Some(SdpDirection::Inactive),
        _ => None,
    }
}

fn parse_sdp_full(sdp: &str) -> ParsedSdp {
    let mut parsed = ParsedSdp::default();
    let mut session_ip = None;
    let mut media_ip = None;
    let mut session_dir: Option<SdpDirection> = None;
    let mut media_dir: Option<SdpDirection> = None;
    let mut in_audio = false;

    for raw_line in sdp.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("m=audio ") {
            in_audio = true;
            parsed.pts.clear();
            let mut parts = rest.split_whitespace();
            if let Some(port_str) = parts.next() {
                parsed.port = port_str.parse::<u16>().ok();
            }
            let _proto = parts.next();
            for pt in parts {
                parsed.pts.push(pt.to_string());
            }
        } else if line.starts_with("m=") {
            in_audio = false;
        } else if let Some(rest) = line.strip_prefix("c=IN IP4 ") {
            let ip = rest.trim().to_string();
            if in_audio {
                media_ip = Some(ip);
            } else {
                session_ip = Some(ip);
            }
        } else if let Some(dir) = parse_sdp_direction_attr(line) {
            if in_audio {
                media_dir = Some(dir);
            } else {
                session_dir = Some(dir);
            }
        } else if in_audio {
            if let Some(rest) = line.strip_prefix("a=rtpmap:") {
                if let Some((pt, desc)) = rest.split_once(' ') {
                    parsed
                        .rtpmaps
                        .insert(pt.trim().to_string(), desc.trim().to_string());
                }
            } else if let Some(rest) = line.strip_prefix("a=fmtp:") {
                if let Some((pt, params)) = rest.split_once(' ') {
                    parsed
                        .fmtps
                        .insert(pt.trim().to_string(), params.trim().to_string());
                }
            }
        }
    }
    parsed.ip = media_ip.or(session_ip);
    parsed.direction = media_dir.or(session_dir).unwrap_or(SdpDirection::SendRecv);
    parsed
}

fn sdp_codec_desc(parsed: &ParsedSdp, pt: &str) -> String {
    if let Some(desc) = parsed.rtpmaps.get(pt) {
        desc.to_ascii_uppercase()
    } else {
        match pt {
            "8" => "PCMA/8000".to_string(),
            "0" => "PCMU/8000".to_string(),
            _ => String::new(),
        }
    }
}

fn parse_fmtp_kv(fmtp: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in fmtp.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    map
}

fn parse_amr_octet_align(fmtp: Option<&String>) -> bool {
    fmtp.and_then(|s| parse_fmtp_kv(s).get("octet-align").cloned())
        .is_some_and(|v| v == "1")
}

fn parse_amr_max_mode(fmtp: Option<&String>, max_supported: u8) -> u8 {
    let Some(mode_set) = fmtp.and_then(|s| parse_fmtp_kv(s).get("mode-set").cloned()) else {
        return max_supported;
    };
    mode_set
        .split(',')
        .filter_map(|s| s.trim().parse::<u8>().ok())
        .filter(|&m| m <= max_supported)
        .max()
        .unwrap_or(max_supported)
}

fn select_audio_pt<'a>(parsed: &'a ParsedSdp, prefer_wb: bool) -> Option<&'a str> {
    let find_matching = |prefix: &str, require_oa: Option<bool>| -> Option<&'a str> {
        parsed
            .pts
            .iter()
            .find(|pt| {
                let desc = sdp_codec_desc(parsed, pt);
                if !desc.starts_with(prefix) {
                    return false;
                }
                match require_oa {
                    Some(want) => parse_amr_octet_align(parsed.fmtps.get(pt.as_str())) == want,
                    None => true,
                }
            })
            .map(String::as_str)
    };

    if prefer_wb {
        find_matching("AMR-WB/16000", Some(true))
            .or_else(|| find_matching("AMR-WB/16000", Some(false)))
            .or_else(|| find_matching("AMR/8000", Some(true)))
            .or_else(|| find_matching("AMR/8000", Some(false)))
            .or_else(|| find_matching("PCMA/8000", None))
            .or_else(|| find_matching("PCMU/8000", None))
    } else {
        // Respect peer's listed preference order (for answers / 183 / 200 OK).
        for pt in &parsed.pts {
            let desc = sdp_codec_desc(parsed, pt);
            if desc.starts_with("AMR/8000")
                || desc.starts_with("AMR-WB/16000")
                || desc.starts_with("PCMA/8000")
                || desc.starts_with("PCMU/8000")
            {
                return Some(pt.as_str());
            }
        }
        None
    }
}

fn select_dtmf_pt(parsed: &ParsedSdp, target_clock: u32) -> Option<String> {
    let wanted = format!("TELEPHONE-EVENT/{}", target_clock);
    parsed
        .pts
        .iter()
        .find(|pt| sdp_codec_desc(parsed, pt).starts_with(&wanted))
        .cloned()
        .or_else(|| {
            parsed
                .pts
                .iter()
                .find(|pt| sdp_codec_desc(parsed, pt).starts_with("TELEPHONE-EVENT/"))
                .cloned()
        })
}

/// Parse remote SDP into an `RtpConfig` ready for `RtpSession`.
/// When `prefer_wb` is true (answering an offer), matches `build_sdp_answer`.
fn parse_sdp_media(sdp: &str, local_port: u16, prefer_wb: bool) -> Option<RtpConfig> {
    let parsed = parse_sdp_full(sdp);
    let remote_ip = parsed.ip.clone()?;
    let remote_port = parsed.port?;
    if remote_port == 0 {
        return None;
    }

    let pt_str = select_audio_pt(&parsed, prefer_wb)?;
    let payload_type = pt_str.parse::<u8>().ok()?;
    let desc = sdp_codec_desc(&parsed, pt_str);
    let fmtp = parsed.fmtps.get(pt_str);

    let codec = if desc.starts_with("AMR-WB/16000") {
        AudioCodec::AmrWb {
            octet_align: parse_amr_octet_align(fmtp),
            mode: parse_amr_max_mode(fmtp, 8),
        }
    } else if desc.starts_with("AMR/8000") {
        AudioCodec::AmrNb {
            octet_align: parse_amr_octet_align(fmtp),
            mode: parse_amr_max_mode(fmtp, 7),
        }
    } else if desc.starts_with("PCMA/8000") {
        AudioCodec::Pcma
    } else if desc.starts_with("PCMU/8000") {
        AudioCodec::Pcmu
    } else {
        return None;
    };

    let dtmf_payload_type =
        select_dtmf_pt(&parsed, codec.sample_rate_hz()).and_then(|s| s.parse::<u8>().ok());

    Some(RtpConfig {
        remote_ip,
        remote_port,
        local_port,
        payload_type,
        codec,
        dtmf_payload_type,
    })
}

fn make_rtp_log_cb(event_tx: &mpsc::UnboundedSender<SipEvent>) -> LogCallback {
    let tx = event_tx.clone();
    Arc::new(move |msg: String| {
        let _ = tx.send(SipEvent::Log(msg));
    })
}

async fn start_or_update_rtp(
    rtp_arc: &Arc<Mutex<Option<RtpSession>>>,
    cfg: RtpConfig,
    audio_selection: &Arc<Mutex<AudioSelection>>,
    event_tx: &mpsc::UnboundedSender<SipEvent>,
) {
    let unchanged = lock_unpoisoned(rtp_arc)
        .as_ref()
        .is_some_and(|s| s.config() == &cfg);
    if unchanged {
        return;
    }

    // Wait for prior RX/TX tasks and cpal audio thread to drop the UDP socket &
    // microphone/speaker handles before re-opening them.
    let handles = lock_unpoisoned(rtp_arc).take().map(|mut s| s.begin_stop());
    if let Some(h) = handles {
        if let Some(tx_h) = h.tx {
            let _ = tokio::time::timeout(Duration::from_millis(250), tx_h).await;
        }
        if let Some(rx_h) = h.rx {
            let _ = tokio::time::timeout(Duration::from_millis(250), rx_h).await;
        }
        if let Some(audio_h) = h.audio {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = audio_h.join();
            })
            .await;
        }
    }

    let selection = lock_unpoisoned(audio_selection).clone();
    let log_cb = make_rtp_log_cb(event_tx);
    let mut session = RtpSession::new(cfg, log_cb);
    match session.start(selection).await {
        Ok(()) => {
            *lock_unpoisoned(rtp_arc) = Some(session);
        }
        Err(e) => {
            let err = format!("[-] [RTP] Failed to start media session: {}", e);
            log::error!("{}", err);
            let _ = event_tx.send(SipEvent::Log(err));
        }
    }
}

fn stop_rtp(rtp_arc: &Arc<Mutex<Option<RtpSession>>>) {
    if let Some(mut session) = lock_unpoisoned(rtp_arc).take() {
        session.stop();
    }
}

fn is_toll_free(s: &str) -> bool {
    s.starts_with("1800") || s.starts_with("1860") || s.starts_with("1600")
}

fn is_all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_mobile_10(s: &str) -> bool {
    s.len() == 10 && is_all_digits(s) && matches!(s.as_bytes()[0], b'6'..=b'9')
}

fn is_numeric_short_code(dest: &str) -> bool {
    (2..=6).contains(&dest.len()) && is_all_digits(dest)
}

fn encode_sip_user_part(user: &str) -> String {
    user.replace('#', "%23")
}

/// Format dialed numbers for JioFiber landline routing:
/// - Star/hash feature codes (`*67`, `*123#`, `#31#`): preserved verbatim.
/// - Numeric short codes (2–6 digits, e.g. `198`, `199`, `112`, `139`, `1930`): preserved verbatim.
/// - Indian mobile / `+91`- or `91`-prefixed 10-digit subscriber numbers: national `0`-prefixed format.
/// - Toll-free (`1800`/`1860`/`1600`) and already `0`-prefixed numbers: preserved verbatim.
/// - Non-`+91` international numbers: leading `+` preserved.
pub fn format_destination_number(destination: &str) -> String {
    let clean: String = destination
        .chars()
        .filter(|c| c.is_ascii_digit() || matches!(c, '+' | '*' | '#'))
        .collect();
    if clean.is_empty() {
        return clean;
    }
    if clean.contains('*') || clean.contains('#') {
        return clean;
    }
    if let Some(rest) = clean.strip_prefix("+91") {
        if rest.is_empty() {
            return String::new();
        }
        if is_toll_free(rest) {
            return rest.to_string();
        }
        if rest.len() == 10 && is_all_digits(rest) && rest.as_bytes()[0] != b'0' {
            return format!("0{}", rest);
        }
        return rest.to_string();
    }
    if clean.starts_with('+') {
        return clean;
    }
    if is_numeric_short_code(&clean) || is_toll_free(&clean) {
        return clean;
    }
    if is_mobile_10(&clean) {
        return format!("0{}", clean);
    }
    if clean.len() == 12 && clean.starts_with("91") && is_all_digits(&clean[2..]) {
        let rest = &clean[2..];
        if is_toll_free(rest) {
            return rest.to_string();
        }
        if rest.as_bytes()[0] != b'0' {
            return format!("0{}", rest);
        }
        return rest.to_string();
    }
    clean
}

/// Build the outbound SIP Request-URI / To URI for a formatted destination:
/// - Numeric short codes (2–6 digits): append `;user=phone` so the IMS proxy routes them as dial strings.
/// - Star/hash codes: percent-encode `#` as `%23` per RFC 3261 §19.1.2 / §25.1.
/// - Standard numbers: `sip:<dest>@<realm>`.
pub fn build_destination_sip_uri(dest: &str, realm: &str) -> String {
    let user = encode_sip_user_part(dest);
    if is_numeric_short_code(dest) {
        format!("sip:{}@{};user=phone", user, realm)
    } else {
        format!("sip:{}@{}", user, realm)
    }
}

fn sip_instance_value(cfg: &SipConfig) -> String {
    format_jio_sip_instance(&cfg.uuid_value, &cfg.client_mac)
}

fn format_register_contact(cfg: &SipConfig, local_ip: &str, local_sip_port: u16) -> String {
    format!(
        "<sip:{}@{}:{};transport=tls>;+sip.instance=\"{}\"{}",
        cfg.public_user_part(),
        local_ip,
        local_sip_port,
        sip_instance_value(cfg),
        REGISTER_CONTACT_CAPS
    )
}

#[allow(clippy::too_many_arguments)]
fn build_register_msg(
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
    cseq: u32,
    tag: &str,
    call_id: &str,
    expires: u64,
    auth_header: Option<&str>,
) -> String {
    let proxy_host = resolve_proxy_host(cfg);
    let public_uri = cfg.public_sip_uri();
    let contact = format_register_contact(cfg, local_ip, local_sip_port);
    let mut req = format!(
        "REGISTER sip:{proxy}:{pport};transport=tls SIP/2.0\r\n\
         Via: SIP/2.0/TLS {lip}:{lport};branch={branch};rport\r\n\
         {route}\
         From: <{public_uri}>;tag={tag}\r\n\
         To: <{public_uri}>\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} REGISTER\r\n\
         Contact: {contact}\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: {ua}\r\n\
         Expires: {expires}\r\n",
        proxy = proxy_host,
        pport = cfg.proxy_port,
        lip = local_ip,
        lport = local_sip_port,
        branch = new_branch(),
        route = default_route_header(proxy_host, cfg.proxy_port),
        public_uri = public_uri,
        tag = tag,
        cid = call_id,
        cseq = cseq,
        contact = contact,
        ua = USER_AGENT,
        expires = expires,
    );

    if let Some(auth) = auth_header {
        req.push_str(&format!("Authorization: {}\r\n", auth));
    }

    req.push_str("Content-Length: 0\r\n\r\n");
    req
}

fn format_invite_contact(cfg: &SipConfig, local_ip: &str, local_sip_port: u16) -> String {
    format!(
        "<sip:{}@{}:{};transport=tls>;+sip.instance=\"{}\";ob",
        cfg.public_user_part(),
        local_ip,
        local_sip_port,
        sip_instance_value(cfg)
    )
}

fn default_route_header(proxy_host: &str, proxy_port: u16) -> String {
    format!(
        "Route: <sip:{}:{};transport=tls;lr>\r\n",
        proxy_host, proxy_port
    )
}

fn format_route_headers(routes: &[String], proxy_host: &str, proxy_port: u16) -> String {
    if routes.is_empty() {
        default_route_header(proxy_host, proxy_port)
    } else {
        routes
            .iter()
            .map(|r| format!("Route: {}\r\n", r))
            .collect::<String>()
    }
}

fn resolve_proxy_host(cfg: &SipConfig) -> &str {
    if cfg.proxy.parse::<std::net::IpAddr>().is_ok() {
        &cfg.proxy
    } else if cfg.router_ip.parse::<std::net::IpAddr>().is_ok() {
        &cfg.router_ip
    } else {
        "192.168.29.1"
    }
}

fn select_qop(raw_qop: Option<&String>) -> Option<&'static str> {
    let raw = raw_qop?;
    if raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .any(|s| s == "auth")
    {
        Some("auth")
    } else {
        None
    }
}

fn build_digest_auth_header(
    username: &str,
    realm: &str,
    password: &str,
    method: &str,
    uri: &str,
    auth_params: &HashMap<String, String>,
) -> String {
    let nonce = auth_params.get("nonce").map(String::as_str).unwrap_or("");
    let algorithm = auth_params
        .get("algorithm")
        .map(String::as_str)
        .unwrap_or("MD5");
    let qop = select_qop(auth_params.get("qop"));
    let opaque = auth_params.get("opaque").map(String::as_str);

    let (nc, cnonce) = if qop.is_some() {
        (
            Some("00000001"),
            Some(Uuid::new_v4().simple().to_string()[..12].to_string()),
        )
    } else {
        (None, None)
    };

    let resp = digest_md5_response_full(
        username,
        realm,
        password,
        method,
        uri,
        nonce,
        qop,
        nc,
        cnonce.as_deref(),
    );

    let mut hdr = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\", algorithm={}",
        username, realm, nonce, uri, resp, algorithm
    );
    if let (Some(q), Some(n), Some(cn)) = (qop, nc, cnonce.as_deref()) {
        hdr.push_str(&format!(", qop={}, nc={}, cnonce=\"{}\"", q, n, cn));
    }
    if let Some(op) = opaque {
        hdr.push_str(&format!(", opaque=\"{}\"", op));
    }
    hdr
}

fn format_error_detail(msg: &SipMessage) -> String {
    let mut parts: Vec<String> = Vec::new();
    for key in [
        "warning",
        "reason",
        "www-authenticate",
        "proxy-authenticate",
    ] {
        if let Some(v) = msg.headers.get(key) {
            parts.push(format!("{}={}", key, v));
        }
    }
    let body = msg.body.trim();
    if !body.is_empty() {
        let preview = if body.len() <= 160 {
            body
        } else {
            &body[..body.floor_char_boundary(160)]
        };
        parts.push(format!("body={}", preview));
    }
    parts.join(" | ")
}

fn new_branch() -> String {
    format!("z9hG4bK{}", &Uuid::new_v4().simple().to_string()[..12])
}

fn unix_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn format_via_lines_slice(vias: &[String]) -> String {
    vias.iter().map(|v| format!("Via: {}\r\n", v)).collect()
}

fn format_via_lines(msg: &SipMessage) -> String {
    format_via_lines_slice(&get_all_headers(msg, "via"))
}

fn build_response_status(
    msg: &SipMessage,
    code: u16,
    reason: &str,
    to_tag: Option<&str>,
) -> String {
    let raw_to = msg.headers.get("to").map(String::as_str).unwrap_or("");
    let to_hdr = match to_tag {
        Some(tag) => ensure_to_tag(raw_to, tag),
        None => raw_to.to_string(),
    };
    format!(
        "SIP/2.0 {code} {reason}\r\n\
         {via}\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq}\r\n\
         User-Agent: {ua}\r\n\
         Content-Length: 0\r\n\r\n",
        code = code,
        reason = reason,
        via = format_via_lines(msg),
        from = msg.headers.get("from").map(String::as_str).unwrap_or(""),
        to = to_hdr,
        cid = msg.headers.get("call-id").map(String::as_str).unwrap_or(""),
        cseq = msg.headers.get("cseq").map(String::as_str).unwrap_or(""),
        ua = USER_AGENT,
    )
}

fn build_response_200(msg: &SipMessage, contact: Option<&str>, sdp_answer: Option<&str>) -> String {
    build_response_200_with_tag(msg, None, contact, sdp_answer)
}

fn build_response_200_with_tag(
    msg: &SipMessage,
    to_tag: Option<&str>,
    contact: Option<&str>,
    sdp_answer: Option<&str>,
) -> String {
    let raw_to = msg.headers.get("to").map(String::as_str).unwrap_or("");
    let to_hdr = match to_tag {
        Some(tag) => ensure_to_tag(raw_to, tag),
        None => raw_to.to_string(),
    };
    let mut out = format!(
        "SIP/2.0 200 OK\r\n\
         {via}\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq}\r\n",
        via = format_via_lines(msg),
        from = msg.headers.get("from").map(String::as_str).unwrap_or(""),
        to = to_hdr,
        cid = msg.headers.get("call-id").map(String::as_str).unwrap_or(""),
        cseq = msg.headers.get("cseq").map(String::as_str).unwrap_or(""),
    );
    if let Some(c) = contact {
        out.push_str(&format!("Contact: {}\r\n", c));
    }
    out.push_str(&format!(
        "Allow: {}\r\nSupported: {}\r\nUser-Agent: {}\r\n",
        ALLOW_METHODS, SUPPORTED_TAGS, USER_AGENT
    ));
    if let Some(sdp) = sdp_answer {
        out.push_str(&format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{}",
            sdp.len(),
            sdp
        ));
    } else {
        out.push_str("Content-Length: 0\r\n\r\n");
    }
    out
}

fn build_incoming_180(call: &CallInfo, contact: &str) -> String {
    let mut out = format!(
        "SIP/2.0 180 Ringing\r\n\
         {via}\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq}\r\n\
         Contact: {contact}\r\n",
        via = format_via_lines_slice(&call.incoming_invite_via),
        from = call.incoming_invite_from,
        to = call.incoming_invite_to,
        cid = call.call_id,
        cseq = call.incoming_invite_cseq,
        contact = contact,
    );
    if call.incoming_require_100rel {
        out.push_str(&format!(
            "Require: 100rel\r\nRSeq: {}\r\n",
            call.incoming_rseq
        ));
    }
    out.push_str(&format!(
        "Allow: {}\r\nSupported: {}\r\nUser-Agent: {}\r\nContent-Length: 0\r\n\r\n",
        ALLOW_METHODS, SUPPORTED_TAGS, USER_AGENT
    ));
    out
}

fn build_incoming_200(call: &CallInfo, contact: &str, sdp_body: &str) -> String {
    let mut out = format!(
        "SIP/2.0 200 OK\r\n\
         {via}\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq}\r\n\
         Contact: {contact}\r\n",
        via = format_via_lines_slice(&call.incoming_invite_via),
        from = call.incoming_invite_from,
        to = call.incoming_invite_to,
        cid = call.call_id,
        cseq = call.incoming_invite_cseq,
        contact = contact,
    );
    if let Some(ref se) = call.incoming_session_expires {
        if call.incoming_require_timer {
            out.push_str("Require: timer\r\n");
        }
        out.push_str(&format!("Session-Expires: {}\r\n", se));
    }
    out.push_str(&format!(
        "Allow: {}\r\nSupported: {}\r\nUser-Agent: {}\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{}",
        ALLOW_METHODS,
        SUPPORTED_TAGS,
        USER_AGENT,
        sdp_body.len(),
        sdp_body
    ));
    out
}

fn build_incoming_final_error(call: &CallInfo, code: u16, reason: &str) -> String {
    format!(
        "SIP/2.0 {code} {reason}\r\n\
         {via}\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq}\r\n\
         User-Agent: {ua}\r\n\
         Content-Length: 0\r\n\r\n",
        code = code,
        reason = reason,
        via = format_via_lines_slice(&call.incoming_invite_via),
        from = call.incoming_invite_from,
        to = call.incoming_invite_to,
        cid = call.call_id,
        cseq = call.incoming_invite_cseq,
        ua = USER_AGENT,
    )
}

async fn send_sip(writer: &Arc<AsyncMutex<Option<TlsWriter>>>, raw: &str) -> Result<()> {
    log::info!(
        "[SIP >>> SEND {} bytes]\n{}",
        raw.len(),
        raw.trim_end_matches(['\r', '\n'])
    );
    let mut guard = writer.lock().await;
    let w = guard
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("SIP TLS connection is closed"))?;
    w.write_all(raw.as_bytes())
        .await
        .context("Writing SIP message over TLS")?;
    w.flush().await.context("Flushing SIP TLS stream")?;
    Ok(())
}

enum StopCmd {
    /// Immediate teardown (used when replacing a stale client during reconnect).
    Abort,
    /// Graceful teardown: hang up any active call and send de-REGISTER (Expires: 0)
    /// if registered, then notify completion.
    Graceful(tokio::sync::oneshot::Sender<()>),
}

enum SipMsgOutcome {
    None,
    Registered(u64),
    RegisterFailed,
    DeregisterDone,
}

// ─── SIP client ───────────────────────────────────────────────────────────────

pub struct SipClient {
    cfg: SipConfig,
    local_ip: String,
    local_sip_port: u16,
    cseq: u32,
    tag: String,
    call_id: String,
    event_tx: mpsc::UnboundedSender<SipEvent>,
    calls: CallMap,
    rtp_session: Arc<Mutex<Option<RtpSession>>>,
    audio_selection: Arc<Mutex<AudioSelection>>,
    writer: Arc<AsyncMutex<Option<TlsWriter>>>,
    stop_tx: Arc<Mutex<Option<tokio::sync::oneshot::Sender<StopCmd>>>>,
}

impl SipClient {
    pub fn new(
        cfg: SipConfig,
        event_tx: mpsc::UnboundedSender<SipEvent>,
        audio_selection: Arc<Mutex<AudioSelection>>,
    ) -> Self {
        let local_ip = "0.0.0.0".to_string();
        let tag = Uuid::new_v4().to_string().replace('-', "")[..8].to_string();
        let call_id = format!("{}@{}", Uuid::new_v4().simple(), local_ip);

        SipClient {
            cfg,
            local_ip,
            local_sip_port: 0,
            cseq: 0,
            tag,
            call_id,
            event_tx,
            calls: Arc::new(Mutex::new(HashMap::new())),
            rtp_session: Arc::new(Mutex::new(None)),
            audio_selection,
            writer: Arc::new(AsyncMutex::new(None)),
            stop_tx: Arc::new(Mutex::new(None)),
        }
    }

    /// Apply updated mic/speaker selection immediately (even mid-call).
    pub fn update_audio_selection(&self, selection: AudioSelection) {
        *lock_unpoisoned(&self.audio_selection) = selection.clone();
        if let Some(ref rtp) = *lock_unpoisoned(&self.rtp_session) {
            rtp.switch_devices(selection);
        }
    }

    /// Update microphone mute state immediately without restarting audio streams.
    pub fn set_muted(&self, muted: bool) {
        lock_unpoisoned(&self.audio_selection).muted = muted;
        if let Some(ref rtp) = *lock_unpoisoned(&self.rtp_session) {
            rtp.set_muted(muted);
        }
    }

    fn proxy_host(&self) -> &str {
        resolve_proxy_host(&self.cfg)
    }

    fn proxy_addr(&self) -> String {
        format!("{}:{}", self.proxy_host(), self.cfg.proxy_port)
    }

    fn log(&self, msg: impl Into<String>) {
        let msg = msg.into();
        log::info!("{}", msg);
        let _ = self.event_tx.send(SipEvent::Log(msg));
    }

    fn emit(&self, evt: SipEvent) {
        let _ = self.event_tx.send(evt);
    }

    fn build_register(&mut self, auth_header: Option<&str>) -> String {
        self.cseq += 1;
        build_register_msg(
            &self.cfg,
            &self.local_ip,
            self.local_sip_port,
            self.cseq,
            &self.tag,
            &self.call_id,
            DEFAULT_REGISTER_EXPIRES_SECS,
            auth_header,
        )
    }

    /// Start the SIP client: open TLS connection to port 5068, send REGISTER, start listen loop.
    pub async fn start(&mut self) -> Result<()> {
        let proxy_host = self.proxy_host().to_string();
        let proxy_addr = self.proxy_addr();

        self.log(format!("[*] Connecting SIPoTLS to {}…", proxy_addr));
        let tcp = tokio::time::timeout(SIP_CONNECT_TIMEOUT, TcpStream::connect(&proxy_addr))
            .await
            .with_context(|| format!("Timed out connecting to {}", proxy_addr))?
            .with_context(|| format!("TCP connect to {}", proxy_addr))?;
        let local_addr = tcp.local_addr().context("Reading local socket address")?;
        self.local_ip = local_addr.ip().to_string();
        self.local_sip_port = local_addr.port();
        self.call_id = format!("{}@{}", Uuid::new_v4().simple(), self.local_ip);

        let native_connector = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .build()
            .context("Building TLS connector")?;
        let tls_connector = tokio_native_tls::TlsConnector::from(native_connector);

        let tls_stream =
            tokio::time::timeout(SIP_TLS_TIMEOUT, tls_connector.connect(&proxy_host, tcp))
                .await
                .with_context(|| format!("Timed out during TLS handshake with {}", proxy_addr))?
                .with_context(|| format!("TLS handshake with {}", proxy_addr))?;

        self.log(format!(
            "[+] SIPoTLS connected ({}:{} → {})",
            self.local_ip, self.local_sip_port, proxy_addr
        ));

        let (mut reader, writer) = tokio::io::split(tls_stream);
        *self.writer.lock().await = Some(writer);

        // Send initial REGISTER
        self.emit(SipEvent::StateChanged(SipState::Registering));
        let reg = self.build_register(None);
        send_sip(&self.writer, &reg).await?;
        self.log(format!(
            "[*] REGISTER sent to {} (+sip.instance=\"{}\")…",
            proxy_addr,
            sip_instance_value(&self.cfg)
        ));

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<StopCmd>();
        *lock_unpoisoned(&self.stop_tx) = Some(stop_tx);

        // Clone everything needed for the listen loop task
        let writer_clone = Arc::clone(&self.writer);
        let event_tx = self.event_tx.clone();
        let calls_arc = Arc::clone(&self.calls);
        let rtp_arc = Arc::clone(&self.rtp_session);
        let audio_sel_arc = Arc::clone(&self.audio_selection);
        let cfg = self.cfg.clone();
        let local_ip = self.local_ip.clone();
        let local_sip_port = self.local_sip_port;
        let mut cseq = self.cseq;
        let tag = self.tag.clone();
        let call_id = self.call_id.clone();

        tokio::spawn(async move {
            let mut stop_rx = Some(stop_rx);
            let mut read_buf = vec![0u8; 8192];
            let mut stream_buf: Vec<u8> = Vec::new();
            let mut reg_auth_retries: u32 = 0;
            let mut registered = false;
            let mut deregistering = false;
            let mut dereg_done_tx: Option<tokio::sync::oneshot::Sender<()>> = None;
            let mut reg_refresh_secs: u64 = (DEFAULT_REGISTER_EXPIRES_SECS * 4) / 5;
            let reg_sleep = tokio::time::sleep(Duration::from_secs(reg_refresh_secs));
            tokio::pin!(reg_sleep);
            let dereg_sleep = tokio::time::sleep(Duration::from_secs(86400));
            tokio::pin!(dereg_sleep);

            loop {
                tokio::select! {
                    stop_result = async {
                        match stop_rx.as_mut() {
                            Some(rx) => rx.await,
                            None => std::future::pending().await,
                        }
                    } => {
                        stop_rx = None;
                        match stop_result {
                            Ok(StopCmd::Abort) => {
                                log::info!("SIP listen loop stopping (abort requested)");
                                break;
                            }
                            Ok(StopCmd::Graceful(done_tx)) => {
                                log::info!("SIP listen loop stopping (graceful disconnect requested)");
                                let mut send_failed = false;
                                let actions = take_all_call_teardown_actions(&calls_arc, &cfg, &local_ip, local_sip_port);
                                stop_rtp(&rtp_arc);
                                for (kind, raw) in actions {
                                    match tokio::time::timeout(DEREGISTER_TIMEOUT, send_sip(&writer_clone, &raw)).await {
                                        Ok(Ok(())) => {
                                            let msg = format!("[*] {} sent before disconnect", kind);
                                            log::info!("{}", msg);
                                            let _ = event_tx.send(SipEvent::Log(msg));
                                        }
                                        Ok(Err(e)) => {
                                            log::warn!("Failed to send {} on disconnect: {}", kind, e);
                                            send_failed = true;
                                        }
                                        Err(_) => {
                                            log::warn!("Timed out sending {} on disconnect", kind);
                                            send_failed = true;
                                        }
                                    }
                                }

                                if registered && !send_failed {
                                    deregistering = true;
                                    reg_auth_retries = 0;
                                    cseq += 1;
                                    let dereg = build_register_msg(
                                        &cfg,
                                        &local_ip,
                                        local_sip_port,
                                        cseq,
                                        &tag,
                                        &call_id,
                                        0,
                                        None,
                                    );
                                    match tokio::time::timeout(DEREGISTER_TIMEOUT, send_sip(&writer_clone, &dereg)).await {
                                        Ok(Ok(())) => {
                                            let msg = "[*] Sending de-REGISTER (Expires: 0)…".to_string();
                                            log::info!("{}", msg);
                                            let _ = event_tx.send(SipEvent::Log(msg));
                                            dereg_done_tx = Some(done_tx);
                                            dereg_sleep.as_mut().reset(tokio::time::Instant::now() + DEREGISTER_TIMEOUT);
                                            continue;
                                        }
                                        Ok(Err(e)) => {
                                            log::warn!("Failed to send de-REGISTER: {}", e);
                                        }
                                        Err(_) => {
                                            log::warn!("Timed out sending de-REGISTER");
                                        }
                                    }
                                }
                                let _ = done_tx.send(());
                                break;
                            }
                            Err(_) => {
                                log::info!("SIP listen loop stopping (client dropped)");
                                break;
                            }
                        }
                    }
                    _ = &mut dereg_sleep, if deregistering => {
                        let msg = "[!] De-REGISTER timed out; closing connection.".to_string();
                        log::warn!("{}", msg);
                        let _ = event_tx.send(SipEvent::Log(msg));
                        break;
                    }
                    _ = &mut reg_sleep, if !deregistering => {
                        cseq += 1;
                        reg_auth_retries = 0;
                        let req = build_register_msg(
                            &cfg,
                            &local_ip,
                            local_sip_port,
                            cseq,
                            &tag,
                            &call_id,
                            DEFAULT_REGISTER_EXPIRES_SECS,
                            None,
                        );
                        if let Err(e) = send_sip(&writer_clone, &req).await {
                            log::error!("SIP re-REGISTER failed: {}", e);
                            stop_rtp(&rtp_arc);
                            let _ = event_tx.send(SipEvent::Error(format!("SIP re-REGISTER failed: {}", e)));
                            let _ = event_tx.send(SipEvent::StateChanged(SipState::Offline));
                            break;
                        }
                        let _ = event_tx.send(SipEvent::Log("[*] Refreshed SIP REGISTER".to_string()));
                        reg_sleep.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(reg_refresh_secs));
                    }
                    result = reader.read(&mut read_buf) => {
                        match result {
                            Ok(0) => {
                                if deregistering {
                                    log::info!("SIP TLS connection closed by remote host during de-REGISTER");
                                } else {
                                    log::warn!("SIP TLS connection closed by remote host");
                                    stop_rtp(&rtp_arc);
                                    let _ = event_tx.send(SipEvent::Error("SIP TLS connection closed by router".to_string()));
                                    let _ = event_tx.send(SipEvent::StateChanged(SipState::Offline));
                                }
                                break;
                            }
                            Ok(len) => {
                                if stream_buf.len().saturating_add(len) > MAX_SIP_BUFFER_BYTES {
                                    log::error!("SIP stream buffer exceeded {} bytes", MAX_SIP_BUFFER_BYTES);
                                    if !deregistering {
                                        stop_rtp(&rtp_arc);
                                        let _ = event_tx.send(SipEvent::Error("SIP receive buffer overflow".to_string()));
                                        let _ = event_tx.send(SipEvent::StateChanged(SipState::Offline));
                                    }
                                    break;
                                }
                                stream_buf.extend_from_slice(&read_buf[..len]);
                                let mut done_dereg = false;
                                loop {
                                    match extract_next_sip_message(&mut stream_buf) {
                                        Ok(Some(raw)) => {
                                            log::info!(
                                                "[SIP <<< RECV {} bytes]\n{}",
                                                raw.len(),
                                                raw.trim_end_matches(['\r', '\n'])
                                            );
                                            let msg = parse_sip_message(&raw);
                                            log_parsed_sip_message(&msg);
                                            let outcome = handle_sip_message(
                                                msg,
                                                &writer_clone,
                                                &cfg,
                                                &local_ip,
                                                local_sip_port,
                                                &mut cseq,
                                                &mut reg_auth_retries,
                                                deregistering,
                                                &tag,
                                                &call_id,
                                                &calls_arc,
                                                &rtp_arc,
                                                &audio_sel_arc,
                                                &event_tx,
                                            ).await;
                                            match outcome {
                                                SipMsgOutcome::Registered(exp_secs) => {
                                                    registered = true;
                                                    reg_refresh_secs = ((exp_secs * 4) / 5).max(60);
                                                    reg_sleep.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(reg_refresh_secs));
                                                }
                                                SipMsgOutcome::RegisterFailed => {
                                                    registered = false;
                                                }
                                                SipMsgOutcome::DeregisterDone => {
                                                    done_dereg = true;
                                                    break;
                                                }
                                                SipMsgOutcome::None => {}
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(e) => {
                                            log::error!("SIP framing error: {}", e);
                                            if !deregistering {
                                                stop_rtp(&rtp_arc);
                                                let _ = event_tx.send(SipEvent::Error(e.to_string()));
                                                let _ = event_tx.send(SipEvent::StateChanged(SipState::Offline));
                                            }
                                            done_dereg = true;
                                            break;
                                        }
                                    }
                                }
                                if done_dereg {
                                    break;
                                }
                            }
                            Err(e) => {
                                if deregistering {
                                    log::info!("SIP recv error during de-REGISTER: {}", e);
                                } else {
                                    log::error!("SIP recv error: {}", e);
                                    stop_rtp(&rtp_arc);
                                    let _ = event_tx.send(SipEvent::Error(format!("SIP recv error: {}", e)));
                                    let _ = event_tx.send(SipEvent::StateChanged(SipState::Offline));
                                }
                                break;
                            }
                        }
                    }
                }
            }
            stop_rtp(&rtp_arc);
            *writer_clone.lock().await = None;
            if let Some(done_tx) = dereg_done_tx {
                let _ = done_tx.send(());
            }
        });

        Ok(())
    }

    /// Place an outgoing call. When another confirmed call is active, it is
    /// automatically placed on hold first (`re-INVITE a=sendonly`).
    pub async fn call(&self, destination: &str) -> Result<()> {
        let dest = format_destination_number(destination);
        if dest.is_empty() {
            anyhow::bail!("Invalid destination number: '{}'", destination);
        }

        // Reject if at capacity or an incoming call is currently ringing.
        let to_hold: Vec<u64> = {
            let guard = lock_unpoisoned(&self.calls);
            if guard
                .values()
                .any(|c| c.state == CallDialogState::IncomingRinging)
            {
                anyhow::bail!("Answer or decline the incoming call first");
            }
            if guard.len() >= MAX_CONCURRENT_CALLS {
                anyhow::bail!("Maximum concurrent calls ({}) reached", MAX_CONCURRENT_CALLS);
            }
            if guard
                .values()
                .any(|c| matches!(c.state, CallDialogState::Calling | CallDialogState::Early))
            {
                anyhow::bail!("Wait for the current outgoing call to connect first");
            }
            guard
                .values()
                .filter(|c| c.state == CallDialogState::Confirmed && !c.local_hold)
                .map(|c| c.leg_id)
                .collect()
        };

        for leg_id in to_hold {
            self.set_leg_hold(leg_id, true).await?;
        }

        let req_uri = build_destination_sip_uri(&dest, &self.cfg.realm);
        let local_uri = self.cfg.public_sip_uri();
        let ts = unix_timestamp();
        let (call_id, req, leg_id) = {
            let mut guard = lock_unpoisoned(&self.calls);
            if guard.len() >= MAX_CONCURRENT_CALLS {
                anyhow::bail!("Maximum concurrent calls ({}) reached", MAX_CONCURRENT_CALLS);
            }
            let local_rtp_port = allocate_rtp_port(&guard);
            let leg_id = next_leg_id();
            let call_id = format!("{}@{}", Uuid::new_v4().simple(), self.local_ip);
            let call = CallInfo {
                leg_id,
                direction: CallDirection::Outgoing,
                call_id: call_id.clone(),
                remote_number: dest.clone(),
                remote_cnap: None,
                remote_display: dest.clone(),
                req_uri: req_uri.clone(),
                local_uri,
                remote_uri: req_uri.clone(),
                from_tag: Uuid::new_v4().simple().to_string()[..8].to_string(),
                to_tag: None,
                remote_contact: None,
                record_routes: Vec::new(),
                cseq: 100,
                invite_cseq: 100,
                invite_branch: new_branch(),
                auth_sent: false,
                state: CallDialogState::Calling,
                local_hold: false,
                remote_hold: false,
                pending_reinvite: None,
                local_rtp_port,
                sdp_sess_id: ts,
                sdp_sess_ver: ts,
                incoming_invite_via: Vec::new(),
                incoming_invite_from: String::new(),
                incoming_invite_to: String::new(),
                incoming_invite_cseq: String::new(),
                incoming_invite_branch: None,
                incoming_sdp_offer: None,
                incoming_require_100rel: false,
                incoming_rseq: 0,
                incoming_session_expires: None,
                incoming_require_timer: false,
                negotiated_rtp: None,
            };
            let req = build_invite_msg(&call, &self.cfg, &self.local_ip, self.local_sip_port, None);
            guard.insert(call_id.clone(), call);
            (call_id, req, leg_id)
        };

        if let Err(e) = send_sip(&self.writer, &req).await {
            lock_unpoisoned(&self.calls).remove(&call_id);
            sync_active_rtp(
                &self.calls,
                &self.rtp_session,
                &self.audio_selection,
                &self.event_tx,
            )
            .await;
            emit_calls_state(&self.calls, &self.event_tx);
            return Err(e);
        }
        self.log(format!(
            "[>] INVITE sent [leg {}] for {} ({})",
            leg_id, dest, req_uri
        ));
        emit_calls_state(&self.calls, &self.event_tx);
        Ok(())
    }

    /// Answer an incoming ringing call (legacy single-call helper).
    #[allow(dead_code)]
    pub async fn answer(&self) -> Result<()> {
        let leg_id = lock_unpoisoned(&self.calls)
            .values()
            .find(|c| {
                c.direction == CallDirection::Incoming
                    && c.state == CallDialogState::IncomingRinging
            })
            .map(|c| c.leg_id)
            .ok_or_else(|| anyhow::anyhow!("No incoming call to answer"))?;
        self.answer_leg(leg_id).await
    }

    /// Answer a specific incoming ringing leg with `200 OK` and an SDP answer (or offer if offerless).
    /// Any currently active confirmed leg is automatically placed on hold first.
    pub async fn answer_leg(&self, leg_id: u64) -> Result<()> {
        let to_hold: Vec<u64> = {
            let guard = lock_unpoisoned(&self.calls);
            guard
                .values()
                .filter(|c| {
                    c.leg_id != leg_id && c.state == CallDialogState::Confirmed && !c.local_hold
                })
                .map(|c| c.leg_id)
                .collect()
        };
        for active_id in to_hold {
            if let Err(e) = self.set_leg_hold(active_id, true).await {
                self.log(format!(
                    "[!] Failed to put leg {} on hold before answering: {}",
                    active_id, e
                ));
            }
        }

        let (call_id, ok_msg, has_neg) = {
            let mut guard = lock_unpoisoned(&self.calls);
            let Some(call) = find_call_mut_by_leg(&mut guard, leg_id) else {
                anyhow::bail!("No incoming call to answer");
            };
            if call.direction != CallDirection::Incoming
                || call.state != CallDialogState::IncomingRinging
            {
                anyhow::bail!("Call leg {} is not ringing", leg_id);
            }
            call.sdp_sess_ver += 1;
            let (sdp, neg, remote_hold) = match call.incoming_sdp_offer.as_deref() {
                Some(offer) if !offer.trim().is_empty() => {
                    let parsed = parse_sdp_full(offer);
                    let remote_hold =
                        matches!(parsed.direction, SdpDirection::SendOnly | SdpDirection::Inactive);
                    let ans_dir = SdpDirection::answer_for_offer(parsed.direction, false);
                    let sdp = build_sdp_answer_with_dir(
                        offer,
                        &self.local_ip,
                        call.local_rtp_port,
                        call.sdp_sess_id,
                        call.sdp_sess_ver,
                        ans_dir,
                    );
                    let neg = parse_sdp_media(offer, call.local_rtp_port, true);
                    (sdp, neg, remote_hold)
                }
                _ => (
                    build_sdp_offer_with_dir(
                        &self.local_ip,
                        call.local_rtp_port,
                        call.sdp_sess_id,
                        call.sdp_sess_ver,
                        SdpDirection::SendRecv,
                    ),
                    call.negotiated_rtp.clone(),
                    false,
                ),
            };
            if let Some(ref n) = neg {
                call.negotiated_rtp = Some(n.clone());
            }
            call.local_hold = false;
            call.remote_hold = remote_hold;
            let contact = format_invite_contact(&self.cfg, &self.local_ip, self.local_sip_port);
            call.state = CallDialogState::Confirmed;
            (
                call.call_id.clone(),
                build_incoming_200(call, &contact, &sdp),
                neg.is_some(),
            )
        };

        if let Err(e) = send_sip(&self.writer, &ok_msg).await {
            lock_unpoisoned(&self.calls).remove(&call_id);
            sync_active_rtp(
                &self.calls,
                &self.rtp_session,
                &self.audio_selection,
                &self.event_tx,
            )
            .await;
            emit_calls_state(&self.calls, &self.event_tx);
            return Err(e);
        }
        self.log(format!(
            "[+] Answered incoming call [leg {}] (200 OK sent)",
            leg_id
        ));
        if has_neg {
            sync_active_rtp(
                &self.calls,
                &self.rtp_session,
                &self.audio_selection,
                &self.event_tx,
            )
            .await;
        } else {
            self.log("[!] No remote SDP offer yet — waiting for ACK/UPDATE SDP to start audio");
        }
        emit_calls_state(&self.calls, &self.event_tx);
        self.emit(SipEvent::CallConnected);
        Ok(())
    }

    /// Reject an incoming ringing call (legacy single-call helper).
    #[allow(dead_code)]
    pub async fn reject(&self) -> Result<()> {
        let leg_id = lock_unpoisoned(&self.calls)
            .values()
            .find(|c| {
                c.direction == CallDirection::Incoming
                    && c.state == CallDialogState::IncomingRinging
            })
            .map(|c| c.leg_id);
        match leg_id {
            Some(id) => self.reject_leg(id).await,
            None => Ok(()),
        }
    }

    /// Reject a specific incoming ringing leg with `603 Decline`.
    pub async fn reject_leg(&self, leg_id: u64) -> Result<()> {
        let decline_msg = {
            let mut guard = lock_unpoisoned(&self.calls);
            let Some(cid) = guard
                .iter()
                .find(|(_, c)| {
                    c.leg_id == leg_id
                        && c.direction == CallDirection::Incoming
                        && c.state == CallDialogState::IncomingRinging
                })
                .map(|(k, _)| k.clone())
            else {
                return Ok(());
            };
            let call = guard.remove(&cid).expect("leg exists");
            build_incoming_final_error(&call, 603, "Decline")
        };

        let res = send_sip(&self.writer, &decline_msg).await;
        sync_active_rtp(
            &self.calls,
            &self.rtp_session,
            &self.audio_selection,
            &self.event_tx,
        )
        .await;
        emit_calls_state(&self.calls, &self.event_tx);
        if lock_unpoisoned(&self.calls).is_empty() {
            self.emit(SipEvent::CallEnded);
        }
        res?;
        self.log(format!(
            "[*] Incoming call [leg {}] rejected (603 Decline sent)",
            leg_id
        ));
        Ok(())
    }

    /// Hang up the currently active (unheld) leg, or the only leg if one exists.
    pub async fn hangup(&self) -> Result<()> {
        let target = {
            let guard = lock_unpoisoned(&self.calls);
            guard
                .values()
                .find(|c| c.is_audio_active())
                .or_else(|| {
                    guard
                        .values()
                        .find(|c| matches!(c.state, CallDialogState::Calling | CallDialogState::Early))
                })
                .or_else(|| guard.values().max_by_key(|c| c.leg_id))
                .map(|c| c.leg_id)
        };
        match target {
            Some(id) => self.hangup_leg(id).await,
            None => Ok(()),
        }
    }

    /// Hang up a specific call leg (`BYE`, `CANCEL`, or `603 Decline` depending on state).
    pub async fn hangup_leg(&self, leg_id: u64) -> Result<()> {
        let (call_id_opt, action) = {
            let mut guard = lock_unpoisoned(&self.calls);
            let Some(call) = find_call_mut_by_leg(&mut guard, leg_id) else {
                return Ok(());
            };
            let cid = call.call_id.clone();
            let act = match call.state {
                CallDialogState::Confirmed => {
                    call.cseq += 1;
                    call.state = CallDialogState::Terminating;
                    call.pending_reinvite = None;
                    let bye = build_bye_msg(call, &self.cfg, &self.local_ip, self.local_sip_port);
                    Some(("BYE", bye, false))
                }
                CallDialogState::Calling | CallDialogState::Early => {
                    call.state = CallDialogState::Terminating;
                    let cancel =
                        build_cancel_msg(call, &self.cfg, &self.local_ip, self.local_sip_port);
                    Some(("CANCEL", cancel, false))
                }
                CallDialogState::IncomingRinging => {
                    let decline = build_incoming_final_error(call, 603, "Decline");
                    guard.remove(&cid);
                    Some(("603 Decline", decline, true))
                }
                CallDialogState::Terminating => None,
            };
            (Some(cid), act)
        };

        if let Some((kind, raw, ended_locally)) = action {
            if let Err(e) = send_sip(&self.writer, &raw).await {
                if let Some(cid) = call_id_opt {
                    lock_unpoisoned(&self.calls).remove(&cid);
                }
                sync_active_rtp(
                    &self.calls,
                    &self.rtp_session,
                    &self.audio_selection,
                    &self.event_tx,
                )
                .await;
                emit_calls_state(&self.calls, &self.event_tx);
                if lock_unpoisoned(&self.calls).is_empty() {
                    self.emit(SipEvent::CallEnded);
                }
                return Err(e);
            }
            self.log(format!("[*] {} sent [leg {}]", kind, leg_id));
            sync_active_rtp(
                &self.calls,
                &self.rtp_session,
                &self.audio_selection,
                &self.event_tx,
            )
            .await;
            emit_calls_state(&self.calls, &self.event_tx);
            if ended_locally && lock_unpoisoned(&self.calls).is_empty() {
                self.emit(SipEvent::CallEnded);
            }
        }

        Ok(())
    }

    /// Put a confirmed leg on local hold (`hold = true`, `a=sendonly`/`a=inactive`)
    /// or resume it (`hold = false`, `a=sendrecv`).
    ///
    /// Resuming a held leg automatically places any other active confirmed leg
    /// on local hold first so the single audio path always matches UI state.
    pub async fn set_leg_hold(&self, leg_id: u64, hold: bool) -> Result<()> {
        if !hold {
            let other_active: Vec<u64> = {
                let guard = lock_unpoisoned(&self.calls);
                let Some(target) = guard.values().find(|c| c.leg_id == leg_id) else {
                    anyhow::bail!("Call leg {} not found", leg_id);
                };
                if target.state != CallDialogState::Confirmed {
                    anyhow::bail!("Call leg {} is not connected", leg_id);
                }
                if target.pending_reinvite.is_some() {
                    anyhow::bail!("Hold/resume already in progress on leg {}", leg_id);
                }
                if !target.local_hold {
                    return Ok(());
                }
                guard
                    .values()
                    .filter(|c| {
                        c.leg_id != leg_id
                            && c.state == CallDialogState::Confirmed
                            && !c.local_hold
                    })
                    .map(|c| c.leg_id)
                    .collect()
            };

            for other_id in other_active {
                self.send_leg_hold_inner(other_id, true).await?;
            }
        }

        self.send_leg_hold_inner(leg_id, hold).await
    }

    async fn send_leg_hold_inner(&self, leg_id: u64, hold: bool) -> Result<()> {
        let (call_id, reinvite_raw, dir) = {
            let mut guard = lock_unpoisoned(&self.calls);
            let Some(call) = find_call_mut_by_leg(&mut guard, leg_id) else {
                anyhow::bail!("Call leg {} not found", leg_id);
            };
            if call.state != CallDialogState::Confirmed {
                anyhow::bail!("Call leg {} is not connected", leg_id);
            }
            if call.pending_reinvite.is_some() {
                anyhow::bail!("Hold/resume already in progress on leg {}", leg_id);
            }
            if call.local_hold == hold {
                return Ok(());
            }

            let prev_hold = call.local_hold;
            call.local_hold = hold;
            call.cseq += 1;
            call.sdp_sess_ver += 1;
            let branch = new_branch();
            let dir = if hold {
                if call.remote_hold {
                    SdpDirection::Inactive
                } else {
                    SdpDirection::SendOnly
                }
            } else {
                SdpDirection::SendRecv
            };
            call.pending_reinvite = Some(PendingReInvite {
                cseq: call.cseq,
                branch: branch.clone(),
                target_local_hold: hold,
                prev_local_hold: prev_hold,
                auth_sent: false,
            });
            let raw = build_reinvite_msg(
                call,
                &self.cfg,
                &self.local_ip,
                self.local_sip_port,
                call.cseq,
                &branch,
                dir,
                None,
            );
            (call.call_id.clone(), raw, dir)
        };

        if let Err(e) = send_sip(&self.writer, &reinvite_raw).await {
            if let Some(call) = lock_unpoisoned(&self.calls).get_mut(&call_id) {
                if let Some(pending) = call.pending_reinvite.take() {
                    call.local_hold = pending.prev_local_hold;
                }
            }
            sync_active_rtp(
                &self.calls,
                &self.rtp_session,
                &self.audio_selection,
                &self.event_tx,
            )
            .await;
            emit_calls_state(&self.calls, &self.event_tx);
            return Err(e);
        }

        self.log(format!(
            "[*] re-INVITE ({}) sent [leg {}] ({})",
            if hold { "HOLD" } else { "RESUME" },
            leg_id,
            dir.as_attr()
        ));
        sync_active_rtp(
            &self.calls,
            &self.rtp_session,
            &self.audio_selection,
            &self.event_tx,
        )
        .await;
        emit_calls_state(&self.calls, &self.event_tx);
        Ok(())
    }

    /// Swap between one active confirmed leg and one locally held confirmed leg.
    pub async fn swap_calls(&self) -> Result<()> {
        let (to_hold, to_resume) = {
            let guard = lock_unpoisoned(&self.calls);
            let active = guard
                .values()
                .find(|c| c.state == CallDialogState::Confirmed && !c.local_hold)
                .map(|c| c.leg_id);
            let held = guard
                .values()
                .find(|c| c.state == CallDialogState::Confirmed && c.local_hold)
                .map(|c| c.leg_id);
            match (active, held) {
                (Some(a), Some(h)) => (a, h),
                _ => anyhow::bail!("Swap requires one active call and one held call"),
            }
        };

        self.log(format!(
            "[*] Swapping calls: holding leg {}, resuming leg {}",
            to_hold, to_resume
        ));
        self.send_leg_hold_inner(to_hold, true).await?;
        if let Err(e) = self.send_leg_hold_inner(to_resume, false).await {
            self.log(format!(
                "[-] Failed to resume leg {} during swap: {}",
                to_resume, e
            ));
            return Err(e);
        }
        Ok(())
    }

    /// Gracefully tear down all active calls, send de-REGISTER (`Expires: 0`) if registered,
    /// and stop the SIP listen loop within `DEREGISTER_TIMEOUT`.
    pub async fn disconnect(&self) {
        let done_rx = lock_unpoisoned(&self.stop_tx).take().map(|tx| {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let _ = tx.send(StopCmd::Graceful(done_tx));
            done_rx
        });
        if let Some(rx) = done_rx {
            if tokio::time::timeout(DEREGISTER_TIMEOUT + Duration::from_millis(500), rx)
                .await
                .is_err()
            {
                log::warn!("SIP graceful disconnect timed out");
            }
        }
        stop_rtp(&self.rtp_session);
        *self.writer.lock().await = None;
    }

    /// Stop SIP client immediately without sending BYE/de-REGISTER or emitting Offline
    /// (used when replacing a stale client during reconnect).
    pub fn stop_silent(&self) {
        if let Some(tx) = lock_unpoisoned(&self.stop_tx).take() {
            let _ = tx.send(StopCmd::Abort);
        }
        stop_rtp(&self.rtp_session);
        if let Ok(mut w) = self.writer.try_lock() {
            *w = None;
        }
    }
}

fn take_all_call_teardown_actions(
    calls_arc: &CallMap,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
) -> Vec<(&'static str, String)> {
    let drained: Vec<CallInfo> = {
        let mut guard = lock_unpoisoned(calls_arc);
        guard.drain().map(|(_, c)| c).collect()
    };
    let mut actions = Vec::new();
    for call in drained {
        match call.state {
            CallDialogState::Confirmed => {
                let mut bye_call = call;
                bye_call.cseq += 1;
                actions.push((
                    "BYE",
                    build_bye_msg(&bye_call, cfg, local_ip, local_sip_port),
                ));
            }
            CallDialogState::Calling | CallDialogState::Early => {
                actions.push((
                    "CANCEL",
                    build_cancel_msg(&call, cfg, local_ip, local_sip_port),
                ));
            }
            CallDialogState::IncomingRinging => {
                actions.push((
                    "603 Decline",
                    build_incoming_final_error(&call, 603, "Decline"),
                ));
            }
            CallDialogState::Terminating => {}
        }
    }
    actions
}

// ─── SIP message dispatcher (runs inside the listen loop task) ───────────────

#[allow(clippy::too_many_arguments)]
async fn handle_sip_message(
    msg: SipMessage,
    writer: &Arc<AsyncMutex<Option<TlsWriter>>>,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
    cseq: &mut u32,
    reg_auth_retries: &mut u32,
    deregistering: bool,
    tag: &str,
    call_id: &str,
    calls_arc: &CallMap,
    rtp_arc: &Arc<Mutex<Option<RtpSession>>>,
    audio_selection: &Arc<Mutex<AudioSelection>>,
    event_tx: &mpsc::UnboundedSender<SipEvent>,
) -> SipMsgOutcome {
    let log = |msg: &str| {
        log::info!("{}", msg);
        let _ = event_tx.send(SipEvent::Log(msg.to_string()));
    };
    let emit = |e: SipEvent| {
        let _ = event_tx.send(e);
    };
    let public_uri = cfg.public_sip_uri();

    if deregistering {
        if let Some(code) = msg.status_code {
            let (_, cseq_meth) =
                extract_cseq(msg.headers.get("cseq").map(String::as_str).unwrap_or(""));
            if cseq_meth == "REGISTER" {
                match code {
                    401 => {
                        if *reg_auth_retries >= MAX_REGISTER_AUTH_RETRIES {
                            log("[-] De-REGISTER 401 auth failed repeatedly — closing connection.");
                            return SipMsgOutcome::DeregisterDone;
                        }
                        if let Some(www_auth) = msg.headers.get("www-authenticate").cloned() {
                            *reg_auth_retries += 1;
                            log("[*] De-REGISTER 401 — sending authenticated de-REGISTER…");
                            let auth_params = parse_auth_header(&www_auth);
                            let auth_realm = auth_params
                                .get("realm")
                                .cloned()
                                .unwrap_or_else(|| cfg.realm.clone());
                            *cseq += 1;
                            let uri = format!("sip:{}", auth_realm);
                            let auth_header = build_digest_auth_header(
                                &cfg.username,
                                &auth_realm,
                                &cfg.password,
                                "REGISTER",
                                &uri,
                                &auth_params,
                            );
                            let req = build_register_msg(
                                cfg,
                                local_ip,
                                local_sip_port,
                                *cseq,
                                tag,
                                call_id,
                                0,
                                Some(&auth_header),
                            );
                            match tokio::time::timeout(DEREGISTER_TIMEOUT, send_sip(writer, &req))
                                .await
                            {
                                Ok(Ok(())) => return SipMsgOutcome::None,
                                Ok(Err(e)) => {
                                    log(&format!("[-] Failed to send auth de-REGISTER: {}", e));
                                    return SipMsgOutcome::DeregisterDone;
                                }
                                Err(_) => {
                                    log("[-] Timed out sending auth de-REGISTER");
                                    return SipMsgOutcome::DeregisterDone;
                                }
                            }
                        }
                        return SipMsgOutcome::DeregisterDone;
                    }
                    200 => {
                        log("[+] SIP de-registered.");
                        return SipMsgOutcome::DeregisterDone;
                    }
                    c if c >= 300 => {
                        let detail = format_error_detail(&msg);
                        log(&format!(
                            "[*] De-REGISTER response: {} {}{}",
                            c,
                            msg.status_text,
                            if detail.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", detail)
                            }
                        ));
                        return SipMsgOutcome::DeregisterDone;
                    }
                    _ => {}
                }
            }
        }
        return SipMsgOutcome::None;
    }

    match msg.status_code {
        Some(code) => {
            let (cseq_num, cseq_meth) =
                extract_cseq(msg.headers.get("cseq").map(String::as_str).unwrap_or(""));
            let resp_call_id = msg.headers.get("call-id").map(String::as_str).unwrap_or("");

            match cseq_meth.as_str() {
                "REGISTER" => match code {
                    401 => {
                        if *reg_auth_retries >= MAX_REGISTER_AUTH_RETRIES {
                            log("[-] REGISTER 401 auth failed repeatedly — stopping retries.");
                            emit(SipEvent::StateChanged(SipState::Offline));
                            emit(SipEvent::Error(
                                "401 Unauthorized (check credentials)".to_string(),
                            ));
                            return SipMsgOutcome::RegisterFailed;
                        }
                        if let Some(www_auth) = msg.headers.get("www-authenticate").cloned() {
                            *reg_auth_retries += 1;
                            log(&format!("[*] 401 challenge: {}", www_auth));
                            log("[*] 401 — sending authenticated REGISTER…");
                            let auth_params = parse_auth_header(&www_auth);
                            let auth_realm = auth_params
                                .get("realm")
                                .cloned()
                                .unwrap_or_else(|| cfg.realm.clone());
                            *cseq += 1;
                            let uri = format!("sip:{}", auth_realm);
                            let auth_header = build_digest_auth_header(
                                &cfg.username,
                                &auth_realm,
                                &cfg.password,
                                "REGISTER",
                                &uri,
                                &auth_params,
                            );
                            let req = build_register_msg(
                                cfg,
                                local_ip,
                                local_sip_port,
                                *cseq,
                                tag,
                                call_id,
                                DEFAULT_REGISTER_EXPIRES_SECS,
                                Some(&auth_header),
                            );
                            if let Err(e) = send_sip(writer, &req).await {
                                log(&format!("[-] Failed to send auth REGISTER: {}", e));
                            }
                        }
                    }
                    200 => {
                        *reg_auth_retries = 0;
                        let expires = msg
                            .headers
                            .get("expires")
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .filter(|&v| v > 0)
                            .unwrap_or(DEFAULT_REGISTER_EXPIRES_SECS);
                        log("[+] SIP Registered! Landline is online.");
                        emit(SipEvent::StateChanged(SipState::Online));
                        return SipMsgOutcome::Registered(expires);
                    }
                    c if c >= 300 => {
                        let detail = format_error_detail(&msg);
                        log(&format!(
                            "[-] REGISTER Error: {} {}{}",
                            c,
                            msg.status_text,
                            if detail.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", detail)
                            }
                        ));
                        emit(SipEvent::StateChanged(SipState::Offline));
                        emit(SipEvent::Error(format!("{} {}", c, msg.status_text)));
                        return SipMsgOutcome::RegisterFailed;
                    }
                    _ => {}
                },

                "INVITE" => match code {
                    100 => {
                        log("[~] 100 Trying");
                    }
                    180 | 183 => {
                        log(&format!("[~] {} {}", code, msg.status_text));
                        let (prack_opt, early_rtp) = {
                            let mut call_guard = lock_unpoisoned(calls_arc);
                            if let Some(call) = call_guard.get_mut(resp_call_id) {
                                update_dialog_headers(call, &msg);
                                if call.state == CallDialogState::Calling {
                                    call.state = CallDialogState::Early;
                                }
                                let neg = if !msg.body.trim().is_empty() {
                                    let parsed =
                                        parse_sdp_media(&msg.body, call.local_rtp_port, false);
                                    if let Some(ref n) = parsed {
                                        call.negotiated_rtp = Some(n.clone());
                                    }
                                    parsed
                                } else {
                                    None
                                };
                                let req_hdr = msg
                                    .headers
                                    .get("require")
                                    .map(|s| s.to_ascii_lowercase())
                                    .unwrap_or_default();
                                let prack = if req_hdr.contains("100rel") {
                                    msg.headers.get("rseq").map(|rseq| {
                                        call.cseq += 1;
                                        build_prack_msg(
                                            call,
                                            cfg,
                                            local_ip,
                                            local_sip_port,
                                            rseq.trim(),
                                            cseq_num,
                                        )
                                    })
                                } else {
                                    None
                                };
                                (prack, neg)
                            } else {
                                (None, None)
                            }
                        };
                        if let Some(rtp_cfg) = early_rtp {
                            log(&format!(
                                "[*] Early SDP negotiated: {}:{} ({})",
                                rtp_cfg.remote_ip,
                                rtp_cfg.remote_port,
                                rtp_cfg.codec.display_name()
                            ));
                        }
                        sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx).await;
                        emit_calls_state(calls_arc, event_tx);
                        if let Some(prack) = prack_opt {
                            if let Err(e) = send_sip(writer, &prack).await {
                                log(&format!("[-] Failed to send PRACK: {}", e));
                            } else {
                                log("[*] PRACK sent");
                            }
                        }
                    }
                    200 => {
                        enum Invite200Outcome {
                            Initial {
                                ack: String,
                                bye_if_race: Option<String>,
                                has_neg: bool,
                            },
                            ReInvite {
                                leg_id: u64,
                                ack: String,
                                local_hold: bool,
                                remote_hold: bool,
                            },
                        }
                        let outcome = {
                            let mut call_guard = lock_unpoisoned(calls_arc);
                            if let Some(call) = call_guard.get_mut(resp_call_id) {
                                update_dialog_headers(call, &msg);
                                let parsed_dir = if !msg.body.trim().is_empty() {
                                    let p = parse_sdp_full(&msg.body);
                                    if let Some(n) =
                                        parse_sdp_media(&msg.body, call.local_rtp_port, false)
                                    {
                                        call.negotiated_rtp = Some(n);
                                    }
                                    Some(p.direction)
                                } else {
                                    None
                                };
                                let is_reinvite = call
                                    .pending_reinvite
                                    .as_ref()
                                    .is_some_and(|p| p.cseq == cseq_num);
                                if is_reinvite {
                                    let pending = call.pending_reinvite.take().unwrap();
                                    call.local_hold = pending.target_local_hold;
                                    if let Some(dir) = parsed_dir {
                                        call.remote_hold = matches!(dir, SdpDirection::Inactive)
                                            || (!call.local_hold
                                                && matches!(dir, SdpDirection::SendOnly));
                                    }
                                    let ack = build_ack_2xx_msg_with_cseq(
                                        call,
                                        cfg,
                                        local_ip,
                                        local_sip_port,
                                        pending.cseq,
                                    );
                                    Some(Invite200Outcome::ReInvite {
                                        leg_id: call.leg_id,
                                        ack,
                                        local_hold: call.local_hold,
                                        remote_hold: call.remote_hold,
                                    })
                                } else {
                                    if let Some(dir) = parsed_dir {
                                        call.remote_hold = matches!(
                                            dir,
                                            SdpDirection::SendOnly | SdpDirection::Inactive
                                        );
                                    }
                                    let was_terminating =
                                        call.state == CallDialogState::Terminating;
                                    let ack =
                                        build_ack_2xx_msg(call, cfg, local_ip, local_sip_port);
                                    let has_neg = call.negotiated_rtp.is_some();
                                    let bye_if_race = if was_terminating {
                                        call.cseq += 1;
                                        Some(build_bye_msg(call, cfg, local_ip, local_sip_port))
                                    } else {
                                        call.state = CallDialogState::Confirmed;
                                        None
                                    };
                                    Some(Invite200Outcome::Initial {
                                        ack,
                                        bye_if_race,
                                        has_neg,
                                    })
                                }
                            } else {
                                None
                            }
                        };

                        match outcome {
                            Some(Invite200Outcome::ReInvite {
                                leg_id,
                                ack,
                                local_hold,
                                remote_hold,
                            }) => {
                                if let Err(e) = send_sip(writer, &ack).await {
                                    log(&format!("[-] Failed to send re-INVITE ACK: {}", e));
                                }
                                log(&format!(
                                    "[+] re-INVITE 200 OK [leg {}] (local_hold={}, remote_hold={})",
                                    leg_id, local_hold, remote_hold
                                ));
                                sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx)
                                    .await;
                                emit_calls_state(calls_arc, event_tx);
                            }
                            Some(Invite200Outcome::Initial {
                                ack,
                                bye_if_race,
                                has_neg,
                            }) => {
                                log("[+] Call connected (200 OK)!");
                                if let Err(e) = send_sip(writer, &ack).await {
                                    log(&format!("[-] Failed to send ACK: {}", e));
                                }
                                if let Some(bye) = bye_if_race {
                                    log("[*] 200 OK raced with hangup — sending BYE");
                                    if send_sip(writer, &bye).await.is_err() {
                                        lock_unpoisoned(calls_arc).remove(resp_call_id);
                                        sync_active_rtp(
                                            calls_arc,
                                            rtp_arc,
                                            audio_selection,
                                            event_tx,
                                        )
                                        .await;
                                        emit_calls_state(calls_arc, event_tx);
                                        if lock_unpoisoned(calls_arc).is_empty() {
                                            emit(SipEvent::CallEnded);
                                        }
                                    }
                                } else {
                                    if !has_neg {
                                        log("[!] Call connected but no remote SDP negotiated yet");
                                    }
                                    sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx)
                                        .await;
                                    emit_calls_state(calls_arc, event_tx);
                                    emit(SipEvent::CallConnected);
                                }
                            }
                            None => {}
                        }
                    }
                    401 | 407 => {
                        let hdr_name = if code == 407 {
                            "proxy-authenticate"
                        } else {
                            "www-authenticate"
                        };
                        let auth_raw = msg.headers.get(hdr_name).cloned();
                        let to_hdr_raw = msg.headers.get("to").cloned();

                        enum AuthRetry {
                            ReInvite {
                                ack: String,
                                inv: Option<String>,
                                leg_id: u64,
                            },
                            Initial {
                                ack: String,
                                inv: Option<String>,
                            },
                        }

                        let retry = {
                            let mut call_guard = lock_unpoisoned(calls_arc);
                            if let Some(call) = call_guard.get_mut(resp_call_id) {
                                let is_reinvite = call
                                    .pending_reinvite
                                    .as_ref()
                                    .is_some_and(|p| p.cseq == cseq_num);
                                if is_reinvite {
                                    let mut pending = call.pending_reinvite.take().unwrap();
                                    let ack = build_ack_non2xx_msg_with_tx(
                                        call,
                                        cfg,
                                        local_ip,
                                        local_sip_port,
                                        to_hdr_raw
                                            .as_deref()
                                            .unwrap_or(&format!("<{}>", call.remote_uri)),
                                        cseq_num,
                                        &pending.branch,
                                    );
                                    let inv = if !pending.auth_sent {
                                        if let Some(raw) = auth_raw {
                                            pending.auth_sent = true;
                                            call.cseq += 1;
                                            pending.cseq = call.cseq;
                                            pending.branch = new_branch();
                                            let params = parse_auth_header(&raw);
                                            let auth_realm = params
                                                .get("realm")
                                                .cloned()
                                                .unwrap_or_else(|| cfg.realm.clone());
                                            let target = call
                                                .remote_contact
                                                .as_deref()
                                                .unwrap_or(&call.req_uri);
                                            let auth_val = build_digest_auth_header(
                                                &cfg.username,
                                                &auth_realm,
                                                &cfg.password,
                                                "INVITE",
                                                target,
                                                &params,
                                            );
                                            let auth_hdr_line = if code == 407 {
                                                format!("Proxy-Authorization: {}", auth_val)
                                            } else {
                                                format!("Authorization: {}", auth_val)
                                            };
                                            let dir = if pending.target_local_hold {
                                                if call.remote_hold {
                                                    SdpDirection::Inactive
                                                } else {
                                                    SdpDirection::SendOnly
                                                }
                                            } else {
                                                SdpDirection::SendRecv
                                            };
                                            let raw_inv = build_reinvite_msg(
                                                call,
                                                cfg,
                                                local_ip,
                                                local_sip_port,
                                                pending.cseq,
                                                &pending.branch,
                                                dir,
                                                Some(&auth_hdr_line),
                                            );
                                            call.pending_reinvite = Some(pending);
                                            Some(raw_inv)
                                        } else {
                                            call.local_hold = pending.prev_local_hold;
                                            None
                                        }
                                    } else {
                                        call.local_hold = pending.prev_local_hold;
                                        None
                                    };
                                    Some(AuthRetry::ReInvite {
                                        ack,
                                        inv,
                                        leg_id: call.leg_id,
                                    })
                                } else {
                                    let ack = build_ack_non2xx_msg(
                                        call,
                                        cfg,
                                        local_ip,
                                        local_sip_port,
                                        to_hdr_raw
                                            .as_deref()
                                            .unwrap_or(&format!("<{}>", call.remote_uri)),
                                        cseq_num,
                                    );
                                    let inv = if !call.auth_sent {
                                        if let Some(raw) = auth_raw {
                                            call.auth_sent = true;
                                            call.cseq += 1;
                                            call.invite_cseq = call.cseq;
                                            call.invite_branch = new_branch();
                                            let params = parse_auth_header(&raw);
                                            let auth_realm = params
                                                .get("realm")
                                                .cloned()
                                                .unwrap_or_else(|| cfg.realm.clone());
                                            let auth_val = build_digest_auth_header(
                                                &cfg.username,
                                                &auth_realm,
                                                &cfg.password,
                                                "INVITE",
                                                &call.req_uri,
                                                &params,
                                            );
                                            let auth_hdr_line = if code == 407 {
                                                format!("Proxy-Authorization: {}", auth_val)
                                            } else {
                                                format!("Authorization: {}", auth_val)
                                            };
                                            Some(build_invite_msg(
                                                call,
                                                cfg,
                                                local_ip,
                                                local_sip_port,
                                                Some(&auth_hdr_line),
                                            ))
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    };
                                    Some(AuthRetry::Initial { ack, inv })
                                }
                            } else {
                                None
                            }
                        };

                        match retry {
                            Some(AuthRetry::ReInvite { ack, inv, leg_id }) => {
                                let _ = send_sip(writer, &ack).await;
                                if let Some(raw_inv) = inv {
                                    log(&format!(
                                        "[*] {} on re-INVITE [leg {}] — retrying with auth…",
                                        code, leg_id
                                    ));
                                    if let Err(e) = send_sip(writer, &raw_inv).await {
                                        log(&format!(
                                            "[-] Failed to send auth re-INVITE [leg {}]: {}",
                                            leg_id, e
                                        ));
                                        if let Some(c) =
                                            lock_unpoisoned(calls_arc).get_mut(resp_call_id)
                                        {
                                            if let Some(p) = c.pending_reinvite.take() {
                                                c.local_hold = p.prev_local_hold;
                                            }
                                        }
                                        sync_active_rtp(
                                            calls_arc,
                                            rtp_arc,
                                            audio_selection,
                                            event_tx,
                                        )
                                        .await;
                                        emit_calls_state(calls_arc, event_tx);
                                    }
                                } else {
                                    log(&format!(
                                        "[-] re-INVITE auth failed [leg {}]: {} {}",
                                        leg_id, code, msg.status_text
                                    ));
                                    sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx)
                                        .await;
                                    emit_calls_state(calls_arc, event_tx);
                                }
                            }
                            Some(AuthRetry::Initial { ack, inv }) => {
                                let _ = send_sip(writer, &ack).await;
                                if let Some(raw_inv) = inv {
                                    log(&format!("[*] {} — sending authenticated INVITE…", code));
                                    if let Err(e) = send_sip(writer, &raw_inv).await {
                                        log(&format!("[-] Failed to send auth INVITE: {}", e));
                                        lock_unpoisoned(calls_arc).remove(resp_call_id);
                                        sync_active_rtp(
                                            calls_arc,
                                            rtp_arc,
                                            audio_selection,
                                            event_tx,
                                        )
                                        .await;
                                        emit_calls_state(calls_arc, event_tx);
                                        emit(SipEvent::Error(format!("Auth INVITE failed: {}", e)));
                                    }
                                } else {
                                    lock_unpoisoned(calls_arc).remove(resp_call_id);
                                    sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx)
                                        .await;
                                    emit_calls_state(calls_arc, event_tx);
                                    emit(SipEvent::Error(format!("{} {}", code, msg.status_text)));
                                }
                            }
                            None => {}
                        }
                    }
                    c if c >= 300 => {
                        let to_hdr_raw = msg.headers.get("to").cloned();
                        enum ErrOutcome {
                            ReInvite { leg_id: u64, ack: String },
                            Initial { ack: String },
                        }
                        let err_outcome = {
                            let mut guard = lock_unpoisoned(calls_arc);
                            if let Some(call) = guard.get_mut(resp_call_id) {
                                let is_reinvite = call
                                    .pending_reinvite
                                    .as_ref()
                                    .is_some_and(|p| p.cseq == cseq_num);
                                if is_reinvite {
                                    let pending = call.pending_reinvite.take().unwrap();
                                    call.local_hold = pending.prev_local_hold;
                                    let ack = build_ack_non2xx_msg_with_tx(
                                        call,
                                        cfg,
                                        local_ip,
                                        local_sip_port,
                                        to_hdr_raw
                                            .as_deref()
                                            .unwrap_or(&format!("<{}>", call.remote_uri)),
                                        cseq_num,
                                        &pending.branch,
                                    );
                                    Some(ErrOutcome::ReInvite {
                                        leg_id: call.leg_id,
                                        ack,
                                    })
                                } else {
                                    let ack = build_ack_non2xx_msg(
                                        call,
                                        cfg,
                                        local_ip,
                                        local_sip_port,
                                        to_hdr_raw
                                            .as_deref()
                                            .unwrap_or(&format!("<{}>", call.remote_uri)),
                                        cseq_num,
                                    );
                                    guard.remove(resp_call_id);
                                    Some(ErrOutcome::Initial { ack })
                                }
                            } else {
                                None
                            }
                        };

                        match err_outcome {
                            Some(ErrOutcome::ReInvite { leg_id, ack }) => {
                                let _ = send_sip(writer, &ack).await;
                                let detail = format_error_detail(&msg);
                                log(&format!(
                                    "[-] re-INVITE rejected [leg {}]: {} {}{}",
                                    leg_id,
                                    c,
                                    msg.status_text,
                                    if detail.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" ({})", detail)
                                    }
                                ));
                                sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx)
                                    .await;
                                emit_calls_state(calls_arc, event_tx);
                                emit(SipEvent::Error(format!(
                                    "Hold/resume rejected: {} {}",
                                    c, msg.status_text
                                )));
                            }
                            Some(ErrOutcome::Initial { ack }) => {
                                let _ = send_sip(writer, &ack).await;
                                sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx)
                                    .await;
                                emit_calls_state(calls_arc, event_tx);
                                if c == 487 {
                                    log("[*] Call cancelled (487 Request Terminated)");
                                    if lock_unpoisoned(calls_arc).is_empty() {
                                        emit(SipEvent::CallEnded);
                                    }
                                } else {
                                    let detail = format_error_detail(&msg);
                                    if detail.is_empty() {
                                        log(&format!("[-] SIP Error: {} {}", c, msg.status_text));
                                    } else {
                                        log(&format!(
                                            "[-] SIP Error: {} {} ({})",
                                            c, msg.status_text, detail
                                        ));
                                    }
                                    emit(SipEvent::Error(format!("{} {}", c, msg.status_text)));
                                }
                            }
                            None => return SipMsgOutcome::None,
                        }
                    }
                    _ => {}
                },

                "BYE" => {
                    log(&format!("[*] BYE response: {} {}", code, msg.status_text));
                    let matched_call = lock_unpoisoned(calls_arc).remove(resp_call_id).is_some();
                    if matched_call {
                        sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx).await;
                        emit_calls_state(calls_arc, event_tx);
                        if lock_unpoisoned(calls_arc).is_empty() {
                            emit(SipEvent::CallEnded);
                        }
                    }
                }

                "CANCEL" => {
                    log(&format!(
                        "[*] CANCEL response: {} {}",
                        code, msg.status_text
                    ));
                    if code >= 400 {
                        let matched_call =
                            lock_unpoisoned(calls_arc).remove(resp_call_id).is_some();
                        if matched_call {
                            sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx).await;
                            emit_calls_state(calls_arc, event_tx);
                            if lock_unpoisoned(calls_arc).is_empty() {
                                emit(SipEvent::CallEnded);
                            }
                        }
                    }
                }

                "PRACK" => {
                    log(&format!("[*] PRACK response: {} {}", code, msg.status_text));
                }

                _ => {}
            }
        }

        // ── Incoming request ──────────────────────────────────────────
        None => match msg.method.as_deref() {
            Some("UPDATE") => {
                let req_call_id = msg.headers.get("call-id").map(String::as_str).unwrap_or("");
                let (local_tag, sdp_answer, mismatch) = {
                    let mut guard = lock_unpoisoned(calls_arc);
                    match guard.get_mut(req_call_id) {
                        Some(call) => {
                            if let Some(contact_hdr) = msg.headers.get("contact") {
                                let uri = extract_uri_from_header(contact_hdr);
                                if !uri.is_empty() {
                                    call.remote_contact = Some(uri);
                                }
                            }
                            let answer = if !msg.body.trim().is_empty() {
                                let parsed = parse_sdp_full(&msg.body);
                                let ans_dir =
                                    SdpDirection::answer_for_offer(parsed.direction, call.local_hold);
                                if call.state == CallDialogState::IncomingRinging {
                                    call.incoming_sdp_offer = Some(msg.body.clone());
                                }
                                call.remote_hold = matches!(
                                    parsed.direction,
                                    SdpDirection::SendOnly | SdpDirection::Inactive
                                );
                                let neg = parse_sdp_media(&msg.body, call.local_rtp_port, true);
                                if let Some(ref n) = neg {
                                    call.negotiated_rtp = Some(n.clone());
                                }
                                call.sdp_sess_ver += 1;
                                Some(build_sdp_answer_with_dir(
                                    &msg.body,
                                    local_ip,
                                    call.local_rtp_port,
                                    call.sdp_sess_id,
                                    call.sdp_sess_ver,
                                    ans_dir,
                                ))
                            } else {
                                None
                            };
                            (Some(call.from_tag.clone()), answer, false)
                        }
                        None => (None, None, true),
                    }
                };
                if mismatch {
                    log(&format!(
                        "[*] Ignoring UPDATE for unknown/inactive Call-ID: {} — replying 481",
                        req_call_id
                    ));
                    let resp =
                        build_response_status(&msg, 481, "Call/Transaction Does Not Exist", None);
                    let _ = send_sip(writer, &resp).await;
                    return SipMsgOutcome::None;
                }
                let contact = format_invite_contact(cfg, local_ip, local_sip_port);
                if let Some(ref ans) = sdp_answer {
                    log(&format!(
                        "[*] UPDATE with SDP offer — replying 200 OK with SDP answer ({} bytes)",
                        ans.len()
                    ));
                } else {
                    log("[*] UPDATE received — replying 200 OK");
                }
                let ok = build_response_200_with_tag(
                    &msg,
                    local_tag.as_deref(),
                    Some(&contact),
                    sdp_answer.as_deref(),
                );
                if let Err(e) = send_sip(writer, &ok).await {
                    log(&format!("[-] Failed to reply to UPDATE: {}", e));
                }
                sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx).await;
                emit_calls_state(calls_arc, event_tx);
            }

            Some("BYE") => {
                let req_call_id = msg.headers.get("call-id").map(String::as_str).unwrap_or("");
                let matched = lock_unpoisoned(calls_arc)
                    .remove(req_call_id)
                    .map(|c| (c.leg_id, c.from_tag));
                if let Some((leg_id, local_tag)) = matched {
                    log(&format!(
                        "[*] Remote party hung up [leg {}] (BYE received).",
                        leg_id
                    ));
                    let ok = build_response_200_with_tag(&msg, Some(&local_tag), None, None);
                    if let Err(e) = send_sip(writer, &ok).await {
                        log(&format!("[-] Failed to send 200 OK for BYE: {}", e));
                    }
                    sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx).await;
                    emit_calls_state(calls_arc, event_tx);
                    if lock_unpoisoned(calls_arc).is_empty() {
                        emit(SipEvent::CallEnded);
                    }
                } else {
                    log(&format!(
                        "[*] Ignoring BYE for unknown/inactive Call-ID: {} — replying 481",
                        req_call_id
                    ));
                    let resp =
                        build_response_status(&msg, 481, "Call/Transaction Does Not Exist", None);
                    let _ = send_sip(writer, &resp).await;
                }
            }

            Some("CANCEL") => {
                let req_call_id = msg.headers.get("call-id").map(String::as_str).unwrap_or("");
                enum CancelAction {
                    CancelRinging {
                        leg_id: u64,
                        local_tag: String,
                        invite_487: String,
                    },
                    LateCancel {
                        local_tag: String,
                    },
                    Unknown,
                }
                let action = {
                    let mut guard = lock_unpoisoned(calls_arc);
                    match guard.get(req_call_id) {
                        Some(call) if call.direction == CallDirection::Incoming => {
                            if call.state == CallDialogState::IncomingRinging {
                                let leg_id = call.leg_id;
                                let local_tag = call.from_tag.clone();
                                let invite_487 =
                                    build_incoming_final_error(call, 487, "Request Terminated");
                                guard.remove(req_call_id);
                                CancelAction::CancelRinging {
                                    leg_id,
                                    local_tag,
                                    invite_487,
                                }
                            } else {
                                CancelAction::LateCancel {
                                    local_tag: call.from_tag.clone(),
                                }
                            }
                        }
                        _ => CancelAction::Unknown,
                    }
                };

                match action {
                    CancelAction::CancelRinging {
                        leg_id,
                        local_tag,
                        invite_487,
                    } => {
                        let ok = build_response_200_with_tag(&msg, Some(&local_tag), None, None);
                        if let Err(e) = send_sip(writer, &ok).await {
                            log(&format!("[-] Failed to send 200 OK for CANCEL: {}", e));
                        }
                        if let Err(e) = send_sip(writer, &invite_487).await {
                            log(&format!(
                                "[-] Failed to send 487 for cancelled INVITE: {}",
                                e
                            ));
                        }
                        log(&format!(
                            "[*] Incoming call [leg {}] cancelled by remote party.",
                            leg_id
                        ));
                        sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx).await;
                        emit_calls_state(calls_arc, event_tx);
                        if lock_unpoisoned(calls_arc).is_empty() {
                            emit(SipEvent::CallEnded);
                        }
                    }
                    CancelAction::LateCancel { local_tag } => {
                        log("[*] CANCEL arrived after call was answered — replying 200 OK to CANCEL");
                        let ok = build_response_200_with_tag(&msg, Some(&local_tag), None, None);
                        let _ = send_sip(writer, &ok).await;
                    }
                    CancelAction::Unknown => {
                        log(&format!(
                            "[*] Ignoring CANCEL for unknown Call-ID: {} — replying 481",
                            req_call_id
                        ));
                        let resp = build_response_status(
                            &msg,
                            481,
                            "Call/Transaction Does Not Exist",
                            None,
                        );
                        let _ = send_sip(writer, &resp).await;
                    }
                }
            }

            Some("ACK") => {
                let req_call_id = msg.headers.get("call-id").map(String::as_str).unwrap_or("");
                let (confirmed, ack_rtp) = {
                    let mut guard = lock_unpoisoned(calls_arc);
                    match guard.get_mut(req_call_id) {
                        Some(c) if c.state == CallDialogState::Confirmed => {
                            let neg = if !msg.body.trim().is_empty() {
                                let p = parse_sdp_full(&msg.body);
                                c.remote_hold = matches!(
                                    p.direction,
                                    SdpDirection::SendOnly | SdpDirection::Inactive
                                );
                                let n = parse_sdp_media(&msg.body, c.local_rtp_port, false);
                                if let Some(ref cfg) = n {
                                    c.negotiated_rtp = Some(cfg.clone());
                                }
                                n
                            } else {
                                None
                            };
                            (true, neg)
                        }
                        _ => (false, None),
                    }
                };
                if confirmed {
                    if let Some(rtp_cfg) = ack_rtp {
                        log(&format!(
                            "[+] ACK received with SDP: {}:{} ({})",
                            rtp_cfg.remote_ip,
                            rtp_cfg.remote_port,
                            rtp_cfg.codec.display_name()
                        ));
                    } else {
                        log("[+] ACK received — call dialog established.");
                    }
                    sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx).await;
                    emit_calls_state(calls_arc, event_tx);
                }
            }

            Some("PRACK") => {
                let req_call_id = msg.headers.get("call-id").map(String::as_str).unwrap_or("");
                let local_tag = {
                    let mut guard = lock_unpoisoned(calls_arc);
                    match guard.get_mut(req_call_id) {
                        Some(call) => {
                            if !msg.body.trim().is_empty()
                                && call.state == CallDialogState::IncomingRinging
                            {
                                call.incoming_sdp_offer = Some(msg.body.clone());
                            }
                            Some(call.from_tag.clone())
                        }
                        None => None,
                    }
                };
                let contact = format_invite_contact(cfg, local_ip, local_sip_port);
                let ok =
                    build_response_200_with_tag(&msg, local_tag.as_deref(), Some(&contact), None);
                log("[*] PRACK received — replying 200 OK");
                if let Err(e) = send_sip(writer, &ok).await {
                    log(&format!("[-] Failed to reply to PRACK: {}", e));
                }
            }

            Some("INVITE") => {
                let call_id_hdr = msg.headers.get("call-id").cloned().unwrap_or_default();
                let to_hdr = msg.headers.get("to").cloned().unwrap_or_default();
                let from_hdr = msg.headers.get("from").cloned().unwrap_or_default();
                let cseq_hdr = msg.headers.get("cseq").cloned().unwrap_or_default();
                let (cseq_num, _) = extract_cseq(&cseq_hdr);
                let has_to_tag = extract_tag(&to_hdr).is_some();

                enum InviteAction {
                    Retransmit180(String),
                    IgnoreTerminating,
                    ReInvite {
                        leg_id: u64,
                        local_tag: String,
                        rtp_port: u16,
                        sess_id: u64,
                        sess_ver: u64,
                        ans_dir: SdpDirection,
                        remote_hold: bool,
                    },
                    Busy,
                    NewIncoming {
                        leg_id: u64,
                        caller: String,
                        display_name: Option<String>,
                        ringing: String,
                        is_call_waiting: bool,
                    },
                }

                let action = {
                    let mut guard = lock_unpoisoned(calls_arc);
                    if let Some(call) = guard.get_mut(&call_id_hdr) {
                        if !has_to_tag && call.state == CallDialogState::IncomingRinging {
                            let contact = format_invite_contact(cfg, local_ip, local_sip_port);
                            InviteAction::Retransmit180(build_incoming_180(call, &contact))
                        } else if !has_to_tag && call.state == CallDialogState::Terminating {
                            InviteAction::IgnoreTerminating
                        } else {
                            if let Some(contact_hdr) = msg.headers.get("contact") {
                                let uri = extract_uri_from_header(contact_hdr);
                                if !uri.is_empty() {
                                    call.remote_contact = Some(uri);
                                }
                            }
                            call.sdp_sess_ver += 1;
                            let (ans_dir, remote_hold) = if !msg.body.trim().is_empty() {
                                let parsed = parse_sdp_full(&msg.body);
                                let rh = matches!(
                                    parsed.direction,
                                    SdpDirection::SendOnly | SdpDirection::Inactive
                                );
                                call.remote_hold = rh;
                                let ad = SdpDirection::answer_for_offer(
                                    parsed.direction,
                                    call.local_hold,
                                );
                                let n = parse_sdp_media(&msg.body, call.local_rtp_port, true);
                                if let Some(ref cfg) = n {
                                    call.negotiated_rtp = Some(cfg.clone());
                                }
                                (ad, rh)
                            } else {
                                let ad = if call.local_hold {
                                    SdpDirection::SendOnly
                                } else {
                                    SdpDirection::SendRecv
                                };
                                (ad, call.remote_hold)
                            };
                            InviteAction::ReInvite {
                                leg_id: call.leg_id,
                                local_tag: call.from_tag.clone(),
                                rtp_port: call.local_rtp_port,
                                sess_id: call.sdp_sess_id,
                                sess_ver: call.sdp_sess_ver,
                                ans_dir,
                                remote_hold,
                            }
                        }
                    } else if guard.len() >= MAX_CONCURRENT_CALLS
                        || guard
                            .values()
                            .any(|c| c.state == CallDialogState::IncomingRinging)
                    {
                        InviteAction::Busy
                    } else {
                        let is_call_waiting = !guard.is_empty();
                        let local_rtp_port = allocate_rtp_port(&guard);
                        let leg_id = next_leg_id();
                        let local_tag = Uuid::new_v4().simple().to_string()[..8].to_string();
                        let remote_tag = extract_tag(&from_hdr);
                        let remote_uri = extract_uri_from_header(&from_hdr);
                        let remote_contact = msg
                            .headers
                            .get("contact")
                            .map(|c| extract_uri_from_header(c))
                            .filter(|u| !u.is_empty())
                            .or_else(|| {
                                if remote_uri.is_empty() {
                                    None
                                } else {
                                    Some(remote_uri.clone())
                                }
                            });
                        let local_uri = {
                            let u = extract_uri_from_header(&to_hdr);
                            if u.is_empty() {
                                public_uri.clone()
                            } else {
                                u
                            }
                        };
                        let record_routes = extract_record_routes_ordered(&msg, false);
                        let via_lines = get_all_headers(&msg, "via");
                        let branch = via_lines.first().and_then(|v| extract_branch(v));
                        let identity = extract_caller_identity(&msg);
                        let caller = identity.number.clone();
                        let display_name = identity.display_name.clone();
                        let require_hdr = msg
                            .headers
                            .get("require")
                            .map(|s| s.to_ascii_lowercase())
                            .unwrap_or_default();
                        let supported_hdr = msg
                            .headers
                            .get("supported")
                            .map(|s| s.to_ascii_lowercase())
                            .unwrap_or_default();
                        let incoming_require_100rel = require_hdr.contains("100rel");
                        let incoming_session_expires = msg
                            .headers
                            .get("session-expires")
                            .map(|se| format_session_expires_answer(se));
                        let incoming_require_timer = incoming_session_expires.is_some()
                            && (require_hdr.contains("timer") || supported_hdr.contains("timer"));
                        let remote_hold = if msg.body.trim().is_empty() {
                            false
                        } else {
                            matches!(
                                parse_sdp_full(&msg.body).direction,
                                SdpDirection::SendOnly | SdpDirection::Inactive
                            )
                        };
                        let ts = unix_timestamp();
                        let call = CallInfo {
                            leg_id,
                            direction: CallDirection::Incoming,
                            call_id: call_id_hdr.clone(),
                            remote_number: caller.clone(),
                            remote_cnap: display_name.clone(),
                            remote_display: display_name.clone().unwrap_or_else(|| caller.clone()),
                            req_uri: remote_uri.clone(),
                            local_uri,
                            remote_uri,
                            from_tag: local_tag.clone(),
                            to_tag: remote_tag,
                            remote_contact,
                            record_routes,
                            cseq: 1,
                            invite_cseq: cseq_num,
                            invite_branch: branch.clone().unwrap_or_default(),
                            auth_sent: false,
                            state: CallDialogState::IncomingRinging,
                            local_hold: false,
                            remote_hold,
                            pending_reinvite: None,
                            local_rtp_port,
                            sdp_sess_id: ts,
                            sdp_sess_ver: ts,
                            incoming_invite_via: via_lines,
                            incoming_invite_from: from_hdr.clone(),
                            incoming_invite_to: ensure_to_tag(&to_hdr, &local_tag),
                            incoming_invite_cseq: cseq_hdr.clone(),
                            incoming_invite_branch: branch,
                            incoming_sdp_offer: if msg.body.trim().is_empty() {
                                None
                            } else {
                                Some(msg.body.clone())
                            },
                            incoming_require_100rel,
                            incoming_rseq: 1,
                            incoming_session_expires,
                            incoming_require_timer,
                            negotiated_rtp: if msg.body.trim().is_empty() {
                                None
                            } else {
                                parse_sdp_media(&msg.body, local_rtp_port, true)
                            },
                        };
                        let contact = format_invite_contact(cfg, local_ip, local_sip_port);
                        let ringing = build_incoming_180(&call, &contact);
                        guard.insert(call_id_hdr.clone(), call);
                        InviteAction::NewIncoming {
                            leg_id,
                            caller,
                            display_name,
                            ringing,
                            is_call_waiting,
                        }
                    }
                };

                match action {
                    InviteAction::Retransmit180(ringing) => {
                        log("[~] Retransmitted incoming INVITE — re-sending 180 Ringing");
                        let _ = send_sip(writer, &ringing).await;
                    }
                    InviteAction::IgnoreTerminating => {
                        log("[*] Ignoring INVITE retransmission while terminating");
                    }
                    InviteAction::ReInvite {
                        leg_id,
                        local_tag,
                        rtp_port,
                        sess_id,
                        sess_ver,
                        ans_dir,
                        remote_hold,
                    } => {
                        let contact = format_invite_contact(cfg, local_ip, local_sip_port);
                        let sdp_answer = if !msg.body.trim().is_empty() {
                            Some(build_sdp_answer_with_dir(
                                &msg.body, local_ip, rtp_port, sess_id, sess_ver, ans_dir,
                            ))
                        } else {
                            Some(build_sdp_offer_with_dir(
                                local_ip, rtp_port, sess_id, sess_ver, ans_dir,
                            ))
                        };
                        log(&format!(
                            "[*] Mid-dialog re-INVITE [leg {}] (remote_hold={}, ans={}) — replying 200 OK",
                            leg_id,
                            remote_hold,
                            ans_dir.as_attr()
                        ));
                        let ok = build_response_200_with_tag(
                            &msg,
                            Some(&local_tag),
                            Some(&contact),
                            sdp_answer.as_deref(),
                        );
                        if let Err(e) = send_sip(writer, &ok).await {
                            log(&format!("[-] Failed to reply to re-INVITE: {}", e));
                        }
                        sync_active_rtp(calls_arc, rtp_arc, audio_selection, event_tx).await;
                        emit_calls_state(calls_arc, event_tx);
                    }
                    InviteAction::Busy => {
                        log(&format!(
                            "[*] Incoming INVITE from {} while busy/at capacity — replying 486 Busy Here",
                            extract_caller_identity(&msg).number
                        ));
                        let busy_tag = Uuid::new_v4().simple().to_string()[..8].to_string();
                        let resp = build_response_status(&msg, 486, "Busy Here", Some(&busy_tag));
                        let _ = send_sip(writer, &resp).await;
                    }
                    InviteAction::NewIncoming {
                        leg_id,
                        caller,
                        display_name,
                        ringing,
                        is_call_waiting,
                    } => {
                        if !msg.body.trim().is_empty() {
                            let (sdp_ip, sdp_port) = parse_sdp(&msg.body);
                            log(&format!(
                                "[*] Incoming INVITE [leg {}] SDP offer: {:?}:{:?}",
                                leg_id, sdp_ip, sdp_port
                            ));
                        }
                        let trying = build_response_status(&msg, 100, "Trying", None);
                        if let Err(e) = send_sip(writer, &trying).await {
                            log(&format!("[-] Failed to send 100 Trying: {}", e));
                        }
                        if let Err(e) = send_sip(writer, &ringing).await {
                            log(&format!("[-] Failed to send 180 Ringing: {}", e));
                        }
                        let prefix = if is_call_waiting {
                            "Call waiting"
                        } else {
                            "Incoming call"
                        };
                        if let Some(ref cnap) = display_name {
                            log(&format!(
                                "[~] {} [leg {}] from {} (CNAP: {}) ({})",
                                prefix, leg_id, caller, cnap, from_hdr
                            ));
                        } else {
                            log(&format!(
                                "[~] {} [leg {}] from {} ({})",
                                prefix, leg_id, caller, from_hdr
                            ));
                        }
                        emit_calls_state(calls_arc, event_tx);
                        emit(SipEvent::IncomingCall {
                            from: caller,
                            display_name,
                            call_id: call_id_hdr,
                        });
                    }
                }
            }

            Some("OPTIONS") | Some("NOTIFY") | Some("INFO") => {
                let ok = build_response_200(&msg, None, None);
                let _ = send_sip(writer, &ok).await;
            }

            _ => {}
        },
    }
    SipMsgOutcome::None
}

// ─── Outgoing message builders ───────────────────────────────────────────────

fn build_invite_msg(
    call: &CallInfo,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
    auth_header_line: Option<&str>,
) -> String {
    let proxy_host = resolve_proxy_host(cfg);
    let public_uri = cfg.public_sip_uri();
    let contact = format_invite_contact(cfg, local_ip, local_sip_port);
    let sdp = build_sdp_offer(
        local_ip,
        call.local_rtp_port,
        call.sdp_sess_id,
        call.sdp_sess_ver,
    );

    let mut req = format!(
        "INVITE {req_uri} SIP/2.0\r\n\
         Via: SIP/2.0/TLS {lip}:{lport};branch={branch};rport\r\n\
         {route}\
         From: <{public_uri}>;tag={from_tag}\r\n\
         To: <{to_uri}>\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} INVITE\r\n\
         Contact: {contact}\r\n\
         Allow: {allow}\r\n\
         Supported: {supported}\r\n\
         Session-Expires: 1800\r\n\
         Min-SE: 90\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: {ua}\r\n",
        req_uri = call.req_uri,
        lip = local_ip,
        lport = local_sip_port,
        branch = call.invite_branch,
        route = default_route_header(proxy_host, cfg.proxy_port),
        public_uri = public_uri,
        from_tag = call.from_tag,
        to_uri = call.remote_uri,
        cid = call.call_id,
        cseq = call.invite_cseq,
        contact = contact,
        allow = ALLOW_METHODS,
        supported = SUPPORTED_TAGS,
        ua = USER_AGENT,
    );
    if let Some(auth_line) = auth_header_line {
        req.push_str(auth_line);
        req.push_str("\r\n");
    }
    req.push_str(&format!(
        "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{}",
        sdp.len(),
        sdp
    ));
    req
}

#[allow(clippy::too_many_arguments)]
fn build_reinvite_msg(
    call: &CallInfo,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
    cseq: u32,
    branch: &str,
    direction: SdpDirection,
    auth_header_line: Option<&str>,
) -> String {
    let proxy_host = resolve_proxy_host(cfg);
    let target = call.remote_contact.as_deref().unwrap_or(&call.req_uri);
    let contact = format_invite_contact(cfg, local_ip, local_sip_port);
    let to_tag_part = call
        .to_tag
        .as_ref()
        .map(|t| format!(";tag={}", t))
        .unwrap_or_default();
    let sdp = build_sdp_offer_with_dir(
        local_ip,
        call.local_rtp_port,
        call.sdp_sess_id,
        call.sdp_sess_ver,
        direction,
    );

    let mut req = format!(
        "INVITE {target} SIP/2.0\r\n\
         Via: SIP/2.0/TLS {lip}:{lport};branch={branch};rport\r\n\
         {route}\
         From: <{local_uri}>;tag={from_tag}\r\n\
         To: <{remote_uri}>{to_tag}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} INVITE\r\n\
         Contact: {contact}\r\n\
         Allow: {allow}\r\n\
         Supported: {supported}\r\n\
         Session-Expires: 1800\r\n\
         Min-SE: 90\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: {ua}\r\n",
        target = target,
        lip = local_ip,
        lport = local_sip_port,
        branch = branch,
        route = format_route_headers(&call.record_routes, proxy_host, cfg.proxy_port),
        local_uri = call.local_uri,
        from_tag = call.from_tag,
        remote_uri = call.remote_uri,
        to_tag = to_tag_part,
        cid = call.call_id,
        cseq = cseq,
        contact = contact,
        allow = ALLOW_METHODS,
        supported = SUPPORTED_TAGS,
        ua = USER_AGENT,
    );
    if let Some(auth_line) = auth_header_line {
        req.push_str(auth_line);
        req.push_str("\r\n");
    }
    req.push_str(&format!(
        "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{}",
        sdp.len(),
        sdp
    ));
    req
}

fn build_prack_msg(
    call: &CallInfo,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
    rseq: &str,
    invite_cseq: u32,
) -> String {
    let proxy_host = resolve_proxy_host(cfg);
    let target = call.remote_contact.as_deref().unwrap_or(&call.req_uri);
    let to_tag_part = call
        .to_tag
        .as_ref()
        .map(|t| format!(";tag={}", t))
        .unwrap_or_default();
    format!(
        "PRACK {target} SIP/2.0\r\n\
         Via: SIP/2.0/TLS {lip}:{lport};branch={branch};rport\r\n\
         {route}\
         From: <{local_uri}>;tag={from_tag}\r\n\
         To: <{remote_uri}>{to_tag}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} PRACK\r\n\
         RAck: {rseq} {inv_cseq} INVITE\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: {ua}\r\n\
         Content-Length: 0\r\n\r\n",
        target = target,
        lip = local_ip,
        lport = local_sip_port,
        branch = new_branch(),
        route = format_route_headers(&call.record_routes, proxy_host, cfg.proxy_port),
        local_uri = call.local_uri,
        from_tag = call.from_tag,
        remote_uri = call.remote_uri,
        to_tag = to_tag_part,
        cid = call.call_id,
        cseq = call.cseq,
        rseq = rseq,
        inv_cseq = invite_cseq,
        ua = USER_AGENT,
    )
}

fn build_ack_2xx_msg(
    call: &CallInfo,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
) -> String {
    build_ack_2xx_msg_with_cseq(call, cfg, local_ip, local_sip_port, call.invite_cseq)
}

fn build_ack_2xx_msg_with_cseq(
    call: &CallInfo,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
    cseq: u32,
) -> String {
    let proxy_host = resolve_proxy_host(cfg);
    let target = call.remote_contact.as_deref().unwrap_or(&call.req_uri);
    let to_tag_part = call
        .to_tag
        .as_ref()
        .map(|t| format!(";tag={}", t))
        .unwrap_or_default();
    format!(
        "ACK {target} SIP/2.0\r\n\
         Via: SIP/2.0/TLS {lip}:{lport};branch={branch};rport\r\n\
         {route}\
         From: <{local_uri}>;tag={from_tag}\r\n\
         To: <{remote_uri}>{to_tag}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} ACK\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: {ua}\r\n\
         Content-Length: 0\r\n\r\n",
        target = target,
        lip = local_ip,
        lport = local_sip_port,
        branch = new_branch(),
        route = format_route_headers(&call.record_routes, proxy_host, cfg.proxy_port),
        local_uri = call.local_uri,
        from_tag = call.from_tag,
        remote_uri = call.remote_uri,
        to_tag = to_tag_part,
        cid = call.call_id,
        cseq = cseq,
        ua = USER_AGENT,
    )
}

fn build_ack_non2xx_msg(
    call: &CallInfo,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
    to_hdr_raw: &str,
    cseq_num: u32,
) -> String {
    build_ack_non2xx_msg_with_tx(
        call,
        cfg,
        local_ip,
        local_sip_port,
        to_hdr_raw,
        cseq_num,
        &call.invite_branch,
    )
}

fn build_ack_non2xx_msg_with_tx(
    call: &CallInfo,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
    to_hdr_raw: &str,
    cseq_num: u32,
    branch: &str,
) -> String {
    let proxy_host = resolve_proxy_host(cfg);
    format!(
        "ACK {req_uri} SIP/2.0\r\n\
         Via: SIP/2.0/TLS {lip}:{lport};branch={branch};rport\r\n\
         {route}\
         From: <{local_uri}>;tag={from_tag}\r\n\
         To: {to_hdr}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} ACK\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: {ua}\r\n\
         Content-Length: 0\r\n\r\n",
        req_uri = call.req_uri,
        lip = local_ip,
        lport = local_sip_port,
        branch = branch,
        route = default_route_header(proxy_host, cfg.proxy_port),
        local_uri = call.local_uri,
        from_tag = call.from_tag,
        to_hdr = to_hdr_raw,
        cid = call.call_id,
        cseq = cseq_num,
        ua = USER_AGENT,
    )
}

fn build_bye_msg(call: &CallInfo, cfg: &SipConfig, local_ip: &str, local_sip_port: u16) -> String {
    let proxy_host = resolve_proxy_host(cfg);
    let target = call.remote_contact.as_deref().unwrap_or(&call.req_uri);
    let to_tag_part = call
        .to_tag
        .as_ref()
        .map(|t| format!(";tag={}", t))
        .unwrap_or_default();
    format!(
        "BYE {target} SIP/2.0\r\n\
         Via: SIP/2.0/TLS {lip}:{lport};branch={branch};rport\r\n\
         {route}\
         From: <{local_uri}>;tag={from_tag}\r\n\
         To: <{remote_uri}>{to_tag}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} BYE\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: {ua}\r\n\
         Content-Length: 0\r\n\r\n",
        target = target,
        lip = local_ip,
        lport = local_sip_port,
        branch = new_branch(),
        route = format_route_headers(&call.record_routes, proxy_host, cfg.proxy_port),
        local_uri = call.local_uri,
        from_tag = call.from_tag,
        remote_uri = call.remote_uri,
        to_tag = to_tag_part,
        cid = call.call_id,
        cseq = call.cseq,
        ua = USER_AGENT,
    )
}

fn build_cancel_msg(
    call: &CallInfo,
    cfg: &SipConfig,
    local_ip: &str,
    local_sip_port: u16,
) -> String {
    let proxy_host = resolve_proxy_host(cfg);
    format!(
        "CANCEL {req_uri} SIP/2.0\r\n\
         Via: SIP/2.0/TLS {lip}:{lport};branch={branch};rport\r\n\
         {route}\
         From: <{local_uri}>;tag={from_tag}\r\n\
         To: <{remote_uri}>\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} CANCEL\r\n\
         Max-Forwards: 70\r\n\
         User-Agent: {ua}\r\n\
         Content-Length: 0\r\n\r\n",
        req_uri = call.req_uri,
        lip = local_ip,
        lport = local_sip_port,
        branch = call.invite_branch,
        route = default_route_header(proxy_host, cfg.proxy_port),
        local_uri = call.local_uri,
        from_tag = call.from_tag,
        remote_uri = call.remote_uri,
        cid = call.call_id,
        cseq = call.invite_cseq,
        ua = USER_AGENT,
    )
}

// ─── SDP offer & answer builders ─────────────────────────────────────────────

/// SDP offer matching the verified JioFiber JUICE profile (`a=sendrecv` on port 52000).
fn build_sdp_offer(local_ip: &str, rtp_port: u16, sess_id: u64, sess_ver: u64) -> String {
    build_sdp_offer_with_dir(local_ip, rtp_port, sess_id, sess_ver, SdpDirection::SendRecv)
}

fn build_sdp_offer_with_dir(
    local_ip: &str,
    rtp_port: u16,
    sess_id: u64,
    sess_ver: u64,
    direction: SdpDirection,
) -> String {
    [
        "v=0".to_string(),
        format!("o=- {} {} IN IP4 {}", sess_id, sess_ver, local_ip),
        "s=pjmedia".to_string(),
        format!("c=IN IP4 {}", local_ip),
        "t=0 0".to_string(),
        format!("m=audio {} RTP/AVP 96 97 8 0 101", rtp_port),
        format!("c=IN IP4 {}", local_ip),
        "b=TIAS:12200".to_string(),
        "a=rtpmap:96 AMR/8000".to_string(),
        "a=fmtp:96 octet-align=1;mode-set=0,1,2,3,4,5,6,7".to_string(),
        "a=rtpmap:97 AMR-WB/16000".to_string(),
        "a=fmtp:97 octet-align=1".to_string(),
        "a=rtpmap:8 PCMA/8000".to_string(),
        "a=rtpmap:0 PCMU/8000".to_string(),
        "a=rtpmap:101 telephone-event/8000".to_string(),
        "a=fmtp:101 0-16".to_string(),
        "a=ptime:20".to_string(),
        direction.as_attr().to_string(),
        String::new(),
    ]
    .join("\r\n")
}

/// Build an RFC 3264 SDP answer for an incoming `INVITE`, `UPDATE`, or re-`INVITE` offer.
/// Prefers AMR-WB (16 kHz) then AMR-NB (8 kHz) then PCMA/PCMU, echoes the offered
/// `octet-align=1` / `mode-set` / `mode-change-capability=2`, matches `telephone-event`
/// clock rate to the chosen audio codec, and advertises `a=sendrecv`.
#[cfg_attr(not(test), allow(dead_code))]
fn build_sdp_answer(
    offer_sdp: &str,
    local_ip: &str,
    rtp_port: u16,
    sess_id: u64,
    sess_ver: u64,
) -> String {
    build_sdp_answer_with_dir(
        offer_sdp,
        local_ip,
        rtp_port,
        sess_id,
        sess_ver,
        SdpDirection::SendRecv,
    )
}

fn build_sdp_answer_with_dir(
    offer_sdp: &str,
    local_ip: &str,
    rtp_port: u16,
    sess_id: u64,
    sess_ver: u64,
    direction: SdpDirection,
) -> String {
    let parsed = parse_sdp_full(offer_sdp);
    let Some(audio_pt) = select_audio_pt(&parsed, true).map(str::to_string) else {
        // Fallback: mirror our standard offer if nothing matched
        return build_sdp_offer_with_dir(local_ip, rtp_port, sess_id, sess_ver, direction);
    };

    let audio_desc = parsed
        .rtpmaps
        .get(&audio_pt)
        .cloned()
        .unwrap_or_else(|| sdp_codec_desc(&parsed, &audio_pt));
    let audio_upper = audio_desc.to_ascii_uppercase();
    let target_clock = if audio_upper.starts_with("AMR-WB/16000") {
        16_000
    } else {
        8_000
    };

    let mut answer_pts = vec![audio_pt.clone()];
    let dtmf_pt = select_dtmf_pt(&parsed, target_clock);
    if let Some(ref dt) = dtmf_pt {
        answer_pts.push(dt.clone());
    }

    let mut lines = vec![
        "v=0".to_string(),
        format!("o=- {} {} IN IP4 {}", sess_id, sess_ver, local_ip),
        "s=pjmedia".to_string(),
        format!("c=IN IP4 {}", local_ip),
        "t=0 0".to_string(),
        format!("m=audio {} RTP/AVP {}", rtp_port, answer_pts.join(" ")),
        format!("c=IN IP4 {}", local_ip),
        format!("a=rtpmap:{} {}", audio_pt, audio_desc),
    ];

    if audio_upper.starts_with("AMR/8000") || audio_upper.starts_with("AMR-WB/16000") {
        let is_wb = audio_upper.starts_with("AMR-WB/16000");
        let default_mode_set = if is_wb {
            "0,1,2,3,4,5,6,7,8"
        } else {
            "0,1,2,3,4,5,6,7"
        };
        let mut fmtp_parts: Vec<String> = Vec::new();
        if let Some(offered_fmtp) = parsed.fmtps.get(&audio_pt) {
            let kv = parse_fmtp_kv(offered_fmtp);
            if kv.get("octet-align").is_some_and(|v| v == "1") {
                fmtp_parts.push("octet-align=1".to_string());
            }
            if let Some(ms) = kv.get("mode-set") {
                fmtp_parts.push(format!("mode-set={}", ms));
            } else {
                fmtp_parts.push(format!("mode-set={}", default_mode_set));
            }
            if kv.get("mode-change-capability").is_some_and(|v| v == "2") {
                fmtp_parts.push("mode-change-capability=2".to_string());
            }
        } else {
            fmtp_parts.push(format!("mode-set={}", default_mode_set));
        }
        lines.push(format!("a=fmtp:{} {}", audio_pt, fmtp_parts.join(";")));
    }

    if let Some(ref dt) = dtmf_pt {
        let dt_desc = parsed
            .rtpmaps
            .get(dt)
            .cloned()
            .unwrap_or_else(|| format!("telephone-event/{}", target_clock));
        let dt_fmtp = parsed
            .fmtps
            .get(dt)
            .cloned()
            .unwrap_or_else(|| "0-15".to_string());
        lines.push(format!("a=rtpmap:{} {}", dt, dt_desc));
        lines.push(format!("a=fmtp:{} {}", dt, dt_fmtp));
    }

    lines.push("a=ptime:20".to_string());
    lines.push(direction.as_attr().to_string());
    lines.push(String::new());
    lines.join("\r\n")
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_destination_number() {
        assert_eq!(format_destination_number("+919000012345"), "09000012345");
        assert_eq!(format_destination_number("919000012345"), "09000012345");
        assert_eq!(format_destination_number("9000012345"), "09000012345");
        assert_eq!(format_destination_number("09000012345"), "09000012345");
        assert_eq!(
            format_destination_number("  +91 98765-43210  "),
            "09876543210"
        );
        assert_eq!(format_destination_number("1800123456"), "1800123456");
        assert_eq!(format_destination_number("18001234567"), "18001234567");
        assert_eq!(format_destination_number("+9118001234567"), "18001234567");
        assert_eq!(format_destination_number("02212345678"), "02212345678");
        assert_eq!(format_destination_number("+912212345678"), "02212345678");
        assert_eq!(format_destination_number("912200001111"), "02200001111");
        assert_eq!(format_destination_number("+14155551234"), "+14155551234");
        assert_eq!(format_destination_number("198"), "198");
        assert_eq!(format_destination_number("199"), "199");
        assert_eq!(format_destination_number("112"), "112");
        assert_eq!(format_destination_number("1930"), "1930");
        assert_eq!(format_destination_number("155260"), "155260");
        assert_eq!(format_destination_number("*123#"), "*123#");
        assert_eq!(format_destination_number("#31#"), "#31#");
        assert_eq!(format_destination_number("+91"), "");
        assert_eq!(format_destination_number("   "), "");
    }

    #[test]
    fn test_build_destination_sip_uri() {
        let realm = "mu.wln.ims.jio.com";
        assert_eq!(
            build_destination_sip_uri("09000012345", realm),
            "sip:09000012345@mu.wln.ims.jio.com"
        );
        assert_eq!(
            build_destination_sip_uri("198", realm),
            "sip:198@mu.wln.ims.jio.com;user=phone"
        );
        assert_eq!(
            build_destination_sip_uri("199", realm),
            "sip:199@mu.wln.ims.jio.com;user=phone"
        );
        assert_eq!(
            build_destination_sip_uri("112", realm),
            "sip:112@mu.wln.ims.jio.com;user=phone"
        );
        assert_eq!(
            build_destination_sip_uri("155260", realm),
            "sip:155260@mu.wln.ims.jio.com;user=phone"
        );
        assert_eq!(
            build_destination_sip_uri("*123#", realm),
            "sip:*123%23@mu.wln.ims.jio.com"
        );
        assert_eq!(
            build_destination_sip_uri("#31#", realm),
            "sip:%2331%23@mu.wln.ims.jio.com"
        );
        assert_eq!(
            build_destination_sip_uri("+14155551234", realm),
            "sip:+14155551234@mu.wln.ims.jio.com"
        );
    }

    #[test]
    fn test_sdp_answer_echoes_amr_mode_set() {
        let offer = concat!(
            "v=0\r\n",
            "o=JIO_ISBC 961852494 961852495 IN IP4 192.168.29.1\r\n",
            "s=media server session\r\n",
            "c=IN IP4 192.168.29.1\r\n",
            "t=0 0\r\n",
            "m=audio 49000 RTP/AVP 96 101\r\n",
            "a=rtpmap:96 AMR/8000\r\n",
            "a=fmtp:96 octet-align=1;mode-set=0,1,2,3,4,5,6,7;mode-change-capability=2\r\n",
            "a=rtpmap:101 telephone-event/8000\r\n",
            "a=fmtp:101 0-15\r\n",
            "a=sendrecv\r\n",
        );
        let ans = build_sdp_answer(offer, "192.168.29.248", 52000, 1000, 1001);
        assert!(ans.contains("m=audio 52000 RTP/AVP 96 101\r\n"));
        assert!(ans.contains("a=rtpmap:96 AMR/8000\r\n"));
        assert!(ans.contains(
            "a=fmtp:96 octet-align=1;mode-set=0,1,2,3,4,5,6,7;mode-change-capability=2\r\n"
        ));
        assert!(ans.contains("a=rtpmap:101 telephone-event/8000\r\n"));
        assert!(ans.contains("a=fmtp:101 0-15\r\n"));
        assert!(ans.contains("a=sendrecv\r\n"));
    }

    #[test]
    fn test_extract_record_routes_reversed() {
        let raw = "SIP/2.0 200 OK\r\n\
                   Record-Route: <sip:a@1.1.1.1;lr>, <sip:b@2.2.2.2;lr>\r\n\
                   Record-Route: <sip:c@3.3.3.3;lr>\r\n\
                   Content-Length: 0\r\n\r\n";
        let msg = parse_sip_message(raw);
        assert_eq!(
            extract_record_routes(&msg),
            vec![
                "<sip:c@3.3.3.3;lr>".to_string(),
                "<sip:b@2.2.2.2;lr>".to_string(),
                "<sip:a@1.1.1.1;lr>".to_string(),
            ]
        );
    }

    #[test]
    fn test_extract_uri_and_tag() {
        let hdr = "<sip:09000012345@192.168.29.1:5068;transport=tls>;tag=968dff0f";
        assert_eq!(
            extract_uri_from_header(hdr),
            "sip:09000012345@192.168.29.1:5068;transport=tls"
        );
        assert_eq!(extract_tag(hdr).as_deref(), Some("968dff0f"));
    }

    #[test]
    fn test_extract_record_routes_forward_for_uas() {
        let raw = "INVITE sip:+912200001111@192.168.29.248:60560;transport=tls SIP/2.0\r\n\
                   Record-Route: <sip:a@1.1.1.1;lr>, <sip:b@2.2.2.2;lr>\r\n\
                   Record-Route: <sip:c@3.3.3.3;lr>\r\n\
                   Content-Length: 0\r\n\r\n";
        let msg = parse_sip_message(raw);
        assert_eq!(
            extract_record_routes_ordered(&msg, false),
            vec![
                "<sip:a@1.1.1.1;lr>".to_string(),
                "<sip:b@2.2.2.2;lr>".to_string(),
                "<sip:c@3.3.3.3;lr>".to_string(),
            ]
        );
    }

    #[test]
    fn test_extract_caller_identity_cnap_and_to_tag() {
        // Dual PAI headers: number in tel: URI, CNAP name in sip: URI; PAI wins over From.
        let raw_pai_cnap = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                            From: \"Fallback\" <sip:09000012345@mu.wln.ims.jio.com>;tag=abc\r\n\
                            P-Asserted-Identity: <tel:+919000012345>\r\n\
                            P-Asserted-Identity: \"RAJESH KUMAR\" <sip:+919000012345@ims.mnc874.mcc405.3gppnetwork.org>\r\n\
                            Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_pai_cnap)),
            CallerIdentity {
                number: "+919000012345".to_string(),
                display_name: Some("RAJESH KUMAR".to_string()),
            }
        );

        // PAI has number only; CNAP display name falls back to From.
        let raw_pai_from_name = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                                 From: \"Mom\" <sip:09000012345@mu.wln.ims.jio.com>;tag=abc\r\n\
                                 P-Asserted-Identity: <tel:+919000012345>\r\n\
                                 Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_pai_from_name)),
            CallerIdentity {
                number: "+919000012345".to_string(),
                display_name: Some("Mom".to_string()),
            }
        );

        // From-only with display name keeps number separate so contacts can match.
        let raw_display = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                           From: \"Doe, John \\\"J\\\"\" <sip:09000012345@mu.wln.ims.jio.com>;tag=abc\r\n\
                           Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_display)),
            CallerIdentity {
                number: "09000012345".to_string(),
                display_name: Some("Doe, John \"J\"".to_string()),
            }
        );

        // Comma-separated PAI addr-specs with a quoted comma inside display name.
        let raw_comma_pai = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                             P-Asserted-Identity: <tel:+919000012345>, \"Nair, Priya\" <sip:+919000012345@ims.jio.com>\r\n\
                             Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_comma_pai)),
            CallerIdentity {
                number: "+919000012345".to_string(),
                display_name: Some("Nair, Priya".to_string()),
            }
        );

        // Phone-number-only display name is not treated as CNAP.
        let raw_num_display = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                               From: \"+91 90000-12345\" <sip:09000012345@mu.wln.ims.jio.com>;tag=abc\r\n\
                               Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_num_display)),
            CallerIdentity {
                number: "09000012345".to_string(),
                display_name: None,
            }
        );

        // Remote-Party-ID supports party=calling and ignores party=called.
        let raw_rpid = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                        Remote-Party-ID: \"My Landline\" <sip:+912200001111@ims.jio.com>;party=called\r\n\
                        Remote-Party-ID: \"HDFC BANK\" <sip:+919000012345@ims.jio.com>;party=calling;privacy=off\r\n\
                        From: <sip:09000012345@mu.wln.ims.jio.com>;tag=abc\r\n\
                        Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_rpid)),
            CallerIdentity {
                number: "+919000012345".to_string(),
                display_name: Some("HDFC BANK".to_string()),
            }
        );

        // Privacy: id suppresses PAI/RPID; anonymous From yields Anonymous with no CNAP.
        let raw_priv = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                        Privacy: id\r\n\
                        P-Asserted-Identity: \"SECRET\" <sip:+919000012345@ims.jio.com>\r\n\
                        From: \"Anonymous\" <sip:anonymous@anonymous.invalid>;tag=abc\r\n\
                        Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_priv)),
            CallerIdentity {
                number: "Anonymous".to_string(),
                display_name: None,
            }
        );

        // Privacy: user hides From display name but preserves network-asserted PAI CNAP.
        let raw_priv_user = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                             Privacy: user\r\n\
                             From: \"Hidden\" <sip:09000012345@mu.wln.ims.jio.com>;tag=abc\r\n\
                             Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_priv_user)),
            CallerIdentity {
                number: "09000012345".to_string(),
                display_name: None,
            }
        );

        // Control chars and bidi override characters are stripped from CNAP display names.
        let raw_san = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                       From: \"Airtel\t\u{202E}  Support\u{200B}\" <sip:09000012345@mu.wln.ims.jio.com>;tag=abc\r\n\
                       Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_san)),
            CallerIdentity {
                number: "09000012345".to_string(),
                display_name: Some("Airtel Support".to_string()),
            }
        );

        // Plain URI with no display name.
        let raw_uri = "INVITE sip:+912200001111@192.168.29.248:60560 SIP/2.0\r\n\
                       From: <SIP:09000012345@mu.wln.ims.jio.com>;tag=abc\r\n\
                       Content-Length: 0\r\n\r\n";
        assert_eq!(
            extract_caller_identity(&parse_sip_message(raw_uri)),
            CallerIdentity {
                number: "09000012345".to_string(),
                display_name: None,
            }
        );

        assert_eq!(
            ensure_to_tag("<sip:+912200001111@mu.wln.ims.jio.com>", "loc123"),
            "<sip:+912200001111@mu.wln.ims.jio.com>;tag=loc123"
        );
        assert_eq!(
            ensure_to_tag(
                "<sip:+912200001111@mu.wln.ims.jio.com>;tag=existing",
                "loc123"
            ),
            "<sip:+912200001111@mu.wln.ims.jio.com>;tag=existing"
        );
    }

    #[test]
    fn test_incoming_call_responses_and_bye() {
        let cfg = SipConfig {
            username: "912200001111@mu.wln.ims.jio.com".to_string(),
            realm: "mu.wln.ims.jio.com".to_string(),
            proxy: "192.168.29.1".to_string(),
            proxy_port: 5068,
            public_id: "sip:+912200001111@mu.wln.ims.jio.com".to_string(),
            ..Default::default()
        };
        let call = CallInfo {
            leg_id: 1,
            direction: CallDirection::Incoming,
            call_id: "in-call-1@192.168.29.1".to_string(),
            remote_number: "+919000012345".to_string(),
            remote_cnap: None,
            remote_display: "+919000012345".to_string(),
            req_uri: "sip:09000012345@mu.wln.ims.jio.com".to_string(),
            local_uri: "sip:+912200001111@mu.wln.ims.jio.com".to_string(),
            remote_uri: "sip:09000012345@mu.wln.ims.jio.com".to_string(),
            from_tag: "localtag".to_string(),
            to_tag: Some("remotetag".to_string()),
            remote_contact: Some("sip:09000012345@192.168.29.1:5068;transport=tls".to_string()),
            record_routes: vec!["<sip:rr1@192.168.29.1:5068;lr>".to_string()],
            cseq: 2,
            invite_cseq: 1,
            invite_branch: "z9hG4bKinv1".to_string(),
            auth_sent: false,
            state: CallDialogState::Confirmed,
            local_hold: false,
            remote_hold: false,
            pending_reinvite: None,
            local_rtp_port: 52000,
            sdp_sess_id: 100,
            sdp_sess_ver: 101,
            incoming_invite_via: vec![
                "SIP/2.0/TLS 192.168.29.1:5068;branch=z9hG4bKinv1;rport".to_string()
            ],
            incoming_invite_from: "<sip:09000012345@mu.wln.ims.jio.com>;tag=remotetag".to_string(),
            incoming_invite_to: "<sip:+912200001111@mu.wln.ims.jio.com>;tag=localtag".to_string(),
            incoming_invite_cseq: "1 INVITE".to_string(),
            incoming_invite_branch: Some("z9hG4bKinv1".to_string()),
            incoming_sdp_offer: None,
            incoming_require_100rel: true,
            incoming_rseq: 1,
            incoming_session_expires: Some(format_session_expires_answer("1800")),
            incoming_require_timer: true,
            negotiated_rtp: None,
        };

        let r180 = build_incoming_180(
            &call,
            "<sip:+912200001111@192.168.29.248:60560;transport=tls>",
        );
        assert!(r180.starts_with("SIP/2.0 180 Ringing\r\n"));
        assert!(r180.contains("To: <sip:+912200001111@mu.wln.ims.jio.com>;tag=localtag\r\n"));
        assert!(r180.contains("Require: 100rel\r\nRSeq: 1\r\n"));

        let sdp = build_sdp_offer("192.168.29.248", 52000, 100, 101);
        let r200 = build_incoming_200(
            &call,
            "<sip:+912200001111@192.168.29.248:60560;transport=tls>",
            &sdp,
        );
        assert!(r200.starts_with("SIP/2.0 200 OK\r\n"));
        assert!(r200.contains("Require: timer\r\nSession-Expires: 1800;refresher=uas\r\n"));
        assert!(r200.contains("Content-Type: application/sdp\r\n"));

        let bye = build_bye_msg(&call, &cfg, "192.168.29.248", 60560);
        assert!(bye.starts_with("BYE sip:09000012345@192.168.29.1:5068;transport=tls SIP/2.0\r\n"));
        assert!(bye.contains("Route: <sip:rr1@192.168.29.1:5068;lr>\r\n"));
        assert!(bye.contains("From: <sip:+912200001111@mu.wln.ims.jio.com>;tag=localtag\r\n"));
        assert!(bye.contains("To: <sip:09000012345@mu.wln.ims.jio.com>;tag=remotetag\r\n"));
        assert!(bye.contains("CSeq: 2 BYE\r\n"));

        let r481 = build_response_status(
            &parse_sip_message(&bye),
            481,
            "Call/Transaction Does Not Exist",
            None,
        );
        assert!(r481.starts_with("SIP/2.0 481 Call/Transaction Does Not Exist\r\n"));
    }

    #[test]
    fn test_parse_jio_incoming_sdp_prefers_amr_wb_and_matches_dtmf_clock() {
        let offer = concat!(
            "v=0\r\n",
            "o=JIO_ISBC 1112086147 1112086147 IN IP4 192.168.29.1\r\n",
            "s=-\r\n",
            "c=IN IP4 192.168.29.1\r\n",
            "t=0 0\r\n",
            "m=audio 49008 RTP/AVP 110 120 96 118 111 107\r\n",
            "a=rtpmap:110 AMR-WB/16000/1\r\n",
            "a=rtpmap:120 AMR-WB/16000/1\r\n",
            "a=rtpmap:96 AMR/8000/1\r\n",
            "a=fmtp:96 octet-align=1;mode-change-capability=2;max-red=0\r\n",
            "a=rtpmap:118 AMR/8000/1\r\n",
            "a=fmtp:118 mode-change-capability=2;max-red=0\r\n",
            "a=rtpmap:111 telephone-event/16000\r\n",
            "a=fmtp:111 0-15\r\n",
            "a=rtpmap:107 telephone-event/8000\r\n",
            "a=fmtp:107 0-15\r\n",
            "a=fmtp:110 mode-set=0,1,2,3;octet-align=1;mode-change-capability=2;max-red=0\r\n",
            "a=fmtp:120 mode-set=0,1,2,3;mode-change-capability=2;max-red=0\r\n",
        );

        let cfg = parse_sdp_media(offer, 52000, true).unwrap();
        assert_eq!(cfg.remote_ip, "192.168.29.1");
        assert_eq!(cfg.remote_port, 49008);
        assert_eq!(cfg.payload_type, 110);
        assert_eq!(cfg.dtmf_payload_type, Some(111));
        assert_eq!(
            cfg.codec,
            AudioCodec::AmrWb {
                octet_align: true,
                mode: 3
            }
        );

        let ans = build_sdp_answer(offer, "192.168.29.248", 52000, 1000, 1001);
        assert!(ans.contains("m=audio 52000 RTP/AVP 110 111\r\n"));
        assert!(
            ans.contains("a=fmtp:110 octet-align=1;mode-set=0,1,2,3;mode-change-capability=2\r\n")
        );
        assert!(ans.contains("a=rtpmap:111 telephone-event/16000\r\n"));
    }

    #[test]
    fn test_parse_jio_outgoing_183_amr_nb() {
        let sdp = concat!(
            "v=0\r\n",
            "o=JIO_ISBC 838749721 838749721 IN IP4 192.168.29.1\r\n",
            "s=-\r\n",
            "c=IN IP4 192.168.29.1\r\n",
            "t=0 0\r\n",
            "m=audio 49006 RTP/AVP 96 101\r\n",
            "a=rtpmap:96 AMR/8000\r\n",
            "a=fmtp:96 octet-align=1;mode-set=0,1,2,3,4,5,6,7\r\n",
            "a=rtpmap:101 telephone-event/8000\r\n",
            "a=fmtp:101 0-15\r\n",
        );

        let cfg = parse_sdp_media(sdp, 52000, false).unwrap();
        assert_eq!(cfg.remote_ip, "192.168.29.1");
        assert_eq!(cfg.remote_port, 49006);
        assert_eq!(cfg.payload_type, 96);
        assert_eq!(cfg.dtmf_payload_type, Some(101));
        assert_eq!(
            cfg.codec,
            AudioCodec::AmrNb {
                octet_align: true,
                mode: 7
            }
        );
    }

    #[test]
    fn test_build_register_msg_deregister_and_auth() {
        let cfg = SipConfig {
            username: "912200001111@mu.wln.ims.jio.com".to_string(),
            realm: "mu.wln.ims.jio.com".to_string(),
            proxy: "192.168.29.1".to_string(),
            proxy_port: 5068,
            public_id: "sip:+912200001111@mu.wln.ims.jio.com".to_string(),
            client_mac: "00:11:22:33:44:55".to_string(),
            ..Default::default()
        };

        let reg = build_register_msg(
            &cfg,
            "192.168.29.10",
            55000,
            1,
            "tag1",
            "cid1@192.168.29.10",
            3600,
            None,
        );
        let dereg = build_register_msg(
            &cfg,
            "192.168.29.10",
            55000,
            4,
            "tag1",
            "cid1@192.168.29.10",
            0,
            Some("Digest username=\"u\""),
        );

        assert!(reg.contains("Expires: 3600\r\n"));
        assert!(!reg.contains("Authorization:"));
        assert!(dereg.contains("CSeq: 4 REGISTER\r\n"));
        assert!(dereg.contains("Expires: 0\r\n"));
        assert!(dereg.contains("Authorization: Digest username=\"u\"\r\n"));
        assert!(dereg.contains("Call-ID: cid1@192.168.29.10\r\n"));
        assert!(dereg.contains("From: <sip:+912200001111@mu.wln.ims.jio.com>;tag=tag1\r\n"));

        let expected_contact = format_register_contact(&cfg, "192.168.29.10", 55000);
        assert!(reg.contains(&format!("Contact: {}\r\n", expected_contact)));
        assert!(dereg.contains(&format!("Contact: {}\r\n", expected_contact)));
    }

    #[test]
    fn test_take_all_call_teardown_actions() {
        let cfg = SipConfig {
            username: "912200001111@mu.wln.ims.jio.com".to_string(),
            realm: "mu.wln.ims.jio.com".to_string(),
            proxy: "192.168.29.1".to_string(),
            proxy_port: 5068,
            public_id: "sip:+912200001111@mu.wln.ims.jio.com".to_string(),
            ..Default::default()
        };
        let mk_call = |leg_id, cid: &str, direction, state, port| CallInfo {
            leg_id,
            direction,
            call_id: cid.to_string(),
            remote_number: "09000012345".to_string(),
            remote_cnap: None,
            remote_display: "09000012345".to_string(),
            req_uri: "sip:09000012345@mu.wln.ims.jio.com".to_string(),
            local_uri: "sip:+912200001111@mu.wln.ims.jio.com".to_string(),
            remote_uri: "sip:09000012345@mu.wln.ims.jio.com".to_string(),
            from_tag: "ftag".to_string(),
            to_tag: Some("ttag".to_string()),
            remote_contact: None,
            record_routes: Vec::new(),
            cseq: 10,
            invite_cseq: 10,
            invite_branch: "z9hG4bKinv".to_string(),
            auth_sent: false,
            state,
            local_hold: false,
            remote_hold: false,
            pending_reinvite: None,
            local_rtp_port: port,
            sdp_sess_id: 1,
            sdp_sess_ver: 1,
            incoming_invite_via: vec![
                "SIP/2.0/TLS 192.168.29.1:5068;branch=z9hG4bKin1;rport".to_string()
            ],
            incoming_invite_from: "<sip:09000012345@mu.wln.ims.jio.com>;tag=rt".to_string(),
            incoming_invite_to: "<sip:+912200001111@mu.wln.ims.jio.com>;tag=lt".to_string(),
            incoming_invite_cseq: "1 INVITE".to_string(),
            incoming_invite_branch: Some("z9hG4bKin1".to_string()),
            incoming_sdp_offer: None,
            incoming_require_100rel: false,
            incoming_rseq: 0,
            incoming_session_expires: None,
            incoming_require_timer: false,
            negotiated_rtp: None,
        };

        let calls_arc: CallMap = Arc::new(Mutex::new(HashMap::new()));
        {
            let mut m = calls_arc.lock().unwrap();
            m.insert(
                "c1".to_string(),
                mk_call(1, "c1", CallDirection::Outgoing, CallDialogState::Confirmed, 52000),
            );
            m.insert(
                "c2".to_string(),
                mk_call(2, "c2", CallDirection::Outgoing, CallDialogState::Calling, 52002),
            );
            m.insert(
                "c3".to_string(),
                mk_call(
                    3,
                    "c3",
                    CallDirection::Incoming,
                    CallDialogState::IncomingRinging,
                    52004,
                ),
            );
            m.insert(
                "c4".to_string(),
                mk_call(4, "c4", CallDirection::Outgoing, CallDialogState::Terminating, 52006),
            );
        }

        let actions = take_all_call_teardown_actions(&calls_arc, &cfg, "192.168.29.10", 55000);
        assert!(calls_arc.lock().unwrap().is_empty());
        assert_eq!(actions.len(), 3);
        let kinds: HashSet<&str> = actions.iter().map(|(k, _)| *k).collect();
        assert!(kinds.contains("BYE"));
        assert!(kinds.contains("CANCEL"));
        assert!(kinds.contains("603 Decline"));
        let bye_msg = &actions.iter().find(|(k, _)| *k == "BYE").unwrap().1;
        assert!(bye_msg.contains("CSeq: 11 BYE\r\n"));
        let cancel_msg = &actions.iter().find(|(k, _)| *k == "CANCEL").unwrap().1;
        assert!(cancel_msg.contains("CSeq: 10 CANCEL\r\n"));
    }

    #[test]
    fn test_sdp_direction_and_reinvite_builder() {
        let sendonly_offer = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.168.29.1\r\n",
            "s=-\r\n",
            "c=IN IP4 192.168.29.1\r\n",
            "t=0 0\r\n",
            "m=audio 49000 RTP/AVP 96\r\n",
            "a=rtpmap:96 AMR/8000\r\n",
            "a=fmtp:96 octet-align=1;mode-set=0,1,2,3,4,5,6,7\r\n",
            "a=sendonly\r\n",
        );
        let parsed = parse_sdp_full(sendonly_offer);
        assert_eq!(parsed.direction, SdpDirection::SendOnly);
        assert_eq!(
            SdpDirection::answer_for_offer(SdpDirection::SendOnly, false),
            SdpDirection::RecvOnly
        );
        assert_eq!(
            SdpDirection::answer_for_offer(SdpDirection::SendOnly, true),
            SdpDirection::Inactive
        );
        assert_eq!(
            SdpDirection::answer_for_offer(SdpDirection::SendRecv, true),
            SdpDirection::SendOnly
        );
        let ans = build_sdp_answer_with_dir(
            sendonly_offer,
            "192.168.29.10",
            52000,
            10,
            11,
            SdpDirection::RecvOnly,
        );
        assert!(ans.contains("a=recvonly\r\n"));

        let cfg = SipConfig {
            username: "912200001111@mu.wln.ims.jio.com".to_string(),
            realm: "mu.wln.ims.jio.com".to_string(),
            proxy: "192.168.29.1".to_string(),
            proxy_port: 5068,
            public_id: "sip:+912200001111@mu.wln.ims.jio.com".to_string(),
            ..Default::default()
        };
        let call = CallInfo {
            leg_id: 1,
            direction: CallDirection::Outgoing,
            call_id: "reinv@192.168.29.10".to_string(),
            remote_number: "09000012345".to_string(),
            remote_cnap: None,
            remote_display: "09000012345".to_string(),
            req_uri: "sip:09000012345@mu.wln.ims.jio.com".to_string(),
            local_uri: "sip:+912200001111@mu.wln.ims.jio.com".to_string(),
            remote_uri: "sip:09000012345@mu.wln.ims.jio.com".to_string(),
            from_tag: "ft".to_string(),
            to_tag: Some("tt".to_string()),
            remote_contact: Some("sip:09000012345@192.168.29.1:5068;transport=tls".to_string()),
            record_routes: vec!["<sip:rr@192.168.29.1:5068;lr>".to_string()],
            cseq: 101,
            invite_cseq: 100,
            invite_branch: "z9hG4bKorig".to_string(),
            auth_sent: false,
            state: CallDialogState::Confirmed,
            local_hold: true,
            remote_hold: false,
            pending_reinvite: None,
            local_rtp_port: 52002,
            sdp_sess_id: 500,
            sdp_sess_ver: 501,
            incoming_invite_via: Vec::new(),
            incoming_invite_from: String::new(),
            incoming_invite_to: String::new(),
            incoming_invite_cseq: String::new(),
            incoming_invite_branch: None,
            incoming_sdp_offer: None,
            incoming_require_100rel: false,
            incoming_rseq: 0,
            incoming_session_expires: None,
            incoming_require_timer: false,
            negotiated_rtp: None,
        };
        let reinv = build_reinvite_msg(
            &call,
            &cfg,
            "192.168.29.10",
            55000,
            101,
            "z9hG4bKreinv",
            SdpDirection::SendOnly,
            None,
        );
        assert!(reinv.starts_with("INVITE sip:09000012345@192.168.29.1:5068;transport=tls SIP/2.0\r\n"));
        assert!(reinv.contains("CSeq: 101 INVITE\r\n"));
        assert!(reinv.contains("To: <sip:09000012345@mu.wln.ims.jio.com>;tag=tt\r\n"));
        assert!(reinv.contains("Route: <sip:rr@192.168.29.1:5068;lr>\r\n"));
        assert!(reinv.contains("m=audio 52002 RTP/AVP"));
        assert!(reinv.contains("a=sendonly\r\n"));
    }

    #[test]
    fn test_allocate_rtp_port_and_audible_selection() {
        let mut calls: HashMap<String, CallInfo> = HashMap::new();
        assert_eq!(allocate_rtp_port(&calls), 52000);

        let rtp_a = RtpConfig {
            remote_ip: "192.168.29.1".to_string(),
            remote_port: 49000,
            local_port: 52000,
            payload_type: 96,
            codec: AudioCodec::AmrNb {
                octet_align: true,
                mode: 7,
            },
            dtmf_payload_type: Some(101),
        };
        let rtp_b = RtpConfig {
            remote_port: 49002,
            local_port: 52002,
            ..rtp_a.clone()
        };

        let make = |leg_id, port, local_hold, rtp: RtpConfig| CallInfo {
            leg_id,
            direction: CallDirection::Outgoing,
            call_id: format!("c{}", leg_id),
            remote_number: "09000012345".to_string(),
            remote_cnap: None,
            remote_display: "09000012345".to_string(),
            req_uri: "sip:09000012345@ims".to_string(),
            local_uri: "sip:me@ims".to_string(),
            remote_uri: "sip:09000012345@ims".to_string(),
            from_tag: "f".to_string(),
            to_tag: Some("t".to_string()),
            remote_contact: None,
            record_routes: Vec::new(),
            cseq: 1,
            invite_cseq: 1,
            invite_branch: "b".to_string(),
            auth_sent: false,
            state: CallDialogState::Confirmed,
            local_hold,
            remote_hold: false,
            pending_reinvite: None,
            local_rtp_port: port,
            sdp_sess_id: 1,
            sdp_sess_ver: 1,
            incoming_invite_via: Vec::new(),
            incoming_invite_from: String::new(),
            incoming_invite_to: String::new(),
            incoming_invite_cseq: String::new(),
            incoming_invite_branch: None,
            incoming_sdp_offer: None,
            incoming_require_100rel: false,
            incoming_rseq: 0,
            incoming_session_expires: None,
            incoming_require_timer: false,
            negotiated_rtp: Some(rtp),
        };

        calls.insert("c1".to_string(), make(1, 52000, true, rtp_a.clone()));
        assert_eq!(allocate_rtp_port(&calls), 52002);
        assert_eq!(select_audible_rtp(&calls), None);

        calls.insert("c2".to_string(), make(2, 52002, false, rtp_b.clone()));
        assert_eq!(allocate_rtp_port(&calls), 52004);
        assert_eq!(select_audible_rtp(&calls), Some(rtp_b));
        assert_eq!(aggregate_sip_state(&calls), SipState::InCall);
    }
}
