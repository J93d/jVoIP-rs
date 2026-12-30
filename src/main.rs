//! main.rs — Jio Landline VoIP Desktop App (Rust + Slint)
//! Bridges the Slint GUI with the async Tokio backend.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod contacts;
mod crypto;
mod provisioner;
mod rtp_audio;
mod sip_client;

use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::Result;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tokio::sync::mpsc;

use config::SipConfig;
use provisioner::{
    check_router_status, provision_zero_otp, trigger_otp, verify_otp, OtpSession, OtpTriggerResult,
};
use rtp_audio::{list_audio_devices, AudioSelection, DEFAULT_DEVICE_LABEL};
use sip_client::{CallLegSnapshot, LegStatus, SipClient, SipEvent, SipState};

slint::include_modules!();

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

// ─── Shared app state ─────────────────────────────────────────────────────────

struct AppState {
    sip_client: Option<Arc<SipClient>>,
    config: Option<SipConfig>,
    otp_session: Option<OtpSession>,
    audio_selection: Arc<Mutex<AudioSelection>>,
    connect_gen: u64,
    active_call_incoming: bool,
    /// `(number, cnap_display_name)` of the currently ringing incoming call, if any.
    active_incoming_caller: Option<(String, Option<String>)>,
    last_call_snapshots: Vec<CallLegSnapshot>,
    contacts_path: Option<std::path::PathBuf>,
    contacts: Vec<contacts::Contact>,
    contacts_mode: Option<contacts::ProtectionMode>,
    contacts_passphrase: Option<zeroize::Zeroizing<String>>,
    contacts_locked: bool,
    pending_csv_path: Option<std::path::PathBuf>,
}

// ─── Main ─────────────────────────────────────────────────────────────────────

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("unnamed");
        let bt = std::backtrace::Backtrace::capture();
        let msg = format!(
            "[PANIC ts={} thread={}] {}\nbacktrace:\n{}\n\n",
            ts, thread_name, info, bt
        );
        let crash_path = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("crash.log")))
            .unwrap_or_else(|| std::path::PathBuf::from("crash.log"));
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&crash_path)
            .or_else(|_| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(std::env::temp_dir().join("jvoip-rs-crash.log"))
            })
        {
            use std::io::Write;
            let _ = f.write_all(msg.as_bytes());
        }
        eprintln!("{}", msg);
        default_hook(info);
    }));
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    install_panic_hook();

    #[cfg(debug_assertions)]
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // ── Create the Tokio runtime on a background thread ───────────────────
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let rt = Arc::new(rt);

    // ── Create the Slint window ───────────────────────────────────────────
    let ui = AppWindow::new()?;
    ui.set_app_version(env!("CARGO_PKG_VERSION").into());
    let ui_weak = ui.as_weak();

    // ── Shared state ─────────────────────────────────────────────────────
    let audio_selection = Arc::new(Mutex::new(AudioSelection::default()));
    let contacts_path = contacts::default_store_path().ok();
    let state = Arc::new(Mutex::new(AppState {
        sip_client: None,
        config: None,
        otp_session: None,
        audio_selection: Arc::clone(&audio_selection),
        connect_gen: 0,
        active_call_incoming: false,
        active_incoming_caller: None,
        last_call_snapshots: Vec::new(),
        contacts_path,
        contacts: Vec::new(),
        contacts_mode: None,
        contacts_passphrase: None,
        contacts_locked: false,
        pending_csv_path: None,
    }));

    // ── Initialize encrypted contacts store ──────────────────────────────
    ui.set_contacts_store_path(contacts::display_store_path().as_str().into());
    init_contacts_store(&ui, &state);

    // ── Populate initial audio devices (default + Bluetooth/wired) ───────
    populate_audio_devices(&ui, &audio_selection);

    // ── SIP event channel ─────────────────────────────────────────────────
    let (sip_event_tx, mut sip_event_rx) = mpsc::unbounded_channel::<SipEvent>();

    // ── SIP event → UI bridge (runs in a Tokio task, posts to Slint) ─────
    {
        let ui_weak2 = ui_weak.clone();
        let state_evt = Arc::clone(&state);
        rt.spawn(async move {
            while let Some(event) = sip_event_rx.recv().await {
                let ui_weak3 = ui_weak2.clone();
                match event {
                    SipEvent::Log(msg) => {
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak3.upgrade() {
                                append_log(&ui, &msg);
                            }
                        })
                        .ok();
                    }
                    SipEvent::StateChanged(state) => {
                        let code: i32 = match state {
                            SipState::Offline => 0,
                            SipState::Registering => 1,
                            SipState::Online => 2,
                            SipState::InCall => 3,
                            SipState::Ringing => 4,
                        };
                        if code == 0 {
                            let mut s = lock_unpoisoned(&state_evt);
                            s.active_call_incoming = false;
                            s.active_incoming_caller = None;
                            s.last_call_snapshots.clear();
                        }
                        let state_ui = Arc::clone(&state_evt);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak3.upgrade() {
                                ui.set_sip_state(code);
                                if code == 0 {
                                    clear_incoming_caller_ui(&ui);
                                    refresh_active_calls_ui(&ui, &state_ui);
                                }
                                ui.set_busy(false);
                            }
                        })
                        .ok();
                    }
                    SipEvent::CallsUpdated(legs) => {
                        {
                            let mut s = lock_unpoisoned(&state_evt);
                            s.last_call_snapshots = legs;
                            let only_ringing = if s.last_call_snapshots.len() == 1 {
                                s.last_call_snapshots
                                    .iter()
                                    .find(|l| l.status == LegStatus::IncomingRinging)
                                    .map(|r| (r.remote_number.clone(), r.remote_cnap.clone()))
                            } else {
                                None
                            };
                            if let Some(caller) = only_ringing {
                                s.active_call_incoming = true;
                                s.active_incoming_caller = Some(caller);
                            } else {
                                s.active_incoming_caller = None;
                            }
                        }
                        let state_ui = Arc::clone(&state_evt);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak3.upgrade() {
                                refresh_active_calls_ui(&ui, &state_ui);
                            }
                        })
                        .ok();
                    }
                    SipEvent::IncomingCall {
                        from,
                        display_name,
                        call_id,
                    } => {
                        let (caller_name, name_source, is_call_waiting) = {
                            let mut s = lock_unpoisoned(&state_evt);
                            let waiting = s.last_call_snapshots.len() > 1;
                            if !waiting {
                                s.active_call_incoming = true;
                                s.active_incoming_caller =
                                    Some((from.clone(), display_name.clone()));
                            }
                            let (name, src) = contacts::resolve_caller_name(
                                &s.contacts,
                                s.contacts_locked,
                                &from,
                                display_name.as_deref(),
                            );
                            (name, src, waiting)
                        };
                        let is_cnap = name_source == contacts::CallerNameSource::Cnap;
                        let label = if is_call_waiting {
                            "Call waiting"
                        } else {
                            "Incoming call"
                        };
                        log::info!("[~] {} {} from {}", label, call_id, from);
                        let msg = if is_cnap {
                            format!("[~] {} from: {} (CNAP: {})", label, from, caller_name)
                        } else {
                            format!("[~] {} from: {}", label, from)
                        };
                        let caller = from.clone();
                        let state_ui = Arc::clone(&state_evt);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak3.upgrade() {
                                append_log(&ui, &msg);
                                if is_call_waiting {
                                    refresh_active_calls_ui(&ui, &state_ui);
                                } else {
                                    apply_incoming_caller_ui(&ui, &caller, &caller_name, is_cnap);
                                    ui.set_sip_state(4);
                                }
                            }
                        })
                        .ok();
                    }
                    SipEvent::CallConnected => {
                        lock_unpoisoned(&state_evt).active_incoming_caller = None;
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak3.upgrade() {
                                append_log(&ui, "[+] Call connected!");
                                clear_incoming_caller_ui(&ui);
                                ui.set_adding_call(false);
                                ui.set_sip_state(3);
                            }
                        })
                        .ok();
                    }
                    SipEvent::CallEnded => {
                        let was_incoming = {
                            let mut s = lock_unpoisoned(&state_evt);
                            let v = s.active_call_incoming;
                            s.active_call_incoming = false;
                            s.active_incoming_caller = None;
                            s.last_call_snapshots.clear();
                            v
                        };
                        let state_ui = Arc::clone(&state_evt);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak3.upgrade() {
                                append_log(&ui, "[*] Call ended.");
                                clear_incoming_caller_ui(&ui);
                                ui.set_adding_call(false);
                                refresh_active_calls_ui(&ui, &state_ui);
                                if ui.get_sip_state() != 0 {
                                    ui.set_sip_state(2);
                                }
                                if !was_incoming {
                                    ui.set_dial_number("".into());
                                    ui.set_dial_suggestions(ModelRc::new(VecModel::from(
                                        Vec::new(),
                                    )));
                                }
                            }
                        })
                        .ok();
                    }
                    SipEvent::Error(msg) => {
                        let err = format!("[-] Error: {}", msg);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak3.upgrade() {
                                append_log(&ui, &err);
                            }
                        })
                        .ok();
                    }
                }
            }
        });
    }

    // ── Callback: Auto-Provision (Zero-OTP) ───────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_provision_zero_otp(move |router_ip| {
            let router_ip = router_ip.trim().to_string();
            let ui_w = ui_weak2.clone();
            let state3 = Arc::clone(&state2);

            if let Some(ui) = ui_w.upgrade() {
                ui.set_busy(true);
                ui.set_router_check_state(0);
                ui.set_provision_state(1);
                log_both(&ui, &format!("[*] Auto-provisioning from {}…", router_ip));
            }

            let ui_w2 = ui_w.clone();
            rt2.spawn(async move {
                let progress_ui = ui_w2.clone();
                let result = provision_zero_otp(&router_ip, move |msg| {
                    log::info!("{}", msg);
                    let uw = progress_ui.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            append_log(&ui, &msg);
                        }
                    })
                    .ok();
                })
                .await;

                let uw = ui_w.clone();
                match result {
                    Ok(cfg) => {
                        let display = cfg.display_number().to_string();
                        {
                            let mut s = lock_unpoisoned(&state3);
                            s.config = Some(cfg);
                            s.otp_session = None;
                        }
                        log::info!("[+] Credentials loaded in memory!");
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_has_config(true);
                                ui.set_provision_state(4);
                                ui.set_otp_visible(false);
                                ui.set_landline_number(display.as_str().into());
                                append_log(&ui, "[+] Credentials ready (in memory only).");
                                ui.set_busy(false);
                            }
                        })
                        .ok();
                    }
                    Err(e) => {
                        let err = format!("[-] Provisioning failed: {}", e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                append_log(&ui, &err);
                                ui.set_provision_state(5);
                                ui.set_busy(false);
                            }
                        })
                        .ok();
                    }
                }
            });
        });
    }

    // ── Callback: Request OTP trigger ─────────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_request_otp(move |router_ip| {
            let router_ip = router_ip.trim().to_string();
            let ui_w = ui_weak2.clone();
            let state3 = Arc::clone(&state2);
            lock_unpoisoned(&state3).otp_session = None;
            if let Some(ui) = ui_w.upgrade() {
                ui.set_busy(true);
                ui.set_router_check_state(0);
                ui.set_provision_state(2);
                ui.set_otp_value("".into());
                log_both(&ui, "[*] Requesting OTP SMS…");
            }
            let ui_w2 = ui_w.clone();
            rt2.spawn(async move {
                let progress_ui = ui_w2.clone();
                let result = trigger_otp(&router_ip, move |msg| {
                    log::info!("{}", msg);
                    let uw = progress_ui.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            append_log(&ui, &msg);
                        }
                    })
                    .ok();
                })
                .await;
                match result {
                    Ok(OtpTriggerResult::OtpSent(session)) => {
                        lock_unpoisoned(&state3).otp_session = Some(session);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w2.upgrade() {
                                ui.set_otp_visible(true);
                                ui.set_provision_state(3);
                                ui.set_busy(false);
                            }
                        })
                        .ok();
                    }
                    Ok(OtpTriggerResult::AlreadyProvisioned(cfg)) => {
                        let display = cfg.display_number().to_string();
                        lock_unpoisoned(&state3).config = Some(cfg);
                        log::info!("[+] Credentials loaded in memory!");
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w2.upgrade() {
                                ui.set_has_config(true);
                                ui.set_provision_state(4);
                                ui.set_otp_visible(false);
                                ui.set_landline_number(display.as_str().into());
                                append_log(&ui, "[+] Credentials ready (in memory only).");
                                ui.set_busy(false);
                            }
                        })
                        .ok();
                    }
                    Err(e) => {
                        let err = format!("[-] OTP request failed: {}", e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w2.upgrade() {
                                append_log(&ui, &err);
                                ui.set_provision_state(5);
                                ui.set_otp_visible(false);
                                ui.set_busy(false);
                            }
                        })
                        .ok();
                    }
                }
            });
        });
    }

    // ── Callback: Provision with OTP ──────────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_provision_with_otp(move |router_ip, otp| {
            let router_ip = router_ip.trim().to_string();
            let otp_str = otp.to_string();
            let ui_w = ui_weak2.clone();
            let state3 = Arc::clone(&state2);

            let session_opt = lock_unpoisoned(&state3).otp_session.clone();
            let Some(session) = session_opt else {
                if let Some(ui) = ui_w.upgrade() {
                    log_both(
                        &ui,
                        "[-] No active OTP session cookie. Click 'SMS OTP' first.",
                    );
                    ui.set_provision_state(5);
                    ui.set_busy(false);
                }
                return;
            };
            if session.router_ip != router_ip {
                if let Some(ui) = ui_w.upgrade() {
                    log_both(
                        &ui,
                        "[-] Router IP changed since OTP request. Click 'SMS OTP' again.",
                    );
                    ui.set_provision_state(5);
                    ui.set_busy(false);
                }
                return;
            }
            if otp_str.trim().is_empty() {
                if let Some(ui) = ui_w.upgrade() {
                    log_both(&ui, "[-] OTP cannot be empty.");
                    ui.set_busy(false);
                }
                return;
            }

            if let Some(ui) = ui_w.upgrade() {
                ui.set_busy(true);
                ui.set_router_check_state(0);
                ui.set_provision_state(1);
                log_both(&ui, &format!("[*] Submitting OTP {}…", otp_str.trim()));
            }

            let ui_w2 = ui_w.clone();
            rt2.spawn(async move {
                let progress_ui = ui_w2.clone();
                let result = verify_otp(&session, &otp_str, move |msg| {
                    log::info!("{}", msg);
                    let uw = progress_ui.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            append_log(&ui, &msg);
                        }
                    })
                    .ok();
                })
                .await;

                let uw = ui_w.clone();
                match result {
                    Ok(cfg) => {
                        let display = cfg.display_number().to_string();
                        {
                            let mut s = lock_unpoisoned(&state3);
                            s.config = Some(cfg);
                            s.otp_session = None;
                        }
                        log::info!("[+] OTP provisioning success!");
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_has_config(true);
                                ui.set_provision_state(4);
                                ui.set_otp_visible(false);
                                ui.set_otp_value("".into());
                                ui.set_landline_number(display.as_str().into());
                                append_log(&ui, "[+] OTP provisioning success (in memory only)!");
                                ui.set_busy(false);
                            }
                        })
                        .ok();
                    }
                    Err(e) => {
                        let err = format!("[-] OTP provisioning failed: {}", e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                append_log(&ui, &err);
                                ui.set_provision_state(5);
                                ui.set_busy(false);
                            }
                        })
                        .ok();
                    }
                }
            });
        });
    }

    // ── Callback: Check Router ─────────────────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let ui_weak2 = ui_weak.clone();
        ui.on_check_router(move |router_ip| {
            let router_ip = router_ip.trim().to_string();
            let ui_w = ui_weak2.clone();
            if let Some(ui) = ui_w.upgrade() {
                ui.set_busy(true);
                ui.set_router_check_state(1);
                log_both(&ui, &format!("[*] Checking router {}…", router_ip));
            }
            rt2.spawn(async move {
                match check_router_status(&router_ip).await {
                    Ok(val) => {
                        let pretty =
                            serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                        let msg = format!("[+] Router:\n{}", pretty);
                        log::info!("{}", msg);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                ui.set_router_check_state(2);
                                ui.set_busy(false);
                                append_log(&ui, &msg);
                            }
                        })
                        .ok();
                    }
                    Err(e) => {
                        let msg = format!("[-] Router unreachable: {}", e);
                        log::error!("{}", msg);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                ui.set_router_check_state(3);
                                ui.set_busy(false);
                                append_log(&ui, &msg);
                            }
                        })
                        .ok();
                    }
                }
            });
        });
    }

    // ── Callback: Connect SIP ─────────────────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        let sip_event_tx2 = sip_event_tx.clone();
        ui.on_connect_sip(move || {
            spawn_sip_connect(&rt2, &state2, &ui_weak2, &sip_event_tx2);
        });
    }

    // ── Callback: Disconnect SIP ──────────────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_disconnect_sip(move || {
            let (client_opt, my_gen) = {
                let mut s = lock_unpoisoned(&state2);
                s.connect_gen = s.connect_gen.wrapping_add(1);
                s.active_call_incoming = false;
                s.active_incoming_caller = None;
                s.last_call_snapshots.clear();
                (s.sip_client.take(), s.connect_gen)
            };
            if let Some(client) = client_opt {
                if let Some(ui) = ui_weak2.upgrade() {
                    ui.set_sip_state(0);
                    ui.set_busy(true);
                    ui.set_adding_call(false);
                    clear_incoming_caller_ui(&ui);
                    refresh_active_calls_ui(&ui, &state2);
                    append_log(&ui, "[*] Disconnecting SIP…");
                }
                let ui_w = ui_weak2.clone();
                let state3 = Arc::clone(&state2);
                rt2.spawn(async move {
                    client.disconnect().await;
                    let is_current = lock_unpoisoned(&state3).connect_gen == my_gen;
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_w.upgrade() {
                            if is_current {
                                ui.set_busy(false);
                            }
                            append_log(&ui, "[*] SIP disconnected.");
                        }
                    })
                    .ok();
                });
            } else if let Some(ui) = ui_weak2.upgrade() {
                ui.set_sip_state(0);
                ui.set_busy(false);
                clear_incoming_caller_ui(&ui);
                append_log(&ui, "[*] SIP disconnected.");
            }
        });
    }

    // ── Callback: Dial ────────────────────────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_dial(move |number| {
            let number = number.trim().to_string();
            let ui_w = ui_weak2.clone();
            if number.is_empty() {
                return;
            }
            let client_opt = {
                let mut s = lock_unpoisoned(&state2);
                s.active_call_incoming = false;
                s.sip_client.clone()
            };
            let Some(client) = client_opt else {
                if let Some(ui) = ui_w.upgrade() {
                    append_log(&ui, "[-] Not connected to SIP.");
                    ui.set_sip_state(0);
                }
                return;
            };
            if let Some(ui) = ui_w.upgrade() {
                append_log(&ui, &format!("[>] Dialling {}…", number));
                ui.set_adding_call(false);
                ui.set_dial_number("".into());
                ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
                ui.set_sip_state(3);
            }
            let ui_w2 = ui_w.clone();
            let state_err = Arc::clone(&state2);
            rt2.spawn(async move {
                if let Err(e) = client.call(&number).await {
                    let err = format!("[-] Call failed: {}", e);
                    let has_legs = !lock_unpoisoned(&state_err).last_call_snapshots.is_empty();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_w2.upgrade() {
                            append_log(&ui, &err);
                            if !has_legs {
                                ui.set_sip_state(2);
                            }
                        }
                    })
                    .ok();
                }
            });
        });
    }

    // ── Callback: Hangup (active / primary leg) ───────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_hangup(move || {
            let (client_opt, only_one_leg, was_incoming) = {
                let mut s = lock_unpoisoned(&state2);
                let single = s.last_call_snapshots.len() <= 1;
                let inc = s.active_call_incoming;
                if single {
                    s.active_call_incoming = false;
                    s.active_incoming_caller = None;
                }
                (s.sip_client.clone(), single, inc)
            };
            if let Some(client) = client_opt {
                if let Some(ui) = ui_weak2.upgrade() {
                    append_log(&ui, "[*] Hanging up…");
                    if only_one_leg {
                        clear_incoming_caller_ui(&ui);
                        ui.set_adding_call(false);
                        ui.set_sip_state(2);
                        if !was_incoming {
                            ui.set_dial_number("".into());
                            ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
                        }
                    }
                }
                rt2.spawn(async move {
                    let _ = client.hangup().await;
                });
            } else if let Some(ui) = ui_weak2.upgrade() {
                clear_incoming_caller_ui(&ui);
                ui.set_sip_state(0);
            }
        });
    }

    // ── Callback: Answer waiting incoming call (holds active call) ───────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_answer_waiting(move |leg_id| {
            let client_opt = lock_unpoisoned(&state2).sip_client.clone();
            let ui_w = ui_weak2.clone();
            if let Some(client) = client_opt {
                if let Some(ui) = ui_w.upgrade() {
                    append_log(&ui, &format!("[+] Holding current call & answering leg {}…", leg_id));
                }
                rt2.spawn(async move {
                    if let Err(e) = client.answer_leg(leg_id as u64).await {
                        let err = format!("[-] Answer waiting failed: {}", e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                append_log(&ui, &err);
                            }
                        })
                        .ok();
                    }
                });
            }
        });
    }

    // ── Callback: Reject waiting incoming call ───────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_reject_waiting(move |leg_id| {
            let client_opt = lock_unpoisoned(&state2).sip_client.clone();
            let ui_w = ui_weak2.clone();
            if let Some(client) = client_opt {
                if let Some(ui) = ui_w.upgrade() {
                    append_log(&ui, &format!("[*] Declining waiting call leg {}…", leg_id));
                }
                rt2.spawn(async move {
                    if let Err(e) = client.reject_leg(leg_id as u64).await {
                        let err = format!("[-] Decline waiting failed: {}", e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                append_log(&ui, &err);
                            }
                        })
                        .ok();
                    }
                });
            }
        });
    }

    // ── Callback: Hang up specific leg ───────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_hangup_leg(move |leg_id| {
            let client_opt = lock_unpoisoned(&state2).sip_client.clone();
            let ui_w = ui_weak2.clone();
            if let Some(client) = client_opt {
                if let Some(ui) = ui_w.upgrade() {
                    append_log(&ui, &format!("[*] Dropping call leg {}…", leg_id));
                }
                rt2.spawn(async move {
                    if let Err(e) = client.hangup_leg(leg_id as u64).await {
                        let err = format!("[-] Drop leg {} failed: {}", leg_id, e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                append_log(&ui, &err);
                            }
                        })
                        .ok();
                    }
                });
            }
        });
    }

    // ── Callback: Toggle Hold / Resume on a specific leg ─────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_toggle_hold_leg(move |leg_id| {
            let (client_opt, want_hold) = {
                let s = lock_unpoisoned(&state2);
                let currently_held = s
                    .last_call_snapshots
                    .iter()
                    .find(|l| l.leg_id == leg_id as u64)
                    .is_some_and(|l| l.local_hold);
                (s.sip_client.clone(), !currently_held)
            };
            let ui_w = ui_weak2.clone();
            if let Some(client) = client_opt {
                if let Some(ui) = ui_w.upgrade() {
                    append_log(
                        &ui,
                        &format!(
                            "[*] {} leg {}…",
                            if want_hold { "Holding" } else { "Resuming" },
                            leg_id
                        ),
                    );
                }
                rt2.spawn(async move {
                    if let Err(e) = client.set_leg_hold(leg_id as u64, want_hold).await {
                        let err = format!(
                            "[-] {} leg {} failed: {}",
                            if want_hold { "Hold" } else { "Resume" },
                            leg_id,
                            e
                        );
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                append_log(&ui, &err);
                            }
                        })
                        .ok();
                    }
                });
            }
        });
    }

    // ── Callback: Swap active & held calls ───────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_swap_calls(move || {
            let client_opt = lock_unpoisoned(&state2).sip_client.clone();
            let ui_w = ui_weak2.clone();
            if let Some(client) = client_opt {
                if let Some(ui) = ui_w.upgrade() {
                    append_log(&ui, "[*] Swapping active & held calls…");
                }
                rt2.spawn(async move {
                    if let Err(e) = client.swap_calls().await {
                        let err = format!("[-] Swap failed: {}", e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                append_log(&ui, &err);
                            }
                        })
                        .ok();
                    }
                });
            }
        });
    }

    // ── Callbacks: Start / Cancel Add Call mode ──────────────────────────
    {
        let ui_weak2 = ui_weak.clone();
        ui.on_start_add_call(move || {
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_adding_call(true);
                ui.set_dial_number("".into());
                ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
            }
        });
    }
    {
        let ui_weak2 = ui_weak.clone();
        ui.on_cancel_add_call(move || {
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_adding_call(false);
                ui.set_dial_number("".into());
                ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
            }
        });
    }

    // ── Callback: Answer incoming call ────────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_answer(move || {
            let client_opt = lock_unpoisoned(&state2).sip_client.clone();
            let state_err = Arc::clone(&state2);
            let ui_w = ui_weak2.clone();
            if let Some(ui) = ui_w.upgrade() {
                append_log(&ui, "[+] Answering incoming call…");
            }
            if let Some(client) = client_opt {
                rt2.spawn(async move {
                    if let Err(e) = client.answer().await {
                        lock_unpoisoned(&state_err).active_incoming_caller = None;
                        let err = format!("[-] Answer failed: {}", e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                append_log(&ui, &err);
                                clear_incoming_caller_ui(&ui);
                                ui.set_sip_state(2);
                            }
                        })
                        .ok();
                    }
                });
            }
        });
    }

    // ── Callback: Reject incoming call ────────────────────────────────────
    {
        let rt2 = Arc::clone(&rt);
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_reject(move || {
            let client_opt = {
                let mut s = lock_unpoisoned(&state2);
                s.active_call_incoming = false;
                s.active_incoming_caller = None;
                s.sip_client.clone()
            };
            let ui_w = ui_weak2.clone();
            if let Some(client) = client_opt {
                if let Some(ui) = ui_w.upgrade() {
                    append_log(&ui, "[*] Declining incoming call…");
                    clear_incoming_caller_ui(&ui);
                    ui.set_sip_state(2);
                }
                rt2.spawn(async move {
                    if let Err(e) = client.reject().await {
                        let err = format!("[-] Decline failed: {}", e);
                        log::error!("{}", err);
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_w.upgrade() {
                                append_log(&ui, &err);
                            }
                        })
                        .ok();
                    }
                });
            } else if let Some(ui) = ui_w.upgrade() {
                clear_incoming_caller_ui(&ui);
                ui.set_sip_state(0);
            }
        });
    }

    // ── Callback: Digit pressed ───────────────────────────────────────────
    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_digit_pressed(move |digit| {
            if let Some(ui) = ui_weak2.upgrade() {
                let mut current = ui.get_dial_number().to_string();
                current.push_str(&digit);
                ui.set_dial_number(current.as_str().into());
                update_dial_suggestions(&ui, &state2, &current);
            }
        });
    }

    // ── Callback: Backspace ───────────────────────────────────────────────
    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_backspace(move || {
            if let Some(ui) = ui_weak2.upgrade() {
                let mut s = ui.get_dial_number().to_string();
                s.pop();
                ui.set_dial_number(s.as_str().into());
                update_dial_suggestions(&ui, &state2, &s);
            }
        });
    }

    // ── Callback: Clear dial ──────────────────────────────────────────────
    {
        let ui_weak2 = ui_weak.clone();
        ui.on_clear_dial(move || {
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_dial_number("".into());
                ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
            }
        });
    }

    // ── Callback: Dial input edited (live contact autocomplete) ──────────
    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_dial_input_changed(move |text| {
            if let Some(ui) = ui_weak2.upgrade() {
                update_dial_suggestions(&ui, &state2, text.as_str());
            }
        });
    }

    // ── Contacts callbacks ────────────────────────────────────────────────
    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_search_changed(move |query| {
            if let Some(ui) = ui_weak2.upgrade() {
                refresh_contacts_model(&ui, &state2, query.as_str());
            }
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_open_import(move || {
            let (is_passphrase, can_merge) = {
                let mut s = lock_unpoisoned(&state2);
                s.pending_csv_path = None;
                (
                    s.contacts_mode == Some(contacts::ProtectionMode::Passphrase),
                    !s.contacts_locked && !s.contacts.is_empty(),
                )
            };
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_import_file_name("No file selected".into());
                ui.set_import_has_file(false);
                ui.set_import_merge(can_merge);
                ui.set_import_enc_mode(if is_passphrase { 1 } else { 0 });
                ui.set_import_passphrase("".into());
                ui.set_import_passphrase_confirm("".into());
                ui.set_contacts_error("".into());
                ui.set_contacts_confirm_delete(false);
                ui.set_contacts_confirm_row(-1);
                ui.set_contacts_view_mode(4);
            }
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_cancel_import(move || {
            let mode = {
                let mut s = lock_unpoisoned(&state2);
                s.pending_csv_path = None;
                current_contacts_view_mode(&s)
            };
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_import_file_name("No file selected".into());
                ui.set_import_has_file(false);
                ui.set_import_passphrase("".into());
                ui.set_import_passphrase_confirm("".into());
                ui.set_contacts_error("".into());
                ui.set_contacts_view_mode(mode);
            }
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_browse_csv(move || {
            let uw = ui_weak2.clone();
            let st = Arc::clone(&state2);
            std::thread::spawn(move || {
                let mut dialog = rfd::FileDialog::new()
                    .set_title("Select Google Contacts CSV")
                    .add_filter("CSV Files", &["csv"]);
                if let Some(downloads) = contacts::default_downloads_dir() {
                    dialog = dialog.set_directory(downloads);
                }
                let picked = dialog.pick_file();
                if let Some(path) = picked {
                    let display_name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "contacts.csv".to_string());
                    lock_unpoisoned(&st).pending_csv_path = Some(path);
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            ui.set_import_file_name(display_name.as_str().into());
                            ui.set_import_has_file(true);
                            ui.set_contacts_error("".into());
                        }
                    })
                    .ok();
                }
            });
        });
    }

    {
        let rt2 = Arc::clone(&rt);
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_submit_import(move || {
            let Some(ui) = ui_weak2.upgrade() else {
                return;
            };
            let enc_mode_idx = ui.get_import_enc_mode();
            let want_merge = ui.get_import_merge();
            let pw = zeroize::Zeroizing::new(ui.get_import_passphrase().to_string());
            let pw_confirm = zeroize::Zeroizing::new(ui.get_import_passphrase_confirm().to_string());

            let (csv_path_opt, store_path_opt, existing_contacts, cached_pw, do_merge) = {
                let s = lock_unpoisoned(&state2);
                let merge = want_merge && !s.contacts_locked && !s.contacts.is_empty();
                let existing = if merge {
                    s.contacts.clone()
                } else {
                    Vec::new()
                };
                let cached = if !s.contacts_locked {
                    s.contacts_passphrase.clone()
                } else {
                    None
                };
                (
                    s.pending_csv_path.clone(),
                    s.contacts_path.clone(),
                    existing,
                    cached,
                    merge,
                )
            };
            let Some(csv_path) = csv_path_opt else {
                ui.set_contacts_error("Please browse and select a CSV file first.".into());
                return;
            };
            let Some(store_path) = store_path_opt else {
                ui.set_contacts_error("Cannot locate %LOCALAPPDATA% for storing contacts.".into());
                return;
            };

            let (mode, pw_opt) = if enc_mode_idx == 1 {
                if pw.is_empty() && pw_confirm.is_empty() {
                    if let Some(existing_pw) = cached_pw {
                        (contacts::ProtectionMode::Passphrase, Some(existing_pw))
                    } else {
                        ui.set_contacts_error("Passphrase must be at least 6 characters.".into());
                        return;
                    }
                } else {
                    if pw.chars().count() < 6 {
                        ui.set_contacts_error("Passphrase must be at least 6 characters.".into());
                        return;
                    }
                    if pw.as_str() != pw_confirm.as_str() {
                        ui.set_contacts_error("Passphrases do not match.".into());
                        return;
                    }
                    (contacts::ProtectionMode::Passphrase, Some(pw))
                }
            } else {
                (contacts::ProtectionMode::Dpapi, None)
            };

            // Clear passphrase fields from UI immediately.
            ui.set_import_passphrase("".into());
            ui.set_import_passphrase_confirm("".into());
            ui.set_contacts_error("".into());
            ui.set_contacts_busy(true);

            let uw = ui_weak2.clone();
            let st = Arc::clone(&state2);
            rt2.spawn(async move {
                let pw_for_state = pw_opt.clone();
                let result = tokio::task::spawn_blocking(
                    move || -> anyhow::Result<(Vec<contacts::Contact>, usize, bool)> {
                        let imported = contacts::import_csv_file(&csv_path)?;
                        if imported.is_empty() {
                            anyhow::bail!("No valid phone numbers found in CSV.");
                        }
                        let (final_list, added_count) = if do_merge {
                            contacts::merge_contacts(&existing_contacts, imported)
                        } else {
                            let c = imported.len();
                            (imported, c)
                        };
                        contacts::save_encrypted(
                            &store_path,
                            &final_list,
                            mode,
                            pw_opt.as_deref().map(|s| s.as_str()),
                        )?;
                        Ok((final_list, added_count, do_merge))
                    },
                )
                .await;

                match result {
                    Ok(Ok((final_list, added_count, merged))) => {
                        let total = final_list.len();
                        {
                            let mut s = lock_unpoisoned(&st);
                            s.contacts = final_list;
                            s.contacts_mode = Some(mode);
                            s.contacts_passphrase = pw_for_state;
                            s.contacts_locked = false;
                            s.pending_csv_path = None;
                        }
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_locked(false);
                                ui.set_import_file_name("No file selected".into());
                                ui.set_import_has_file(false);
                                ui.set_contacts_search("".into());
                                ui.set_contacts_view_mode(
                                    if mode == contacts::ProtectionMode::Passphrase {
                                        2
                                    } else {
                                        1
                                    },
                                );
                                let notice = if merged {
                                    format!(
                                        "Merged {} new contacts ({} total, encrypted). Delete your plaintext CSV and empty Recycle Bin.",
                                        added_count, total
                                    )
                                } else {
                                    format!(
                                        "Imported {} contacts (encrypted). Delete your plaintext CSV and empty Recycle Bin.",
                                        total
                                    )
                                };
                                ui.set_contacts_notice(notice.as_str().into());
                                refresh_contacts_model(&ui, &st, "");
                                let q = ui.get_dial_number().to_string();
                                update_dial_suggestions(&ui, &st, &q);
                                let log_msg = if merged {
                                    format!(
                                        "[CONTACTS] Merged {} new contacts ({} total, encrypted).",
                                        added_count, total
                                    )
                                } else {
                                    format!("[CONTACTS] Imported {} contacts (encrypted).", total)
                                };
                                log_both(&ui, &log_msg);
                            }
                        })
                        .ok();
                    }
                    Ok(Err(e)) => {
                        let err = e.to_string();
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_error(err.as_str().into());
                            }
                        })
                        .ok();
                    }
                    Err(_) => {
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_error("Import task failed unexpectedly.".into());
                            }
                        })
                        .ok();
                    }
                }
            });
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_open_add(move || {
            let (locked, needs_enc) = {
                let s = lock_unpoisoned(&state2);
                (s.contacts_locked, s.contacts_mode.is_none())
            };
            if locked {
                return;
            }
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_add_name("".into());
                ui.set_add_phone("".into());
                ui.set_add_label("".into());
                ui.set_add_needs_enc_mode(needs_enc);
                ui.set_add_enc_mode(0);
                ui.set_add_passphrase("".into());
                ui.set_add_passphrase_confirm("".into());
                ui.set_contacts_error("".into());
                ui.set_contacts_confirm_delete(false);
                ui.set_contacts_confirm_row(-1);
                ui.set_contacts_view_mode(5);
            }
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_cancel_add(move || {
            let mode = {
                let s = lock_unpoisoned(&state2);
                current_contacts_view_mode(&s)
            };
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_add_name("".into());
                ui.set_add_phone("".into());
                ui.set_add_label("".into());
                ui.set_add_passphrase("".into());
                ui.set_add_passphrase_confirm("".into());
                ui.set_contacts_error("".into());
                ui.set_contacts_view_mode(mode);
            }
        });
    }

    {
        let rt2 = Arc::clone(&rt);
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_submit_add(move || {
            let Some(ui) = ui_weak2.upgrade() else {
                return;
            };
            let raw_name = ui.get_add_name().to_string();
            let raw_phone = ui.get_add_phone().to_string();
            let raw_label = ui.get_add_label().to_string();
            let new_contact = match contacts::normalize_manual_contact(&raw_name, &raw_phone, &raw_label) {
                Ok(c) => c,
                Err(e) => {
                    ui.set_contacts_error(e.to_string().as_str().into());
                    return;
                }
            };

            let (locked, existing_mode, cached_pw, store_path_opt, mut working_contacts) = {
                let s = lock_unpoisoned(&state2);
                (
                    s.contacts_locked,
                    s.contacts_mode,
                    s.contacts_passphrase.clone(),
                    s.contacts_path.clone(),
                    s.contacts.clone(),
                )
            };
            if locked {
                ui.set_contacts_error("Unlock contacts before adding a contact.".into());
                return;
            }
            let Some(store_path) = store_path_opt else {
                ui.set_contacts_error("Cannot locate %LOCALAPPDATA% for storing contacts.".into());
                return;
            };

            let (mode, pw_opt) = match existing_mode {
                Some(contacts::ProtectionMode::Dpapi) => (contacts::ProtectionMode::Dpapi, None),
                Some(contacts::ProtectionMode::Passphrase) => match cached_pw {
                    Some(pw) => (contacts::ProtectionMode::Passphrase, Some(pw)),
                    None => {
                        ui.set_contacts_error("Unlock contacts with your passphrase first.".into());
                        return;
                    }
                },
                None => {
                    let enc_idx = ui.get_add_enc_mode();
                    if enc_idx == 1 {
                        let pw = zeroize::Zeroizing::new(ui.get_add_passphrase().to_string());
                        let pw_confirm =
                            zeroize::Zeroizing::new(ui.get_add_passphrase_confirm().to_string());
                        if pw.chars().count() < 6 {
                            ui.set_contacts_error(
                                "Passphrase must be at least 6 characters.".into(),
                            );
                            return;
                        }
                        if pw.as_str() != pw_confirm.as_str() {
                            ui.set_contacts_error("Passphrases do not match.".into());
                            return;
                        }
                        ui.set_add_passphrase("".into());
                        ui.set_add_passphrase_confirm("".into());
                        (contacts::ProtectionMode::Passphrase, Some(pw))
                    } else {
                        (contacts::ProtectionMode::Dpapi, None)
                    }
                }
            };

            if let Err(e) = contacts::add_contact(&mut working_contacts, new_contact) {
                ui.set_contacts_error(e.to_string().as_str().into());
                return;
            }

            ui.set_contacts_error("".into());
            ui.set_contacts_busy(true);

            let uw = ui_weak2.clone();
            let st = Arc::clone(&state2);
            rt2.spawn(async move {
                let pw_for_state = pw_opt.clone();
                let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<contacts::Contact>> {
                    contacts::save_encrypted(
                        &store_path,
                        &working_contacts,
                        mode,
                        pw_opt.as_deref().map(|s| s.as_str()),
                    )?;
                    Ok(working_contacts)
                })
                .await;

                match result {
                    Ok(Ok(updated)) => {
                        let total = updated.len();
                        {
                            let mut s = lock_unpoisoned(&st);
                            s.contacts = updated;
                            s.contacts_mode = Some(mode);
                            s.contacts_passphrase = pw_for_state;
                            s.contacts_locked = false;
                        }
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_locked(false);
                                ui.set_add_name("".into());
                                ui.set_add_phone("".into());
                                ui.set_add_label("".into());
                                ui.set_add_needs_enc_mode(false);
                                ui.set_add_passphrase("".into());
                                ui.set_add_passphrase_confirm("".into());
                                ui.set_contacts_search("".into());
                                ui.set_contacts_error("".into());
                                ui.set_contacts_view_mode(
                                    if mode == contacts::ProtectionMode::Passphrase {
                                        2
                                    } else {
                                        1
                                    },
                                );
                                refresh_contacts_model(&ui, &st, "");
                                let q = ui.get_dial_number().to_string();
                                update_dial_suggestions(&ui, &st, &q);
                                append_log(
                                    &ui,
                                    &format!(
                                        "[CONTACTS] Added 1 contact ({} total, encrypted).",
                                        total
                                    ),
                                );
                            }
                        })
                        .ok();
                    }
                    Ok(Err(e)) => {
                        let err = e.to_string();
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_error(err.as_str().into());
                            }
                        })
                        .ok();
                    }
                    Err(_) => {
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_error("Failed to save contact.".into());
                            }
                        })
                        .ok();
                    }
                }
            });
        });
    }

    {
        let rt2 = Arc::clone(&rt);
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_delete_entry(move |name, phone, label| {
            let Some(ui) = ui_weak2.upgrade() else {
                return;
            };
            if ui.get_contacts_busy() {
                return;
            }

            let (locked, mode_opt, cached_pw, store_path_opt, mut working_contacts) = {
                let s = lock_unpoisoned(&state2);
                (
                    s.contacts_locked,
                    s.contacts_mode,
                    s.contacts_passphrase.clone(),
                    s.contacts_path.clone(),
                    s.contacts.clone(),
                )
            };
            if locked {
                return;
            }
            let (Some(mode), Some(store_path)) = (mode_opt, store_path_opt) else {
                return;
            };
            let pw_opt = if mode == contacts::ProtectionMode::Passphrase {
                match cached_pw {
                    Some(pw) => Some(pw),
                    None => {
                        ui.set_contacts_error("Unlock contacts with your passphrase first.".into());
                        return;
                    }
                }
            } else {
                None
            };

            if !contacts::remove_contact(
                &mut working_contacts,
                name.as_str(),
                phone.as_str(),
                label.as_str(),
            ) {
                let q = ui.get_contacts_search().to_string();
                refresh_contacts_model(&ui, &state2, &q);
                return;
            }

            ui.set_contacts_error("".into());
            ui.set_contacts_busy(true);

            let uw = ui_weak2.clone();
            let st = Arc::clone(&state2);
            rt2.spawn(async move {
                let result = tokio::task::spawn_blocking(
                    move || -> anyhow::Result<Vec<contacts::Contact>> {
                        if working_contacts.is_empty() {
                            contacts::delete_store(&store_path)?;
                        } else {
                            contacts::save_encrypted(
                                &store_path,
                                &working_contacts,
                                mode,
                                pw_opt.as_deref().map(|s| s.as_str()),
                            )?;
                        }
                        Ok(working_contacts)
                    },
                )
                .await;

                match result {
                    Ok(Ok(updated)) => {
                        let is_empty = updated.is_empty();
                        let total = updated.len();
                        {
                            let mut s = lock_unpoisoned(&st);
                            s.contacts = updated;
                            if is_empty {
                                s.contacts_mode = None;
                                s.contacts_passphrase = None;
                                s.contacts_locked = false;
                            }
                        }
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_confirm_row(-1);
                                if is_empty {
                                    ui.set_contacts_locked(false);
                                    ui.set_contacts_view_mode(0);
                                    ui.set_contacts_search("".into());
                                    ui.set_contacts_notice("".into());
                                    ui.set_contacts_total(0);
                                    ui.set_contacts_list(ModelRc::new(VecModel::from(Vec::new())));
                                    ui.set_dial_suggestions(ModelRc::new(VecModel::from(
                                        Vec::new(),
                                    )));
                                    append_log(
                                        &ui,
                                        "[CONTACTS] Deleted last contact; removed encrypted store.",
                                    );
                                } else {
                                    let q = ui.get_contacts_search().to_string();
                                    refresh_contacts_model(&ui, &st, &q);
                                    let dq = ui.get_dial_number().to_string();
                                    update_dial_suggestions(&ui, &st, &dq);
                                    append_log(
                                        &ui,
                                        &format!(
                                            "[CONTACTS] Deleted 1 contact ({} remaining, encrypted).",
                                            total
                                        ),
                                    );
                                }
                            }
                        })
                        .ok();
                    }
                    Ok(Err(e)) => {
                        let err = e.to_string();
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_error(err.as_str().into());
                            }
                        })
                        .ok();
                    }
                    Err(_) => {
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_error("Failed to delete contact.".into());
                            }
                        })
                        .ok();
                    }
                }
            });
        });
    }

    {
        let rt2 = Arc::clone(&rt);
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_unlock(move |passphrase| {
            let Some(ui) = ui_weak2.upgrade() else {
                return;
            };
            let pw = zeroize::Zeroizing::new(passphrase.to_string());
            let store_path_opt = lock_unpoisoned(&state2).contacts_path.clone();
            let Some(store_path) = store_path_opt else {
                ui.set_contacts_error("Cannot locate contacts store path.".into());
                return;
            };
            ui.set_unlock_passphrase("".into());
            ui.set_contacts_error("".into());
            ui.set_contacts_busy(true);

            let uw = ui_weak2.clone();
            let st = Arc::clone(&state2);
            rt2.spawn(async move {
                let result = tokio::task::spawn_blocking(move || {
                    let loaded = contacts::load_encrypted(&store_path, Some(pw.as_str()))?;
                    Ok::<_, anyhow::Error>((loaded, pw))
                })
                .await;

                match result {
                    Ok(Ok(((loaded, mode), pw))) => {
                        let count = loaded.len();
                        {
                            let mut s = lock_unpoisoned(&st);
                            s.contacts = loaded;
                            s.contacts_mode = Some(mode);
                            s.contacts_passphrase = if mode == contacts::ProtectionMode::Passphrase {
                                Some(pw)
                            } else {
                                None
                            };
                            s.contacts_locked = false;
                        }
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_locked(false);
                                ui.set_contacts_view_mode(
                                    if mode == contacts::ProtectionMode::Passphrase {
                                        2
                                    } else {
                                        1
                                    },
                                );
                                let q = ui.get_contacts_search().to_string();
                                refresh_contacts_model(&ui, &st, &q);
                                let dq = ui.get_dial_number().to_string();
                                update_dial_suggestions(&ui, &st, &dq);
                                refresh_active_incoming_banner(&ui, &st);
                                append_log(
                                    &ui,
                                    &format!("[CONTACTS] Unlocked ({} contacts).", count),
                                );
                            }
                        })
                        .ok();
                    }
                    Ok(Err(e)) => {
                        let err = e.to_string();
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_error(err.as_str().into());
                            }
                        })
                        .ok();
                    }
                    Err(_) => {
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_contacts_busy(false);
                                ui.set_contacts_error("Unlock failed unexpectedly.".into());
                            }
                        })
                        .ok();
                    }
                }
            });
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_lock(move || {
            {
                let mut s = lock_unpoisoned(&state2);
                s.contacts.clear(); // Contact derives Zeroize(drop)
                s.contacts_passphrase = None; // Zeroizing<String> wiped on drop
                s.contacts_locked = true;
            }
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_contacts_locked(true);
                ui.set_contacts_view_mode(3);
                ui.set_contacts_search("".into());
                ui.set_contacts_error("".into());
                ui.set_contacts_confirm_row(-1);
                ui.set_contacts_confirm_delete(false);
                ui.set_add_name("".into());
                ui.set_add_phone("".into());
                ui.set_add_label("".into());
                ui.set_add_passphrase("".into());
                ui.set_add_passphrase_confirm("".into());
                ui.set_contacts_total(0);
                ui.set_contacts_list(ModelRc::new(VecModel::from(Vec::new())));
                ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
                refresh_active_incoming_banner(&ui, &state2);
                append_log(&ui, "[CONTACTS] Locked and cleared from memory.");
            }
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        let state2 = Arc::clone(&state);
        ui.on_contacts_delete_all(move || {
            if let Some(ui) = ui_weak2.upgrade() {
                if ui.get_contacts_busy() {
                    return;
                }
            }
            let path_opt = {
                let mut s = lock_unpoisoned(&state2);
                s.contacts.clear();
                s.contacts_mode = None;
                s.contacts_passphrase = None;
                s.contacts_locked = false;
                s.pending_csv_path = None;
                s.contacts_path.clone()
            };
            if let Some(path) = path_opt {
                let _ = contacts::delete_store(&path);
            }
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_contacts_locked(false);
                ui.set_contacts_view_mode(0);
                ui.set_contacts_search("".into());
                ui.set_contacts_error("".into());
                ui.set_contacts_notice("".into());
                ui.set_contacts_confirm_row(-1);
                ui.set_contacts_confirm_delete(false);
                ui.set_add_name("".into());
                ui.set_add_phone("".into());
                ui.set_add_label("".into());
                ui.set_add_passphrase("".into());
                ui.set_add_passphrase_confirm("".into());
                ui.set_contacts_total(0);
                ui.set_contacts_list(ModelRc::new(VecModel::from(Vec::new())));
                ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
                refresh_active_incoming_banner(&ui, &state2);
                append_log(&ui, "[CONTACTS] Deleted encrypted contacts store.");
            }
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        ui.on_contacts_call_entry(move |phone| {
            if let Some(ui) = ui_weak2.upgrade() {
                if ui.get_sip_state() == 3 && ui.get_can_add_call() {
                    ui.set_adding_call(true);
                }
                ui.set_dial_number(phone);
                ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
                ui.set_active_tab(0);
            }
        });
    }

    {
        let ui_weak2 = ui_weak.clone();
        ui.on_contacts_pick_suggestion(move |phone| {
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_dial_number(phone);
                ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
            }
        });
    }

    {
        let rt2 = Arc::clone(&rt);
        let ui_weak2 = ui_weak.clone();
        ui.on_contacts_copy_url(move || {
            if contacts::copy_to_clipboard(contacts::GOOGLE_CONTACTS_URL).is_ok() {
                if let Some(ui) = ui_weak2.upgrade() {
                    ui.set_contacts_url_copied(true);
                }
                let uw = ui_weak2.clone();
                rt2.spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            ui.set_contacts_url_copied(false);
                        }
                    })
                    .ok();
                });
            }
        });
    }

    ui.on_contacts_open_url(move || {
        contacts::open_google_contacts_url();
    });

    // ── Callback: Refresh audio devices ──────────────────────────────────
    {
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_refresh_audio_devices(move || {
            let audio_sel = Arc::clone(&lock_unpoisoned(&state2).audio_selection);
            if let Some(ui) = ui_weak2.upgrade() {
                populate_audio_devices(&ui, &audio_sel);
                append_log(&ui, "[AUDIO] Refreshed system audio devices.");
            }
        });
    }

    // ── Callback: Select microphone ──────────────────────────────────────
    {
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_select_mic(move |name| {
            let name_str = name.to_string();
            let chosen = if name_str == DEFAULT_DEVICE_LABEL || name_str.trim().is_empty() {
                None
            } else {
                Some(name_str.clone())
            };
            let (client_opt, new_sel) = {
                let s = lock_unpoisoned(&state2);
                let mut sel = lock_unpoisoned(&s.audio_selection);
                sel.input_device = chosen;
                (s.sip_client.clone(), sel.clone())
            };
            if let Some(client) = client_opt {
                client.update_audio_selection(new_sel);
            }
            if let Some(ui) = ui_weak2.upgrade() {
                log_both(&ui, &format!("[AUDIO] Mic set to: {}", name_str));
            }
        });
    }

    // ── Callback: Select speaker ─────────────────────────────────────────
    {
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_select_speaker(move |name| {
            let name_str = name.to_string();
            let chosen = if name_str == DEFAULT_DEVICE_LABEL || name_str.trim().is_empty() {
                None
            } else {
                Some(name_str.clone())
            };
            let (client_opt, new_sel) = {
                let s = lock_unpoisoned(&state2);
                let mut sel = lock_unpoisoned(&s.audio_selection);
                sel.output_device = chosen;
                (s.sip_client.clone(), sel.clone())
            };
            if let Some(client) = client_opt {
                client.update_audio_selection(new_sel);
            }
            if let Some(ui) = ui_weak2.upgrade() {
                log_both(&ui, &format!("[AUDIO] Speaker set to: {}", name_str));
            }
        });
    }

    // ── Callback: Toggle microphone mute ─────────────────────────────────
    {
        let state2 = Arc::clone(&state);
        let ui_weak2 = ui_weak.clone();
        ui.on_toggle_mute(move || {
            let (client_opt, muted) = {
                let s = lock_unpoisoned(&state2);
                let mut sel = lock_unpoisoned(&s.audio_selection);
                sel.muted = !sel.muted;
                (s.sip_client.clone(), sel.muted)
            };
            if let Some(client) = client_opt {
                client.set_muted(muted);
            }
            if let Some(ui) = ui_weak2.upgrade() {
                ui.set_mic_muted(muted);
                append_log(
                    &ui,
                    if muted {
                        "[AUDIO] Mic muted."
                    } else {
                        "[AUDIO] Mic unmuted."
                    },
                );
            }
        });
    }

    // ── Single-shot startup: Check Router → Zero-OTP → Connect ───────────
    {
        let router_ip = ui.get_router_ip().trim().to_string();
        ui.set_busy(true);
        ui.set_router_check_state(1);
        log_both(&ui, &format!("[*] Startup: checking router {}…", router_ip));

        let rt_startup = Arc::clone(&rt);
        let state_startup = Arc::clone(&state);
        let ui_weak_startup = ui_weak.clone();
        let tx_startup = sip_event_tx.clone();
        rt.spawn(async move {
            match check_router_status(&router_ip).await {
                Ok(val) => {
                    let pretty =
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    let msg = format!("[+] Router:\n{}", pretty);
                    log::info!("{}", msg);
                    let uw = ui_weak_startup.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            ui.set_router_check_state(2);
                            ui.set_provision_state(1);
                            append_log(&ui, &msg);
                            append_log(&ui, "[*] Startup: attempting Zero-OTP provisioning…");
                        }
                    })
                    .ok();
                }
                Err(e) => {
                    let msg = format!("[-] Startup router check failed: {}", e);
                    log::error!("{}", msg);
                    let uw = ui_weak_startup.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            ui.set_router_check_state(3);
                            ui.set_busy(false);
                            append_log(&ui, &msg);
                        }
                    })
                    .ok();
                    return;
                }
            }

            let progress_ui = ui_weak_startup.clone();
            match provision_zero_otp(&router_ip, move |msg| {
                log::info!("{}", msg);
                let uw = progress_ui.clone();
                slint::invoke_from_event_loop(move || {
                    if let Some(ui) = uw.upgrade() {
                        append_log(&ui, &msg);
                    }
                })
                .ok();
            })
            .await
            {
                Ok(cfg) if cfg.is_valid() => {
                    let display = cfg.display_number().to_string();
                    {
                        let mut s = lock_unpoisoned(&state_startup);
                        s.config = Some(cfg);
                        s.otp_session = None;
                    }
                    log::info!("[+] Startup Zero-OTP succeeded; connecting SIP…");
                    let uw = ui_weak_startup.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            ui.set_has_config(true);
                            ui.set_provision_state(4);
                            ui.set_otp_visible(false);
                            ui.set_landline_number(display.as_str().into());
                            append_log(&ui, "[+] Credentials ready (in memory only).");
                            spawn_sip_connect(&rt_startup, &state_startup, &uw, &tx_startup);
                        }
                    })
                    .ok();
                }
                Ok(_) => {
                    let err = "[-] Startup provisioning returned incomplete credentials.";
                    log::error!("{}", err);
                    let uw = ui_weak_startup.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            append_log(&ui, err);
                            ui.set_provision_state(5);
                            ui.set_busy(false);
                        }
                    })
                    .ok();
                }
                Err(e) => {
                    let err = format!("[-] Startup Zero-OTP failed: {}", e);
                    log::error!("{}", err);
                    let uw = ui_weak_startup.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = uw.upgrade() {
                            append_log(&ui, &err);
                            ui.set_provision_state(5);
                            ui.set_busy(false);
                        }
                    })
                    .ok();
                }
            }
        });
    }

    // ── Run Slint event loop (blocking) ───────────────────────────────────
    ui.run()?;

    // ── Cleanup on close ──────────────────────────────────────────────────
    let client_opt = state.lock().ok().and_then(|mut s| s.sip_client.take());
    if let Some(client) = client_opt {
        rt.block_on(client.disconnect());
    }

    Ok(())
}

// ─── Helper: start a SIP connection (shared by Connect button and startup) ───

fn spawn_sip_connect(
    rt: &Arc<tokio::runtime::Runtime>,
    state: &Arc<Mutex<AppState>>,
    ui_weak: &slint::Weak<AppWindow>,
    sip_event_tx: &mpsc::UnboundedSender<SipEvent>,
) {
    let cfg_opt = lock_unpoisoned(state).config.clone();
    let ui_w = ui_weak.clone();
    let state3 = Arc::clone(state);
    let tx = sip_event_tx.clone();

    match cfg_opt {
        None => {
            if let Some(ui) = ui_w.upgrade() {
                append_log(&ui, "[-] No credentials. Please provision first.");
                ui.set_busy(false);
            }
        }
        Some(cfg) if !cfg.is_valid() => {
            if let Some(ui) = ui_w.upgrade() {
                append_log(&ui, "[-] Incomplete SIP credentials. Please re-provision.");
                ui.set_busy(false);
            }
        }
        Some(cfg) => {
            let (my_gen, audio_sel) = {
                let mut s = lock_unpoisoned(state);
                s.connect_gen = s.connect_gen.wrapping_add(1);
                if let Some(old_client) = s.sip_client.take() {
                    old_client.stop_silent();
                }
                s.active_call_incoming = false;
                s.active_incoming_caller = None;
                (s.connect_gen, Arc::clone(&s.audio_selection))
            };
            if let Some(ui) = ui_w.upgrade() {
                ui.set_busy(true);
                append_log(&ui, "[*] Connecting SIP…");
            }
            rt.spawn(async move {
                let mut client = SipClient::new(cfg, tx, audio_sel);
                match client.start().await {
                    Ok(()) => {
                        let mut s = lock_unpoisoned(&state3);
                        if s.connect_gen == my_gen {
                            s.sip_client = Some(Arc::new(client));
                        } else {
                            // Disconnected or reconnected while connecting; abort stale client
                            drop(s);
                            client.stop_silent();
                        }
                    }
                    Err(e) => {
                        let is_current = lock_unpoisoned(&state3).connect_gen == my_gen;
                        if is_current {
                            let err = format!("[-] SIP start failed: {}", e);
                            log::error!("{}", err);
                            slint::invoke_from_event_loop(move || {
                                if let Some(ui) = ui_w.upgrade() {
                                    append_log(&ui, &err);
                                    ui.set_sip_state(0);
                                    ui.set_busy(false);
                                }
                            })
                            .ok();
                        }
                    }
                }
            });
        }
    }
}

// ─── Helpers: incoming caller & encrypted contacts UI binding ─────────────

fn apply_incoming_caller_ui(ui: &AppWindow, number: &str, name: &str, is_cnap: bool) {
    ui.set_incoming_caller(number.into());
    ui.set_incoming_caller_name(name.into());
    ui.set_incoming_caller_is_cnap(is_cnap);
}

fn clear_incoming_caller_ui(ui: &AppWindow) {
    ui.set_incoming_caller("".into());
    ui.set_incoming_caller_name("".into());
    ui.set_incoming_caller_is_cnap(false);
}

fn refresh_active_incoming_banner(ui: &AppWindow, state: &Arc<Mutex<AppState>>) {
    let resolved = {
        let s = lock_unpoisoned(state);
        s.active_incoming_caller.as_ref().map(|(number, cnap)| {
            let (name, source) = contacts::resolve_caller_name(
                &s.contacts,
                s.contacts_locked,
                number,
                cnap.as_deref(),
            );
            (
                number.clone(),
                name,
                source == contacts::CallerNameSource::Cnap,
            )
        })
    };
    if let Some((number, name, is_cnap)) = resolved {
        apply_incoming_caller_ui(ui, &number, &name, is_cnap);
    }
    refresh_active_calls_ui(ui, state);
}

fn refresh_active_calls_ui(ui: &AppWindow, state: &Arc<Mutex<AppState>>) {
    let (items, waiting, can_add_call, can_swap) = {
        let s = lock_unpoisoned(state);
        let legs = &s.last_call_snapshots;
        let non_ringing: Vec<&CallLegSnapshot> = legs
            .iter()
            .filter(|l| l.status != LegStatus::IncomingRinging)
            .collect();
        let waiting_leg = if !non_ringing.is_empty() {
            legs.iter()
                .find(|l| l.status == LegStatus::IncomingRinging)
        } else {
            None
        };

        let items: Vec<CallLegItem> = non_ringing
            .iter()
            .map(|l| {
                let (name, source) = contacts::resolve_caller_name(
                    &s.contacts,
                    s.contacts_locked,
                    &l.remote_number,
                    l.remote_cnap.as_deref(),
                );
                let status_label = match l.status {
                    LegStatus::Calling => "Calling...",
                    LegStatus::Early => "Ringing...",
                    LegStatus::IncomingRinging => "Ringing...",
                    LegStatus::Connected => "Connected",
                    LegStatus::OnHold => {
                        if l.local_hold && l.remote_hold {
                            "On Hold (Both)"
                        } else if l.remote_hold {
                            "Remote Hold"
                        } else {
                            "On Hold"
                        }
                    }
                    LegStatus::Terminating => "Ending...",
                };
                CallLegItem {
                    leg_id: l.leg_id as i32,
                    display_name: name.as_str().into(),
                    number: l.remote_number.as_str().into(),
                    is_cnap: source == contacts::CallerNameSource::Cnap,
                    status_label: status_label.into(),
                    is_held: l.local_hold || l.remote_hold,
                    is_connected: matches!(l.status, LegStatus::Connected | LegStatus::OnHold),
                    is_incoming: l.is_incoming,
                }
            })
            .collect();

        let waiting = waiting_leg.map(|w| {
            let (name, source) = contacts::resolve_caller_name(
                &s.contacts,
                s.contacts_locked,
                &w.remote_number,
                w.remote_cnap.as_deref(),
            );
            (
                w.leg_id as i32,
                w.remote_number.clone(),
                name,
                source == contacts::CallerNameSource::Cnap,
            )
        });

        let has_ringing = legs.iter().any(|l| l.status == LegStatus::IncomingRinging);
        let has_dialling = legs
            .iter()
            .any(|l| matches!(l.status, LegStatus::Calling | LegStatus::Early));
        let can_add_call = !legs.is_empty() && legs.len() < 2 && !has_ringing && !has_dialling;

        let active_confirmed = legs
            .iter()
            .filter(|l| matches!(l.status, LegStatus::Connected | LegStatus::OnHold) && !l.local_hold)
            .count();
        let held_confirmed = legs
            .iter()
            .filter(|l| matches!(l.status, LegStatus::Connected | LegStatus::OnHold) && l.local_hold)
            .count();
        let can_swap = active_confirmed == 1 && held_confirmed == 1;

        (items, waiting, can_add_call, can_swap)
    };

    ui.set_active_legs(ModelRc::new(VecModel::from(items)));
    ui.set_can_add_call(can_add_call);
    ui.set_can_swap(can_swap);
    if !can_add_call {
        ui.set_adding_call(false);
    }
    if let Some((wid, num, name, is_cnap)) = waiting {
        ui.set_waiting_leg_id(wid);
        ui.set_waiting_caller(num.as_str().into());
        ui.set_waiting_caller_name(name.as_str().into());
        ui.set_waiting_caller_is_cnap(is_cnap);
    } else {
        ui.set_waiting_leg_id(-1);
        ui.set_waiting_caller("".into());
        ui.set_waiting_caller_name("".into());
        ui.set_waiting_caller_is_cnap(false);
    }
}

fn current_contacts_view_mode(s: &AppState) -> i32 {
    if s.contacts_locked {
        3
    } else {
        match s.contacts_mode {
            Some(contacts::ProtectionMode::Dpapi) => 1,
            Some(contacts::ProtectionMode::Passphrase) => 2,
            None => 0,
        }
    }
}

fn init_contacts_store(ui: &AppWindow, state: &Arc<Mutex<AppState>>) {
    let path_opt = lock_unpoisoned(state).contacts_path.clone();
    let Some(path) = path_opt else {
        ui.set_contacts_view_mode(0);
        return;
    };
    match contacts::inspect_store(&path) {
        contacts::StoreStatus::None => {
            ui.set_contacts_view_mode(0);
            ui.set_contacts_locked(false);
        }
        contacts::StoreStatus::Dpapi => match contacts::load_encrypted(&path, None) {
            Ok((loaded, mode)) => {
                let count = loaded.len();
                {
                    let mut s = lock_unpoisoned(state);
                    s.contacts = loaded;
                    s.contacts_mode = Some(mode);
                    s.contacts_locked = false;
                }
                ui.set_contacts_view_mode(1);
                ui.set_contacts_locked(false);
                refresh_contacts_model(ui, state, "");
                append_log(
                    ui,
                    &format!("[CONTACTS] Loaded {} encrypted contacts.", count),
                );
            }
            Err(e) => {
                ui.set_contacts_view_mode(0);
                ui.set_contacts_error(format!("Could not unlock contacts: {}", e).as_str().into());
                append_log(ui, "[-] Failed to decrypt local contacts store.");
            }
        },
        contacts::StoreStatus::Passphrase => {
            {
                let mut s = lock_unpoisoned(state);
                s.contacts_mode = Some(contacts::ProtectionMode::Passphrase);
                s.contacts_locked = true;
            }
            ui.set_contacts_view_mode(3);
            ui.set_contacts_locked(true);
            append_log(
                ui,
                "[CONTACTS] Passphrase-locked store detected. Unlock in Contacts tab.",
            );
        }
    }
}

fn to_contact_item(c: &contacts::Contact) -> ContactItem {
    ContactItem {
        name: c.name.as_str().into(),
        phone: c.phone.as_str().into(),
        label: c.label.as_str().into(),
        initials: c.initials().as_str().into(),
    }
}

fn refresh_contacts_model(ui: &AppWindow, state: &Arc<Mutex<AppState>>, query: &str) {
    let (total, items) = {
        let s = lock_unpoisoned(state);
        if s.contacts_locked {
            (0usize, Vec::new())
        } else {
            let filtered = contacts::filter_contacts(&s.contacts, query, 500);
            let mapped: Vec<ContactItem> = filtered.into_iter().map(to_contact_item).collect();
            (s.contacts.len(), mapped)
        }
    };
    ui.set_contacts_confirm_row(-1);
    ui.set_contacts_total(total as i32);
    ui.set_contacts_list(ModelRc::new(VecModel::from(items)));
}

fn update_dial_suggestions(ui: &AppWindow, state: &Arc<Mutex<AppState>>, query: &str) {
    if query.trim().is_empty() {
        ui.set_dial_suggestions(ModelRc::new(VecModel::from(Vec::new())));
        return;
    }
    let items: Vec<ContactItem> = {
        let s = lock_unpoisoned(state);
        if s.contacts_locked || s.contacts.is_empty() {
            Vec::new()
        } else {
            contacts::filter_contacts(&s.contacts, query, 3)
                .into_iter()
                .map(to_contact_item)
                .collect()
        }
    };
    ui.set_dial_suggestions(ModelRc::new(VecModel::from(items)));
}

// ─── Helper: append a line to the log text property ─────────────────────────

fn populate_audio_devices(ui: &AppWindow, audio_selection: &Arc<Mutex<AudioSelection>>) {
    let devs = list_audio_devices();
    let mut mics: Vec<SharedString> = vec![DEFAULT_DEVICE_LABEL.into()];
    for name in &devs.inputs {
        mics.push(name.as_str().into());
    }
    let mut spks: Vec<SharedString> = vec![DEFAULT_DEVICE_LABEL.into()];
    for name in &devs.outputs {
        spks.push(name.as_str().into());
    }

    let (selected_mic, selected_spk) = {
        let mut sel = lock_unpoisoned(audio_selection);
        let mic_label = match sel.input_device.as_deref() {
            Some(n) if devs.inputs.iter().any(|d| d == n) => n.to_string(),
            _ => {
                sel.input_device = None;
                DEFAULT_DEVICE_LABEL.to_string()
            }
        };
        let spk_label = match sel.output_device.as_deref() {
            Some(n) if devs.outputs.iter().any(|d| d == n) => n.to_string(),
            _ => {
                sel.output_device = None;
                DEFAULT_DEVICE_LABEL.to_string()
            }
        };
        (mic_label, spk_label)
    };

    ui.set_mic_devices(ModelRc::new(VecModel::from(mics)));
    ui.set_speaker_devices(ModelRc::new(VecModel::from(spks)));
    ui.set_selected_mic(selected_mic.as_str().into());
    ui.set_selected_speaker(selected_spk.as_str().into());
    append_log(
        ui,
        &format!(
            "[AUDIO] Found {} mic(s), {} speaker(s).",
            devs.inputs.len(),
            devs.outputs.len()
        ),
    );
}

fn log_both(ui: &AppWindow, msg: &str) {
    if msg.starts_with("[-]") {
        log::error!("{}", msg);
    } else {
        log::info!("{}", msg);
    }
    append_log(ui, msg);
}

fn append_log(ui: &AppWindow, msg: &str) {
    let mut log = ui.get_log_text().to_string();
    log.push_str(msg);
    log.push('\n');
    // Keep last ~4000 bytes without slicing inside a multi-byte UTF-8 character
    if log.len() > 4000 {
        let trim_at = log.ceil_char_boundary(log.len() - 4000);
        if let Some(newline) = log[trim_at..].find('\n') {
            log = log[trim_at + newline + 1..].to_string();
        } else {
            log = log[trim_at..].to_string();
        }
    }
    ui.set_log_text(log.as_str().into());
}
