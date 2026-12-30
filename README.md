# Jio Landline VoIP Desktop App (Rust + Slint)

A native Windows desktop softphone application replicating the behavior of [`arnab8820/jf-landline`](https://github.com/arnab8820/jf-landline). Built with a **Rust** backend and **Slint GUI**.

---

## 🌟 Features

- **Zero-Touch Provisioning (Zero-OTP)**: Automatically discovers the Jio router on `192.168.29.1:8443` and simulates a wired Jio Set-Top Box (`nwk_intf=eth`) to extract SIP authentication credentials directly without needing SMS OTP verification.
- **SMS OTP Fallback**: Option to provision via standard Wi-Fi mode by triggering an SMS OTP to your registered Jio mobile number.
- **Native SIP UA (RFC 3261)**: Implements SIP `REGISTER`, `INVITE`, `ACK`, and `BYE` with HTTP Digest MD5 authentication (`RFC 2617`).
- **Carrier Profile Handshake**: Simulates GSMA/OMA RCS Joyn Blackbird profile parameters and custom device MAC identifier headers (`+sip.instance`).
- **AMR-WB / AMR-NB SDP Negotiation**: Advertises Jio-required codecs (AMR-WB 16kHz, AMR-NB 8kHz, PCMA/PCMU fallback) in SDP.
- **RTP Engine**: RFC 3550 RTP audio stream manager with NAT keepalive silence framing.
- **Slint Desktop GUI**: Responsive dialpad, live status pill (Offline, Registering, Online, In-Call), provisioning controls, and a scrollable real-time activity log.
- **In-Memory Credentials**: SIP credentials stay in memory for the current session instead of being written to disk.

---

## 📁 Directory Structure

```text
d:\Py_Scripts\jVoIP-rs\
├── Cargo.toml          # Rust package manifest & dependencies
├── build.rs            # Slint UI build script
├── ui/
│   └── app.slint       # Slint GUI definition
└── src/
    ├── main.rs         # Application entry point & Slint ↔ Tokio bridge
    ├── config.rs       # In-memory SIP configuration model
    ├── crypto.rs       # djb2 hash, MAC generator & Digest MD5 auth
    ├── provisioner.rs  # Router status check & WAP XML provisioning client
    ├── sip_client.rs   # SIP User Agent (UDP socket, message parser, auth)
    └── rtp_audio.rs    # RFC 3550 RTP packetizer & transmission loop
```

---

## 🚀 Building & Running

### Requirements
- **Rust Toolchain**: `stable-x86_64-pc-windows-msvc` (Rust 1.91+)
- **Windows OS**: Connected to your home **JioFiber** or **Jio AirFiber** Wi-Fi/LAN network.

### Run in Debug Mode
```powershell
cd d:\Py_Scripts\jVoIP-rs
cargo run
```

### Build Optimized Release Executable
```powershell
cd d:\Py_Scripts\jVoIP-rs
cargo build --release
```
The compiled standalone binary will be available at:
`d:\Py_Scripts\jVoIP-rs\target\release\jvoip-rs.exe`

---

## 📖 How to Use

1. **Connect to Jio Wi-Fi / Ethernet**:
   Make sure your laptop is connected to your Jio router network (`192.168.29.1`).
2. **Launch the App**:
   Run `cargo run` or double click `jvoip-rs.exe`. On startup, the app automatically performs a single-shot router check, Zero-OTP provisioning, and SIP connection attempt.
3. **Manual Provisioning (if startup fails)**:
   - If your router uses a different IP, update it and click **`Check Router`**.
   - Click **`⚡ Auto-Provision (Zero-OTP)`** to retry in-memory STB provisioning on port 8443.
   - If your router requires SMS verification, click **`SMS OTP`**, enter the received code, and submit.
4. **Connect Landline**:
   - If not already connected automatically, click **`Connect`** to register with the local IMS server on port 5068.
   - The status indicator will turn **Green (Online)**.
   - Clicking **`Disconnect`** or closing the app tears down any active call (`BYE`/`CANCEL`/`603 Decline`) and sends a SIP de-`REGISTER` (`Expires: 0`).
5. **Place Calls**:
   - Use the on-screen dialpad or type a 10-digit number.
   - Click **`Call`** to place the call.
   - Click **`Hang Up`** when finished.
