//! rtp_audio.rs
//! RFC 3550 RTP packetizer + pure-Rust AMR-NB / AMR-WB / G.711 codecs
//! (`voxr-codec`) + system audio I/O via `cpal` (default or user-selected
//! Bluetooth / wired / USB microphone and speaker).

use amr_nb::{
    rfc4867 as amr_nb_rtp, Decoder as AmrNbDecoder, Dtx as AmrNbDtx, Encoder as AmrNbEncoder,
    Mode as AmrNbMode,
};
use amr_wb::{
    rfc4867 as amr_wb_rtp, Decoder as AmrWbDecoder, Encoder as AmrWbEncoder, Mode as AmrWbMode,
};
use anyhow::{Context, Result};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{Device, Sample, SampleFormat, Stream, StreamConfig};
use rand::Rng;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use voxr_codec::g711::{G711Config, PcmaDecoder, PcmaEncoder, PcmuDecoder, PcmuEncoder};
use voxr_codec::resample::{ResampleQuality, StreamingResampler};
use voxr_codec::{f32_to_i16, i16_to_f32, PacketDecoder, PacketEncoder};

pub const DEFAULT_DEVICE_LABEL: &str = "System Default";
const JITTER_PREBUFFER_FRAMES: usize = 3; // 60 ms @ 20 ms/frame
const MAX_RX_BUFFER_MS: usize = 240;
const MAX_TX_BUFFER_MS: usize = 200;
const UNDERRUN_REBUFFER_MS: usize = 40; // only re-enter prebuffer after 40 ms gap

pub type LogCallback = Arc<dyn Fn(String) + Send + Sync>;

// ─── Codec & Session Configuration ───────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioCodec {
    AmrNb { octet_align: bool, mode: u8 },
    AmrWb { octet_align: bool, mode: u8 },
    Pcma,
    Pcmu,
}

impl AudioCodec {
    pub fn sample_rate_hz(&self) -> u32 {
        match self {
            AudioCodec::AmrNb { .. } | AudioCodec::Pcma | AudioCodec::Pcmu => 8_000,
            AudioCodec::AmrWb { .. } => 16_000,
        }
    }

    pub fn frame_samples(&self) -> usize {
        // 20 ms per RTP frame
        match self {
            AudioCodec::AmrNb { .. } | AudioCodec::Pcma | AudioCodec::Pcmu => 160,
            AudioCodec::AmrWb { .. } => 320,
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            AudioCodec::AmrNb { octet_align, mode } => format!(
                "AMR/8000 (mode={}, {})",
                mode,
                if *octet_align {
                    "octet-align"
                } else {
                    "bw-eff"
                }
            ),
            AudioCodec::AmrWb { octet_align, mode } => format!(
                "AMR-WB/16000 (mode={}, {})",
                mode,
                if *octet_align {
                    "octet-align"
                } else {
                    "bw-eff"
                }
            ),
            AudioCodec::Pcma => "PCMA/8000".to_string(),
            AudioCodec::Pcmu => "PCMU/8000".to_string(),
        }
    }

    fn amr_nb_mode(mode: u8) -> AmrNbMode {
        match mode {
            0 => AmrNbMode::MR475,
            1 => AmrNbMode::MR515,
            2 => AmrNbMode::MR59,
            3 => AmrNbMode::MR67,
            4 => AmrNbMode::MR74,
            5 => AmrNbMode::MR795,
            6 => AmrNbMode::MR102,
            _ => AmrNbMode::MR122,
        }
    }

    fn amr_wb_mode(mode: u8) -> AmrWbMode {
        match mode {
            0 => AmrWbMode::MD66,
            1 => AmrWbMode::MD885,
            2 => AmrWbMode::MD1265,
            3 => AmrWbMode::MD1425,
            4 => AmrWbMode::MD1585,
            5 => AmrWbMode::MD1825,
            6 => AmrWbMode::MD1985,
            7 => AmrWbMode::MD2305,
            _ => AmrWbMode::MD2385,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpConfig {
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_port: u16,
    pub payload_type: u8,
    pub codec: AudioCodec,
    pub dtmf_payload_type: Option<u8>,
}

// ─── Audio Device Discovery & Selection ──────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct AudioDeviceList {
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AudioSelection {
    /// `None` = OS default input device.
    pub input_device: Option<String>,
    /// `None` = OS default output device.
    pub output_device: Option<String>,
    pub muted: bool,
}

fn push_unique_name(list: &mut Vec<String>, name: String) {
    let trimmed = name.trim();
    if !trimmed.is_empty() && !list.iter().any(|existing| existing == trimmed) {
        list.push(trimmed.to_string());
    }
}

/// Enumerate available system microphones and speakers (default, Bluetooth, USB, wired).
pub fn list_audio_devices() -> AudioDeviceList {
    let host = cpal::default_host();
    let mut result = AudioDeviceList::default();

    if let Ok(devs) = host.input_devices() {
        for dev in devs {
            if let Ok(desc) = dev.description() {
                push_unique_name(&mut result.inputs, desc.name().to_string());
            }
        }
    }
    if let Ok(devs) = host.output_devices() {
        for dev in devs {
            if let Ok(desc) = dev.description() {
                push_unique_name(&mut result.outputs, desc.name().to_string());
            }
        }
    }
    result
}

fn resolve_input_device(
    host: &cpal::Host,
    preferred: Option<&str>,
    log_cb: &LogCallback,
) -> Option<(Device, String)> {
    if let Some(target) = preferred.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(devs) = host.input_devices() {
            let mut partial: Option<(Device, String)> = None;
            let target_lower = target.to_ascii_lowercase();
            for dev in devs {
                if let Ok(desc) = dev.description() {
                    let name = desc.name().to_string();
                    if name == target {
                        return Some((dev, name));
                    }
                    if partial.is_none() && name.to_ascii_lowercase().contains(&target_lower) {
                        partial = Some((dev, name));
                    }
                }
            }
            if let Some(found) = partial {
                return Some(found);
            }
        }
        emit_log(
            log_cb,
            format!(
                "[AUDIO] Requested mic '{}' not found; falling back to system default",
                target
            ),
        );
    }
    let dev = host.default_input_device()?;
    let name = dev
        .description()
        .map(|d| d.name().to_string())
        .unwrap_or_else(|_| DEFAULT_DEVICE_LABEL.to_string());
    Some((dev, name))
}

fn resolve_output_device(
    host: &cpal::Host,
    preferred: Option<&str>,
    log_cb: &LogCallback,
) -> Option<(Device, String)> {
    if let Some(target) = preferred.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(devs) = host.output_devices() {
            let mut partial: Option<(Device, String)> = None;
            let target_lower = target.to_ascii_lowercase();
            for dev in devs {
                if let Ok(desc) = dev.description() {
                    let name = desc.name().to_string();
                    if name == target {
                        return Some((dev, name));
                    }
                    if partial.is_none() && name.to_ascii_lowercase().contains(&target_lower) {
                        partial = Some((dev, name));
                    }
                }
            }
            if let Some(found) = partial {
                return Some(found);
            }
        }
        emit_log(
            log_cb,
            format!(
                "[AUDIO] Requested speaker '{}' not found; falling back to system default",
                target
            ),
        );
    }
    let dev = host.default_output_device()?;
    let name = dev
        .description()
        .map(|d| d.name().to_string())
        .unwrap_or_else(|_| DEFAULT_DEVICE_LABEL.to_string());
    Some((dev, name))
}

fn emit_log(cb: &LogCallback, msg: impl Into<String>) {
    let msg = msg.into();
    log::info!("{}", msg);
    cb(msg);
}

// ─── RTP Header ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct RtpHeader {
    pub payload_type: u8,
    #[cfg_attr(not(test), allow(dead_code))]
    pub seq: u16,
    #[cfg_attr(not(test), allow(dead_code))]
    pub timestamp: u32,
    #[cfg_attr(not(test), allow(dead_code))]
    pub ssrc: u32,
}

/// Pack an RTP packet (12-byte header + payload).
pub fn pack_rtp(
    payload: &[u8],
    seq: u16,
    timestamp: u32,
    ssrc: u32,
    payload_type: u8,
    marker: bool,
) -> Vec<u8> {
    let b1: u8 = 2 << 6; // version=2, no P, no X, CC=0
    let b2: u8 = ((marker as u8) << 7) | (payload_type & 0x7F);
    let mut pkt = Vec::with_capacity(12 + payload.len());
    pkt.push(b1);
    pkt.push(b2);
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&timestamp.to_be_bytes());
    pkt.extend_from_slice(&ssrc.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Unpack an RFC 3550 RTP packet (handles CSRC list, header extension, and padding).
pub fn unpack_rtp(packet: &[u8]) -> Option<(RtpHeader, &[u8])> {
    if packet.len() < 12 {
        return None;
    }
    let version = packet[0] >> 6;
    if version != 2 {
        return None;
    }
    let padding = (packet[0] & 0x20) != 0;
    let extension = (packet[0] & 0x10) != 0;
    let csrc_count = (packet[0] & 0x0F) as usize;
    let payload_type = packet[1] & 0x7F;
    let seq = u16::from_be_bytes([packet[2], packet[3]]);
    let timestamp = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);

    let mut offset = 12 + csrc_count * 4;
    if offset > packet.len() {
        return None;
    }
    if extension {
        if offset + 4 > packet.len() {
            return None;
        }
        let ext_words = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4 + ext_words * 4;
        if offset > packet.len() {
            return None;
        }
    }

    let mut end = packet.len();
    if padding {
        let pad_len = *packet.last()? as usize;
        if pad_len == 0 || offset + pad_len > end {
            return None;
        }
        end -= pad_len;
    }

    Some((
        RtpHeader {
            payload_type,
            seq,
            timestamp,
            ssrc,
        },
        &packet[offset..end],
    ))
}

// ─── Codec Encoder / Decoder Wrappers ────────────────────────────────────────

enum CodecEncoder {
    AmrNb(AmrNbEncoder, AmrNbMode, amr_nb_rtp::Packing),
    AmrWb(AmrWbEncoder, AmrWbMode, amr_wb_rtp::Packing),
    Pcma(PcmaEncoder),
    Pcmu(PcmuEncoder),
}

impl CodecEncoder {
    fn from_codec(codec: &AudioCodec) -> Self {
        match *codec {
            AudioCodec::AmrNb { octet_align, mode } => {
                let packing = if octet_align {
                    amr_nb_rtp::Packing::OctetAligned
                } else {
                    amr_nb_rtp::Packing::BandwidthEfficient
                };
                CodecEncoder::AmrNb(
                    AmrNbEncoder::new(AmrNbDtx::Off),
                    AudioCodec::amr_nb_mode(mode),
                    packing,
                )
            }
            AudioCodec::AmrWb { octet_align, mode } => {
                let packing = if octet_align {
                    amr_wb_rtp::Packing::OctetAligned
                } else {
                    amr_wb_rtp::Packing::BandwidthEfficient
                };
                CodecEncoder::AmrWb(
                    AmrWbEncoder::new(false),
                    AudioCodec::amr_wb_mode(mode),
                    packing,
                )
            }
            AudioCodec::Pcma => CodecEncoder::Pcma(PcmaEncoder::new()),
            AudioCodec::Pcmu => CodecEncoder::Pcmu(PcmuEncoder::new()),
        }
    }

    fn encode_rtp_payload(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize> {
        match self {
            CodecEncoder::AmrNb(enc, mode, packing) => {
                let frame_pcm: &[i16; 160] = pcm.try_into().map_err(|_| {
                    anyhow::anyhow!("AMR-NB expected 160 samples, got {}", pcm.len())
                })?;
                let frame = enc.encode(*mode, frame_pcm);
                let payload = amr_nb_rtp::write_rtp(None, &[frame], *packing)
                    .map_err(|e| anyhow::anyhow!("AMR-NB RTP pack error: {}", e))?;
                if payload.len() > out.len() {
                    anyhow::bail!("AMR-NB RTP payload too large: {}", payload.len());
                }
                out[..payload.len()].copy_from_slice(&payload);
                Ok(payload.len())
            }
            CodecEncoder::AmrWb(enc, mode, packing) => {
                let frame_pcm: &[i16; 320] = pcm.try_into().map_err(|_| {
                    anyhow::anyhow!("AMR-WB expected 320 samples, got {}", pcm.len())
                })?;
                let frame = enc.encode(*mode, frame_pcm);
                let payload = amr_wb_rtp::write_rtp(None, &[frame], *packing)
                    .map_err(|e| anyhow::anyhow!("AMR-WB RTP pack error: {}", e))?;
                if payload.len() > out.len() {
                    anyhow::bail!("AMR-WB RTP payload too large: {}", payload.len());
                }
                out[..payload.len()].copy_from_slice(&payload);
                Ok(payload.len())
            }
            CodecEncoder::Pcma(enc) => {
                let encoded = enc
                    .encode_i16(pcm, out)
                    .map_err(|e| anyhow::anyhow!("PCMA encode error: {:?}", e))?;
                Ok(encoded.bytes_written)
            }
            CodecEncoder::Pcmu(enc) => {
                let encoded = enc
                    .encode_i16(pcm, out)
                    .map_err(|e| anyhow::anyhow!("PCMU encode error: {:?}", e))?;
                Ok(encoded.bytes_written)
            }
        }
    }
}

enum CodecDecoder {
    AmrNb(AmrNbDecoder, amr_nb_rtp::Packing),
    AmrWb(AmrWbDecoder, amr_wb_rtp::Packing),
    Pcma(PcmaDecoder),
    Pcmu(PcmuDecoder),
}

impl CodecDecoder {
    fn from_codec(codec: &AudioCodec) -> Self {
        match *codec {
            AudioCodec::AmrNb { octet_align, .. } => {
                let packing = if octet_align {
                    amr_nb_rtp::Packing::OctetAligned
                } else {
                    amr_nb_rtp::Packing::BandwidthEfficient
                };
                CodecDecoder::AmrNb(AmrNbDecoder::new(), packing)
            }
            AudioCodec::AmrWb { octet_align, .. } => {
                let packing = if octet_align {
                    amr_wb_rtp::Packing::OctetAligned
                } else {
                    amr_wb_rtp::Packing::BandwidthEfficient
                };
                CodecDecoder::AmrWb(AmrWbDecoder::new(), packing)
            }
            AudioCodec::Pcma => CodecDecoder::Pcma(PcmaDecoder::new(G711Config::default())),
            AudioCodec::Pcmu => CodecDecoder::Pcmu(PcmuDecoder::new(G711Config::default())),
        }
    }

    fn decode_rtp_payload(&mut self, payload: &[u8], out_pcm: &mut Vec<i16>) -> Result<usize> {
        out_pcm.clear();
        let mut pcm_frame = [0i16; 960];

        match self {
            CodecDecoder::AmrNb(dec, packing) => {
                let (_cmr, frames) = amr_nb_rtp::read_rtp(payload, *packing)
                    .map_err(|e| anyhow::anyhow!("AMR-NB RTP parse error: {}", e))?;
                let mut frame_pcm = [0i16; 160];
                for frame in frames {
                    dec.decode(frame.frame_type, frame.mode, &frame.bits, &mut frame_pcm);
                    out_pcm.extend_from_slice(&frame_pcm);
                }
                Ok(out_pcm.len())
            }
            CodecDecoder::AmrWb(dec, packing) => {
                let (_cmr, frames) = amr_wb_rtp::read_rtp(payload, *packing)
                    .map_err(|e| anyhow::anyhow!("AMR-WB RTP parse error: {}", e))?;
                let mut frame_pcm = [0i16; 320];
                for frame in frames {
                    dec.decode(frame.frame_type, frame.mode, &frame.bits, &mut frame_pcm);
                    out_pcm.extend_from_slice(&frame_pcm);
                }
                Ok(out_pcm.len())
            }
            CodecDecoder::Pcma(dec) => {
                if payload.len() > pcm_frame.len() {
                    anyhow::bail!("PCMA payload too large: {}", payload.len());
                }
                let decoded = dec
                    .decode_i16(payload, &mut pcm_frame)
                    .map_err(|e| anyhow::anyhow!("PCMA decode error: {:?}", e))?;
                out_pcm.extend_from_slice(&pcm_frame[..decoded.samples_per_channel]);
                Ok(out_pcm.len())
            }
            CodecDecoder::Pcmu(dec) => {
                if payload.len() > pcm_frame.len() {
                    anyhow::bail!("PCMU payload too large: {}", payload.len());
                }
                let decoded = dec
                    .decode_i16(payload, &mut pcm_frame)
                    .map_err(|e| anyhow::anyhow!("PCMU decode error: {:?}", e))?;
                out_pcm.extend_from_slice(&pcm_frame[..decoded.samples_per_channel]);
                Ok(out_pcm.len())
            }
        }
    }
}

// ─── Resampler (polyphase FIR via voxr-codec, filtered linear for 44.1 kHz) ─

#[derive(Clone, Copy)]
struct BiquadLowPass {
    b0: f32,
    b1: f32,
    b2: f32,
    a1: f32,
    a2: f32,
    z1: f32,
    z2: f32,
}

impl BiquadLowPass {
    fn new(sample_rate: u32, cutoff_hz: f32) -> Self {
        let fc = cutoff_hz.clamp(50.0, sample_rate as f32 * 0.45);
        let w0 = std::f32::consts::TAU * fc / sample_rate as f32;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / std::f32::consts::SQRT_2; // Butterworth Q = 1/sqrt(2)
        let a0 = 1.0 + alpha;
        Self {
            b0: ((1.0 - cos_w0) * 0.5) / a0,
            b1: (1.0 - cos_w0) / a0,
            b2: ((1.0 - cos_w0) * 0.5) / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    #[inline]
    fn process(&mut self, x: f32) -> f32 {
        let y = self.b0 * x + self.z1;
        self.z1 = self.b1 * x - self.a1 * y + self.z2;
        self.z2 = self.b2 * x - self.a2 * y;
        y
    }
}

enum AudioResampler {
    Passthrough,
    Exact(Box<StreamingResampler>),
    Linear {
        step: f64,
        pos: f64,
        prev: f32,
        has_prev: bool,
        lp_in: Option<[BiquadLowPass; 2]>,
        lp_out: Option<[BiquadLowPass; 2]>,
        scratch: Vec<f32>,
    },
}

impl AudioResampler {
    fn new(from_rate: u32, to_rate: u32) -> Self {
        if from_rate == 0 || to_rate == 0 || from_rate == to_rate {
            return AudioResampler::Passthrough;
        }
        if let Ok(sr) = StreamingResampler::new(from_rate, to_rate, ResampleQuality::Voip) {
            return AudioResampler::Exact(Box::new(sr));
        }
        let (lp_in, lp_out) = if from_rate > to_rate {
            let cutoff = to_rate as f32 * 0.42;
            (
                Some([
                    BiquadLowPass::new(from_rate, cutoff),
                    BiquadLowPass::new(from_rate, cutoff),
                ]),
                None,
            )
        } else {
            let cutoff = from_rate as f32 * 0.45;
            (
                None,
                Some([
                    BiquadLowPass::new(to_rate, cutoff),
                    BiquadLowPass::new(to_rate, cutoff),
                ]),
            )
        };
        AudioResampler::Linear {
            step: from_rate as f64 / to_rate as f64,
            pos: 0.0,
            prev: 0.0,
            has_prev: false,
            lp_in,
            lp_out,
            scratch: Vec::with_capacity(4096),
        }
    }

    fn process(&mut self, input: &[f32], output: &mut Vec<f32>) {
        output.clear();
        if input.is_empty() {
            return;
        }
        match self {
            AudioResampler::Passthrough => {
                output.extend_from_slice(input);
            }
            AudioResampler::Exact(sr) => {
                let needed = sr.output_len(input.len());
                if needed == 0 {
                    return;
                }
                output.resize(needed, 0.0);
                match sr.process_f32(input, output) {
                    Ok(written) => output.truncate(written),
                    Err(_) => output.clear(),
                }
            }
            AudioResampler::Linear {
                step,
                pos,
                prev,
                has_prev,
                lp_in,
                lp_out,
                scratch,
            } => {
                let estimated = ((input.len() as f64) / *step).ceil() as usize + 2;
                output.reserve(estimated);
                let src = if let Some(stages) = lp_in.as_mut() {
                    scratch.clear();
                    scratch.reserve(input.len());
                    for &s in input {
                        let s1 = stages[0].process(s);
                        let y = stages[1].process(s1);
                        scratch.push(y);
                    }
                    scratch.as_slice()
                } else {
                    input
                };
                if !*has_prev {
                    *prev = src[0];
                    *has_prev = true;
                }
                let len = src.len() as f64;
                while *pos < len {
                    let idx = *pos as isize;
                    let frac = (*pos - idx as f64) as f32;
                    let s0 = if idx <= 0 {
                        *prev
                    } else {
                        src.get((idx - 1) as usize).copied().unwrap_or(*prev)
                    };
                    let Some(&s1) = src.get(idx.max(0) as usize) else {
                        break;
                    };
                    let mut sample = s0 + (s1 - s0) * frac;
                    if let Some(stages) = lp_out.as_mut() {
                        sample = stages[0].process(sample);
                        sample = stages[1].process(sample);
                    }
                    output.push(sample);
                    *pos += *step;
                }
                *pos -= len;
                if let Some(&last) = src.last() {
                    *prev = last;
                }
            }
        }
    }
}

// ─── Audio Device Thread (owns !Send cpal Streams on Windows) ────────────────

enum AudioCmd {
    Switch(AudioSelection),
    Stop,
}

const STREAM_ERR_LOG_INTERVAL_MS: u64 = 5_000;

fn make_throttled_err_fn(
    label: &'static str,
    log_cb: LogCallback,
) -> impl FnMut(cpal::Error) + Send + 'static {
    let start = std::time::Instant::now();
    // 0 means no error logged yet.
    let last_log_ms = AtomicU64::new(0);
    let suppressed = AtomicU64::new(0);
    move |err: cpal::Error| {
        let now_ms = start.elapsed().as_millis() as u64 + 1;
        let prev = last_log_ms.load(Ordering::Relaxed);
        if prev != 0 && now_ms.saturating_sub(prev) < STREAM_ERR_LOG_INTERVAL_MS {
            suppressed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        last_log_ms.store(now_ms, Ordering::Relaxed);
        let dropped = suppressed.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            emit_log(
                &log_cb,
                format!(
                    "[-] [AUDIO] {} stream error: {} ({} similar suppressed)",
                    label, err, dropped
                ),
            );
        } else {
            emit_log(&log_cb, format!("[-] [AUDIO] {} stream error: {}", label, err));
        }
    }
}

fn spawn_audio_thread(
    codec_rate: u32,
    frame_samples: usize,
    initial_selection: AudioSelection,
    tx_pcm: Arc<Mutex<VecDeque<i16>>>,
    rx_pcm: Arc<Mutex<VecDeque<i16>>>,
    muted: Arc<AtomicBool>,
    log_cb: LogCallback,
) -> Result<(std_mpsc::Sender<AudioCmd>, std::thread::JoinHandle<()>)> {
    let (cmd_tx, cmd_rx) = std_mpsc::channel::<AudioCmd>();

    let handle = std::thread::Builder::new()
        .name("jvoip-cpal-audio".to_string())
        .spawn(move || {
            let host = cpal::default_host();
            let mut active_in: Option<Stream> = None;
            let mut active_out: Option<Stream> = None;

            let open_streams = |sel: &AudioSelection,
                                active_in: &mut Option<Stream>,
                                active_out: &mut Option<Stream>| {
                // Drop previous streams cleanly before opening replacements
                *active_in = None;
                *active_out = None;

                // Clear stale PCM buffers so device switching stays crisp
                if let Ok(mut q) = tx_pcm.lock() {
                    q.clear();
                }
                if let Ok(mut q) = rx_pcm.lock() {
                    q.clear();
                }

                // ── Input (Microphone) ────────────────────────────────
                match open_input_stream(
                    &host,
                    sel.input_device.as_deref(),
                    codec_rate,
                    Arc::clone(&tx_pcm),
                    Arc::clone(&muted),
                    Arc::clone(&log_cb),
                ) {
                    Ok((stream, desc)) => {
                        if let Err(e) = stream.play() {
                            emit_log(&log_cb, format!("[-] [AUDIO] Mic start failed: {}", e));
                        } else {
                            emit_log(&log_cb, format!("[AUDIO] Mic active: {}", desc));
                            *active_in = Some(stream);
                        }
                    }
                    Err(e) => {
                        emit_log(&log_cb, format!("[-] [AUDIO] Mic unavailable: {}", e));
                    }
                }

                // ── Output (Speaker) ──────────────────────────────────
                match open_output_stream(
                    &host,
                    sel.output_device.as_deref(),
                    codec_rate,
                    frame_samples,
                    Arc::clone(&rx_pcm),
                    Arc::clone(&log_cb),
                ) {
                    Ok((stream, desc)) => {
                        if let Err(e) = stream.play() {
                            emit_log(&log_cb, format!("[-] [AUDIO] Speaker start failed: {}", e));
                        } else {
                            emit_log(&log_cb, format!("[AUDIO] Speaker active: {}", desc));
                            *active_out = Some(stream);
                        }
                    }
                    Err(e) => {
                        emit_log(&log_cb, format!("[-] [AUDIO] Speaker unavailable: {}", e));
                    }
                }
            };

            open_streams(&initial_selection, &mut active_in, &mut active_out);

            while let Ok(cmd) = cmd_rx.recv() {
                match cmd {
                    AudioCmd::Switch(sel) => {
                        muted.store(sel.muted, Ordering::Relaxed);
                        emit_log(&log_cb, "[AUDIO] Switching audio devices…");
                        open_streams(&sel, &mut active_in, &mut active_out);
                    }
                    AudioCmd::Stop => break,
                }
            }

            drop(active_in);
            drop(active_out);
            log::info!("[AUDIO] cpal audio thread stopped");
        })
        .context("Failed to spawn audio thread")?;

    Ok((cmd_tx, handle))
}

fn open_input_stream(
    host: &cpal::Host,
    preferred: Option<&str>,
    target_rate: u32,
    tx_pcm: Arc<Mutex<VecDeque<i16>>>,
    muted: Arc<AtomicBool>,
    log_cb: LogCallback,
) -> Result<(Stream, String)> {
    let (device, name) = resolve_input_device(host, preferred, &log_cb)
        .context("No input (microphone) device found")?;
    let supported = device
        .default_input_config()
        .with_context(|| format!("Reading default input config for '{}'", name))?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.into();
    let dev_rate = config.sample_rate;
    if dev_rate == 0 {
        anyhow::bail!("Audio device '{}' reported invalid sample rate 0 Hz", name);
    }
    let channels = config.channels.max(1) as usize;
    let desc = format!(
        "{} ({} Hz, {} ch, {:?})",
        name, dev_rate, channels, sample_format
    );

    let max_samples = (target_rate as usize * MAX_TX_BUFFER_MS) / 1000;
    let mut resampler = AudioResampler::new(dev_rate, target_rate);
    let mut mono_buf: Vec<f32> = Vec::with_capacity(4096);
    let mut resampled_buf: Vec<f32> = Vec::with_capacity(2048);

    let err_fn = make_throttled_err_fn("Mic", Arc::clone(&log_cb));

    let mut handle_mono = move |mono: &[f32]| {
        if muted.load(Ordering::Relaxed) {
            return;
        }
        resampler.process(mono, &mut resampled_buf);
        if resampled_buf.is_empty() {
            return;
        }
        // Non-blocking try_lock keeps the real-time capture callback from stalling.
        if let Ok(mut q) = tx_pcm.try_lock() {
            for &s in &resampled_buf {
                q.push_back(f32_to_i16(s));
            }
            while q.len() > max_samples {
                q.pop_front();
            }
        }
    };

    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream(
            config,
            move |data: &[f32], _| {
                downmix_to_mono(data, channels, &mut mono_buf, |s| s);
                handle_mono(&mono_buf);
            },
            err_fn,
            None,
        )?,
        SampleFormat::I16 => device.build_input_stream(
            config,
            move |data: &[i16], _| {
                downmix_to_mono(data, channels, &mut mono_buf, i16_to_f32);
                handle_mono(&mono_buf);
            },
            err_fn,
            None,
        )?,
        SampleFormat::U16 => device.build_input_stream(
            config,
            move |data: &[u16], _| {
                downmix_to_mono(data, channels, &mut mono_buf, |s| {
                    (s as f32 - 32768.0) / 32768.0
                });
                handle_mono(&mono_buf);
            },
            err_fn,
            None,
        )?,
        other => anyhow::bail!("Unsupported input sample format: {:?}", other),
    };

    Ok((stream, desc))
}

fn downmix_to_mono<T: Copy>(
    data: &[T],
    channels: usize,
    out: &mut Vec<f32>,
    to_f32: impl Fn(T) -> f32,
) {
    out.clear();
    if channels == 1 {
        out.extend(data.iter().map(|&s| to_f32(s)));
    } else {
        let inv = 1.0 / channels as f32;
        for frame in data.chunks_exact(channels) {
            let mut sum = 0.0f32;
            for &s in frame {
                sum += to_f32(s);
            }
            out.push(sum * inv);
        }
    }
}

fn open_output_stream(
    host: &cpal::Host,
    preferred: Option<&str>,
    codec_rate: u32,
    frame_samples: usize,
    rx_pcm: Arc<Mutex<VecDeque<i16>>>,
    log_cb: LogCallback,
) -> Result<(Stream, String)> {
    let (device, name) = resolve_output_device(host, preferred, &log_cb)
        .context("No output (speaker) device found")?;
    let supported = device
        .default_output_config()
        .with_context(|| format!("Reading default output config for '{}'", name))?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.into();
    let dev_rate = config.sample_rate;
    if dev_rate == 0 {
        anyhow::bail!("Audio device '{}' reported invalid sample rate 0 Hz", name);
    }
    let channels = config.channels.max(1) as usize;
    let desc = format!(
        "{} ({} Hz, {} ch, {:?})",
        name, dev_rate, channels, sample_format
    );

    let prebuffer_samples = frame_samples * JITTER_PREBUFFER_FRAMES;
    let max_out_fifo = (dev_rate as usize * MAX_RX_BUFFER_MS) / 1000;
    let max_drain_in = ((max_out_fifo / 2) as u64 * codec_rate as u64 / dev_rate as u64)
        .max(frame_samples as u64 * 2) as usize;
    let rebuffer_missing = (dev_rate as usize * UNDERRUN_REBUFFER_MS) / 1000;
    let mut resampler = AudioResampler::new(codec_rate, dev_rate);
    let mut in_f32: Vec<f32> = Vec::with_capacity(2048);
    let mut resampled: Vec<f32> = Vec::with_capacity(8192);
    let mut out_fifo: VecDeque<f32> = VecDeque::with_capacity(max_out_fifo + 1024);
    let mut playing = false;
    let mut last_sample: f32 = 0.0;
    let mut underrun_samples: usize = 0;

    let err_fn = make_throttled_err_fn("Speaker", Arc::clone(&log_cb));

    let mut next_mono = move |needed_frames: usize, dst: &mut Vec<f32>| {
        dst.clear();
        dst.reserve(needed_frames);

        // Drain newly decoded codec-rate PCM into our device-rate FIFO (non-blocking)
        in_f32.clear();
        if let Ok(mut q) = rx_pcm.try_lock() {
            if !playing && q.len() >= prebuffer_samples {
                playing = true;
                underrun_samples = 0;
            }
            if playing {
                let headroom = max_out_fifo.saturating_sub(out_fifo.len());
                let max_for_headroom =
                    (headroom as u64 * codec_rate as u64 / dev_rate as u64) as usize;
                let take = q.len().min(max_drain_in).min(max_for_headroom);
                for _ in 0..take {
                    if let Some(s) = q.pop_front() {
                        in_f32.push(i16_to_f32(s));
                    }
                }
            }
        }

        if !in_f32.is_empty() {
            resampler.process(&in_f32, &mut resampled);
            for &s in &resampled {
                out_fifo.push_back(s);
            }
            while out_fifo.len() > max_out_fifo {
                out_fifo.pop_front();
            }
        }

        for _ in 0..needed_frames {
            match out_fifo.pop_front() {
                Some(s) => {
                    last_sample = s;
                    underrun_samples = 0;
                    dst.push(s);
                }
                None => {
                    // Gently decay to silence instead of popping/re-buffering on a 1-sample gap
                    last_sample *= 0.9;
                    dst.push(if playing { last_sample } else { 0.0 });
                    if playing {
                        underrun_samples += 1;
                        if underrun_samples >= rebuffer_missing {
                            playing = false;
                            underrun_samples = 0;
                            last_sample = 0.0;
                        }
                    }
                }
            }
        }
    };

    let mut mono_out: Vec<f32> = Vec::with_capacity(4096);
    let stream = match sample_format {
        SampleFormat::F32 => device.build_output_stream(
            config,
            move |data: &mut [f32], _| {
                let frames = data.len() / channels;
                next_mono(frames, &mut mono_out);
                for (frame, &s) in data.chunks_mut(channels).zip(mono_out.iter()) {
                    frame.fill(s.clamp(-1.0, 1.0));
                }
            },
            err_fn,
            None,
        )?,
        SampleFormat::I16 => device.build_output_stream(
            config,
            move |data: &mut [i16], _| {
                let frames = data.len() / channels;
                next_mono(frames, &mut mono_out);
                for (frame, &s) in data.chunks_mut(channels).zip(mono_out.iter()) {
                    frame.fill(f32_to_i16(s));
                }
            },
            err_fn,
            None,
        )?,
        SampleFormat::U16 => device.build_output_stream(
            config,
            move |data: &mut [u16], _| {
                let frames = data.len() / channels;
                next_mono(frames, &mut mono_out);
                for (frame, &s) in data.chunks_mut(channels).zip(mono_out.iter()) {
                    let sample = u16::from_sample(s.clamp(-1.0, 1.0));
                    frame.fill(sample);
                }
            },
            err_fn,
            None,
        )?,
        other => anyhow::bail!("Unsupported output sample format: {:?}", other),
    };

    Ok((stream, desc))
}

// ─── RTP Session ─────────────────────────────────────────────────────────────

pub struct RtpSession {
    config: RtpConfig,
    stop_tx: Option<oneshot::Sender<()>>,
    tx_done: Option<tokio::task::JoinHandle<()>>,
    rx_done: Option<tokio::task::JoinHandle<()>>,
    audio_cmd_tx: Option<std_mpsc::Sender<AudioCmd>>,
    audio_done: Option<std::thread::JoinHandle<()>>,
    muted: Arc<AtomicBool>,
    tx_pkts: Arc<AtomicU64>,
    rx_pkts: Arc<AtomicU64>,
    log_cb: LogCallback,
}

pub struct RtpStopHandles {
    pub tx: Option<tokio::task::JoinHandle<()>>,
    pub rx: Option<tokio::task::JoinHandle<()>>,
    pub audio: Option<std::thread::JoinHandle<()>>,
}

impl RtpSession {
    pub fn new(config: RtpConfig, log_cb: LogCallback) -> Self {
        RtpSession {
            config,
            stop_tx: None,
            tx_done: None,
            rx_done: None,
            audio_cmd_tx: None,
            audio_done: None,
            muted: Arc::new(AtomicBool::new(false)),
            tx_pkts: Arc::new(AtomicU64::new(0)),
            rx_pkts: Arc::new(AtomicU64::new(0)),
            log_cb,
        }
    }

    pub fn config(&self) -> &RtpConfig {
        &self.config
    }

    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }

    pub fn switch_devices(&self, selection: AudioSelection) {
        self.muted.store(selection.muted, Ordering::Relaxed);
        if let Some(ref tx) = self.audio_cmd_tx {
            let _ = tx.send(AudioCmd::Switch(selection));
        }
    }

    /// Start the UDP RTP TX/RX tasks and the system audio (`cpal`) thread.
    pub async fn start(&mut self, selection: AudioSelection) -> Result<()> {
        let remote_addr: SocketAddr =
            format!("{}:{}", self.config.remote_ip, self.config.remote_port)
                .parse()
                .with_context(|| {
                    format!(
                        "Invalid remote RTP address {}:{}",
                        self.config.remote_ip, self.config.remote_port
                    )
                })?;

        let bind_addr = format!("0.0.0.0:{}", self.config.local_port);
        let socket = UdpSocket::bind(&bind_addr)
            .await
            .with_context(|| format!("Binding RTP UDP socket on {}", bind_addr))?;
        let actual_port = socket.local_addr()?.port();

        emit_log(
            &self.log_cb,
            format!(
                "[RTP] Started 0.0.0.0:{} ↔ {} | PT {} {} | DTMF PT {:?}",
                actual_port,
                remote_addr,
                self.config.payload_type,
                self.config.codec.display_name(),
                self.config.dtmf_payload_type
            ),
        );

        let socket = Arc::new(socket);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        self.stop_tx = Some(stop_tx);

        let (rx_stop_tx, mut rx_stop_rx) = oneshot::channel::<()>();

        let codec_rate = self.config.codec.sample_rate_hz();
        let frame_samples = self.config.codec.frame_samples();
        let max_rx_samples = (codec_rate as usize * MAX_RX_BUFFER_MS) / 1000;

        let tx_pcm = Arc::new(Mutex::new(VecDeque::<i16>::with_capacity(
            (codec_rate as usize * MAX_TX_BUFFER_MS) / 1000 + 512,
        )));
        let rx_pcm = Arc::new(Mutex::new(VecDeque::<i16>::with_capacity(
            max_rx_samples + 512,
        )));

        self.muted.store(selection.muted, Ordering::Relaxed);
        let (audio_cmd_tx, audio_done) = spawn_audio_thread(
            codec_rate,
            frame_samples,
            selection,
            Arc::clone(&tx_pcm),
            Arc::clone(&rx_pcm),
            Arc::clone(&self.muted),
            Arc::clone(&self.log_cb),
        )?;
        self.audio_cmd_tx = Some(audio_cmd_tx);
        self.audio_done = Some(audio_done);

        // ── TX task: drain mic PCM → encode → send RTP every 20 ms ────
        let tx_sock = Arc::clone(&socket);
        let tx_codec = self.config.codec.clone();
        let payload_type = self.config.payload_type;
        let tx_muted = Arc::clone(&self.muted);
        let tx_pkts = Arc::clone(&self.tx_pkts);
        let tx_log = Arc::clone(&self.log_cb);
        let (ssrc, mut seq, mut ts) = {
            let mut rng = rand::rng();
            (
                rng.random_range(100_000..999_999_999),
                rng.random_range(1_000..50_000),
                rng.random_range(10_000..500_000),
            )
        };

        let tx_handle = tokio::spawn(async move {
            let mut encoder = CodecEncoder::from_codec(&tx_codec);
            let mut pcm_frame = vec![0i16; frame_samples];
            let mut rtp_payload = vec![0u8; 512];
            let mut marker = true;
            let mut err_logged = false;
            let mut stop_rx = stop_rx;

            let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(20));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    _ = interval.tick() => {
                        pcm_frame.fill(0);
                        if !tx_muted.load(Ordering::Relaxed) {
                            if let Ok(mut q) = tx_pcm.lock() {
                                let avail = q.len().min(frame_samples);
                                for slot in pcm_frame.iter_mut().take(avail) {
                                    *slot = q.pop_front().unwrap_or(0);
                                }
                            }
                        }

                        match encoder.encode_rtp_payload(&pcm_frame, &mut rtp_payload) {
                            Ok(n) if n > 0 => {
                                let pkt = pack_rtp(
                                    &rtp_payload[..n],
                                    seq,
                                    ts,
                                    ssrc,
                                    payload_type,
                                    marker,
                                );
                                marker = false;
                                match tx_sock.send_to(&pkt, remote_addr).await {
                                    Ok(_) => {
                                        let count = tx_pkts.fetch_add(1, Ordering::Relaxed) + 1;
                                        if count == 1 {
                                            emit_log(
                                                &tx_log,
                                                format!(
                                                    "[RTP TX] First packet sent → {} (pt={}, {} bytes)",
                                                    remote_addr,
                                                    payload_type,
                                                    pkt.len()
                                                ),
                                            );
                                        }
                                    }
                                    Err(e) if !err_logged => {
                                        err_logged = true;
                                        emit_log(&tx_log, format!("[-] [RTP TX] send error: {}", e));
                                    }
                                    Err(_) => {}
                                }
                            }
                            Ok(_) => {}
                            Err(e) if !err_logged => {
                                err_logged = true;
                                emit_log(&tx_log, format!("[-] [RTP TX] {}", e));
                            }
                            Err(_) => {}
                        }
                        seq = seq.wrapping_add(1);
                        ts = ts.wrapping_add(frame_samples as u32);
                    }
                }
            }
            let _ = rx_stop_tx.send(());
            log::info!("RTP TX task stopped");
        });
        self.tx_done = Some(tx_handle);

        // ── RX task: recv RTP → decode → push speaker jitter buffer ───
        let rx_sock = Arc::clone(&socket);
        let rx_codec = self.config.codec.clone();
        let expected_pt = self.config.payload_type;
        let dtmf_pt = self.config.dtmf_payload_type;
        let rx_pkts = Arc::clone(&self.rx_pkts);
        let rx_log = Arc::clone(&self.log_cb);

        let rx_handle = tokio::spawn(async move {
            let mut decoder = CodecDecoder::from_codec(&rx_codec);
            let mut buf = vec![0u8; 2048];
            let mut pcm_out = Vec::<i16>::with_capacity(960);
            let mut decode_err_count: u64 = 0;
            let mut unexpected_pt_logged = false;

            loop {
                tokio::select! {
                    _ = &mut rx_stop_rx => break,
                    res = rx_sock.recv_from(&mut buf) => {
                        match res {
                            Ok((len, src)) => {
                                if src.ip() != remote_addr.ip() {
                                    continue;
                                }
                                let Some((hdr, payload)) = unpack_rtp(&buf[..len]) else {
                                    continue;
                                };
                                if hdr.payload_type != expected_pt {
                                    if dtmf_pt != Some(hdr.payload_type) && !unexpected_pt_logged {
                                        unexpected_pt_logged = true;
                                        emit_log(
                                            &rx_log,
                                            format!(
                                                "[RTP RX] Ignoring unexpected PT {} from {} (expected {})",
                                                hdr.payload_type, src, expected_pt
                                            ),
                                        );
                                    }
                                    continue;
                                }

                                match decoder.decode_rtp_payload(payload, &mut pcm_out) {
                                    Ok(samples) if samples > 0 => {
                                        let count = rx_pkts.fetch_add(1, Ordering::Relaxed) + 1;
                                        if count == 1 {
                                            emit_log(
                                                &rx_log,
                                                format!(
                                                    "[RTP RX] First audio packet ← {} (pt={}, {} bytes → {} samples)",
                                                    src,
                                                    hdr.payload_type,
                                                    payload.len(),
                                                    samples
                                                ),
                                            );
                                        }
                                        if let Ok(mut q) = rx_pcm.lock() {
                                            for &s in &pcm_out {
                                                q.push_back(s);
                                            }
                                            while q.len() > max_rx_samples {
                                                q.pop_front();
                                            }
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(e) => {
                                        decode_err_count += 1;
                                        if decode_err_count <= 3 {
                                            emit_log(
                                                &rx_log,
                                                format!(
                                                    "[-] [RTP RX] {} (pt={}, len={})",
                                                    e,
                                                    hdr.payload_type,
                                                    payload.len()
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                            // On Windows, ICMP Port Unreachable from early TX packets surfaces
                            // as WSAECONNRESET (ConnectionReset) on UDP recv_from; ignore it
                            // so incoming audio stays alive once the remote port opens.
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::ConnectionReset
                                        | std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::TimedOut
                                        | std::io::ErrorKind::Interrupted
                                ) =>
                            {
                                continue;
                            }
                            Err(e) => {
                                emit_log(&rx_log, format!("[-] [RTP RX] recv error: {}", e));
                                break;
                            }
                        }
                    }
                }
            }
            log::info!("RTP RX task stopped");
        });
        self.rx_done = Some(rx_handle);

        Ok(())
    }

    /// Take the stop signal + task/thread handles so an async caller can await
    /// UDP socket and audio device release before starting a replacement session.
    pub fn begin_stop(&mut self) -> RtpStopHandles {
        let had_session = self.stop_tx.is_some()
            || self.audio_cmd_tx.is_some()
            || self.tx_done.is_some()
            || self.rx_done.is_some()
            || self.audio_done.is_some();
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.audio_cmd_tx.take() {
            let _ = tx.send(AudioCmd::Stop);
        }
        if had_session {
            let tx_count = self.tx_pkts.load(Ordering::Relaxed);
            let rx_count = self.rx_pkts.load(Ordering::Relaxed);
            emit_log(
                &self.log_cb,
                format!("[RTP] Stopped (TX={} pkts, RX={} pkts)", tx_count, rx_count),
            );
        }
        RtpStopHandles {
            tx: self.tx_done.take(),
            rx: self.rx_done.take(),
            audio: self.audio_done.take(),
        }
    }

    /// Stop both RTP tasks and close system audio streams.
    pub fn stop(&mut self) {
        let _ = self.begin_stop();
    }
}

impl Drop for RtpSession {
    fn drop(&mut self) {
        self.stop();
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rtp_pack_unpack_with_csrc_ext_padding() {
        let mut pkt = pack_rtp(&[0xAA, 0xBB, 0xCC], 42, 1600, 0x12345678, 96, true);
        let (hdr, payload) = unpack_rtp(&pkt).unwrap();
        assert_eq!(hdr.payload_type, 96);
        assert_eq!(hdr.seq, 42);
        assert_eq!(hdr.timestamp, 1600);
        assert_eq!(hdr.ssrc, 0x12345678);
        assert_eq!(payload, &[0xAA, 0xBB, 0xCC]);

        // Add padding bit + 2 padding bytes
        pkt[0] |= 0x20;
        pkt.push(0x00);
        pkt.push(0x02);
        let (_, payload) = unpack_rtp(&pkt).unwrap();
        assert_eq!(payload, &[0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn test_amr_nb_rtp_roundtrip() {
        let codec = AudioCodec::AmrNb {
            octet_align: true,
            mode: 7,
        };
        let mut enc = CodecEncoder::from_codec(&codec);
        let mut dec = CodecDecoder::from_codec(&codec);
        let pcm: Vec<i16> = (0..160)
            .map(|n| ((n as f32 * 440.0 * std::f32::consts::TAU / 8000.0).sin() * 12000.0) as i16)
            .collect();
        let mut rtp = [0u8; 256];
        let n = enc.encode_rtp_payload(&pcm, &mut rtp).unwrap();
        assert!(
            n > 2,
            "expected non-empty AMR-NB RFC 4867 payload, got {}",
            n
        );
        // CMR=15 in upper nibble -> 0xF0
        assert_eq!(rtp[0] >> 4, 15);
        let mut decoded = Vec::new();
        let count = dec.decode_rtp_payload(&rtp[..n], &mut decoded).unwrap();
        assert_eq!(count, 160);
    }

    #[test]
    fn test_amr_nb_bweff_roundtrip() {
        let codec = AudioCodec::AmrNb {
            octet_align: false,
            mode: 7,
        };
        let mut enc = CodecEncoder::from_codec(&codec);
        let mut dec = CodecDecoder::from_codec(&codec);
        let pcm = vec![0i16; 160];
        let mut rtp = [0u8; 256];
        let n = enc.encode_rtp_payload(&pcm, &mut rtp).unwrap();
        assert!(n > 2);
        let mut decoded = Vec::new();
        let count = dec.decode_rtp_payload(&rtp[..n], &mut decoded).unwrap();
        assert_eq!(count, 160);
    }

    #[test]
    fn test_amr_wb_rtp_roundtrip() {
        let codec = AudioCodec::AmrWb {
            octet_align: true,
            mode: 3, // WB1425 (in Jio incoming mode-set=0,1,2,3)
        };
        let mut enc = CodecEncoder::from_codec(&codec);
        let mut dec = CodecDecoder::from_codec(&codec);
        let pcm: Vec<i16> = (0..320)
            .map(|n| ((n as f32 * 440.0 * std::f32::consts::TAU / 16000.0).sin() * 12000.0) as i16)
            .collect();
        let mut rtp = [0u8; 256];
        let n = enc.encode_rtp_payload(&pcm, &mut rtp).unwrap();
        assert!(n > 2);
        assert_eq!(rtp[0] >> 4, 15);
        let mut decoded = Vec::new();
        let count = dec.decode_rtp_payload(&rtp[..n], &mut decoded).unwrap();
        assert_eq!(count, 320);
    }

    #[test]
    fn test_g711_roundtrip() {
        for codec in [AudioCodec::Pcma, AudioCodec::Pcmu] {
            let mut enc = CodecEncoder::from_codec(&codec);
            let mut dec = CodecDecoder::from_codec(&codec);
            let pcm: Vec<i16> = (0..160).map(|i| (i - 80) * 100).collect();
            let mut rtp = [0u8; 256];
            let n = enc.encode_rtp_payload(&pcm, &mut rtp).unwrap();
            assert_eq!(n, 160);
            let mut decoded = Vec::new();
            let count = dec.decode_rtp_payload(&rtp[..n], &mut decoded).unwrap();
            assert_eq!(count, 160);
        }
    }

    #[test]
    fn test_resampler_exact_and_linear() {
        // Exact 48k -> 8k (960 -> 160)
        let mut r_down = AudioResampler::new(48_000, 8_000);
        let mut out = Vec::new();
        let inp = vec![0.25f32; 960];
        r_down.process(&inp, &mut out);
        assert_eq!(out.len(), 160);

        // Linear fallback 44.1k -> 8k (~160 samples per 882)
        let mut r_lin = AudioResampler::new(44_100, 8_000);
        let inp44 = vec![0.5f32; 882];
        r_lin.process(&inp44, &mut out);
        assert!((out.len() as isize - 160).abs() <= 2);
        assert!((out[out.len() / 2] - 0.5).abs() < 0.01);
    }
}
