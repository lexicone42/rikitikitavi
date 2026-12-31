//! Verified LAN actuation: does the control plane actually change device state?
//!
//! The `kasa` and `credentials` scanners establish that a control port is open
//! without authentication. This scanner demonstrates control with a
//! read → act → re-read → restore → re-read cycle, and classifies each control
//! endpoint along a spectrum:
//!
//! - **OPEN** — the device accepted an anonymous control command and its state
//!   changed (Kasa TCP 9999, Denon/Marantz telnet 23).
//! - **GATED** — the control endpoint answers anonymous clients with an
//!   authorization error; control requires a provisioned credential (Hue
//!   bridge light state requires an app-created user).
//!
//! Cloud-only controls (MyQ-class) have no LAN surface and are out of scope.
//!
//! Every probe is bounded: connect, IO and per-read timeouts, capped response
//! buffers; commands are fixed per-protocol literals. Mutating commands are
//! restored to the state read before the probe, and each finding records
//! whether the restore was observed.

use async_trait::async_trait;
use rikitikitavi_core::{Confidence, Perspective, ScanError, Severity};
use rikitikitavi_models::{Device, Finding, Remediation, ScanContext, config::ScanIntensity};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{Scanner, kasa};

/// Verified-actuation scanner.
pub struct ActuationScanner;

/// Kasa local control port.
const KASA_PORT: u16 = 9999;
/// Denon/Marantz receiver control port (telnet).
const AVR_PORT: u16 = 23;
/// Hue bridge API ports.
const HUE_API_PORTS: &[u16] = &[80, 443];

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// The AVR answers within a few hundred milliseconds; silence this long ends
/// a response.
const LINE_QUIET: Duration = Duration::from_millis(400);
/// Cap on one AVR read: a status dump can follow a set command.
const MAX_LINE_BYTES: usize = 8 * 1024;
/// Cap on a Hue response body.
const MAX_HUE_BYTES: usize = 64 * 1024;
/// Settle time before re-reading AVR power state after a set command.
const AVR_SETTLE: Duration = Duration::from_millis(800);
/// API user for the Hue gate probe. The bridge never creates it; an unknown
/// user is what makes the probe answer "unauthorized user".
const HUE_PROBE_USER: &str = "rikitikitavi";

const KASA_PROTOCOL_REF: &str = "https://github.com/softScheck/tplink-smartplug";
const AVR_PROTOCOL_REF: &str =
    "https://assets.denon.com/documentmaster/uk/avr1713_avr1613_protocol_v860.pdf";
const AVR_HA_REF: &str = "https://www.home-assistant.io/integrations/denonavr/";
const HUE_BRIDGE_REF: &str = "https://www.philips-hue.com/en-us/support/release-notes/bridge";

// ── Kasa relay control ──────────────────────────────────────────────────────

/// What a Kasa actuation probe toggles. Single-outlet plugs report a
/// top-level `relay_state`; multi-outlet devices (EP40 family) report
/// per-outlet states under `children` and select the outlet with `index`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KasaTarget {
    Relay,
    Outlet(usize),
}

/// Toggleable targets of a device, in probe order. Empty when the device
/// reports no 0/1 state at all (bulbs, strips without per-child state).
fn kasa_targets(info: &kasa::Sysinfo) -> Vec<KasaTarget> {
    if let Some(relay) = info.relay_state {
        if relay <= 1 {
            return vec![KasaTarget::Relay];
        }
        return Vec::new();
    }
    info.child_states
        .iter()
        .enumerate()
        .filter(|(_, state)| state.is_some_and(|s| s <= 1))
        .map(|(index, _)| KasaTarget::Outlet(index))
        .collect()
}

/// The state a target currently reports.
fn kasa_observe(info: &kasa::Sysinfo, target: KasaTarget) -> Option<u8> {
    match target {
        KasaTarget::Relay => info.relay_state,
        KasaTarget::Outlet(index) => info.child_states.get(index).copied().flatten(),
    }
}

/// Kasa relay-set payload variants for one target, tried in order until the
/// observed state changes. Firmware dialects differ: an HS103(US) on sw
/// 1.0.4 accepts `{"state":N}` and rejects `{"relay_state":N}`; older units
/// take the reverse. An EP40(US) on sw 1.0.4 accepts `{"state":N,"index":I}`
/// and rejects both `{"relay_state":N,"index":I}` and `set_child_relay_state`.
/// The state re-read, not the ack, is the verdict.
fn kasa_set_relay_variants(target: KasaTarget, state: u8) -> Vec<String> {
    match target {
        KasaTarget::Relay => vec![
            serde_json::json!({"system": {"set_relay_state": {"state": state}}}).to_string(),
            serde_json::json!({"system": {"set_relay_state": {"relay_state": state}}}).to_string(),
            serde_json::json!({"system": {"set_relays_state": {"relay_state": state}}}).to_string(),
        ],
        KasaTarget::Outlet(index) => vec![
            serde_json::json!({"system": {"set_relay_state": {"state": state, "index": index}}})
                .to_string(),
            serde_json::json!({"system": {"set_relay_state": {"relay_state": state, "index": index}}})
                .to_string(),
        ],
    }
}

/// Restore outcome shared by the Kasa and AVR findings: the description
/// phrase, the compact evidence text, and the confidence it implies. A
/// finding is Confirmed only when the post-restore re-read shows the
/// original state.
fn restore_outcome<T: PartialEq>(initial: &T, restored: Option<T>) -> (String, String, Confidence) {
    match restored {
        Some(v) if v == *initial => (
            "restored the original state".to_owned(),
            "restored".to_owned(),
            Confidence::Confirmed,
        ),
        Some(_) => (
            "restored toward the original (re-read not confirmed)".to_owned(),
            "restore not confirmed".to_owned(),
            Confidence::Probable,
        ),
        None => (
            "restored toward the original (re-read unobserved)".to_owned(),
            "restore unobserved".to_owned(),
            Confidence::Probable,
        ),
    }
}

/// Read → act → re-read → restore → re-read on a Kasa plug.
///
/// Returns `None` when the device reports no toggleable state or no payload
/// variant changes it; the `kasa` scanner's open-control finding stands on
/// its own in that case.
async fn kasa_actuation(ip: IpAddr, port: u16) -> Option<Finding> {
    let before = kasa::read_sysinfo(ip, port).await?;
    let targets = kasa_targets(&before);
    if targets.is_empty() {
        tracing::debug!(%ip, "Kasa device reports no toggleable 0/1 state");
        return None;
    }

    let mut working: Option<(KasaTarget, usize, u8)> = None;
    'candidates: for &target in &targets {
        let Some(initial) = kasa_observe(&before, target) else {
            continue;
        };
        let flipped = 1 - initial;
        let variants = kasa_set_relay_variants(target, flipped);
        for (index, variant) in variants.iter().enumerate() {
            // The ack body is not trusted; only the state re-read decides.
            let _ = kasa::send_command(ip, port, &kasa::frame(variant)).await;
            let changed = kasa::read_sysinfo(ip, port)
                .await
                .is_some_and(|info| kasa_observe(&info, target) == Some(flipped));
            if changed {
                working = Some((target, index, initial));
                break 'candidates;
            }
        }
    }
    let Some((target, index, initial)) = working else {
        tracing::debug!(%ip, "no Kasa relay-set variant changed the device state");
        return None;
    };
    let flipped = 1 - initial;

    let restore = kasa_set_relay_variants(target, initial);
    let _ = kasa::send_command(ip, port, &kasa::frame(&restore[index])).await;
    let restored = kasa::read_sysinfo(ip, port)
        .await
        .and_then(|info| kasa_observe(&info, target));
    let (restore_phrase, restore_text, confidence) = restore_outcome(&initial, restored);

    let label = before.label();
    let state_name = match target {
        KasaTarget::Relay => "relay_state".to_owned(),
        KasaTarget::Outlet(outlet) => format!("outlet {outlet} state"),
    };
    let severity = if before.switches_mains {
        Severity::High
    } else {
        Severity::Medium
    };

    Some(
        Finding::new(
            "actuation",
            &format!("TP-Link Kasa device actuates without authentication on {ip}:{port}"),
            &format!(
                "The {label} at {ip}:{port} accepted an anonymous relay command over its \
                 LAN control port and changed state: the scan read the current state, sent \
                 the set command with no credentials, observed the new state, and \
                 {restore_phrase}. The Kasa LAN protocol carries no authentication, so \
                 any host on this L2 segment can operate the device."
            ),
            severity,
        )
        .with_confidence(confidence)
        .with_ip(ip)
        .with_port(port)
        .with_service("kasa")
        .with_cwe("CWE-306")
        .with_remediation(open_control_remediation(before.switches_mains))
        .with_evidence(format!(
            "{state_name} {initial}->{flipped}; {restore_text}; payload {}",
            kasa_set_relay_variants(target, flipped)[index]
        ))
        .with_references(refs![KASA_PROTOCOL_REF]),
    )
}

// ── Denon/Marantz receiver control ──────────────────────────────────────────

/// Receiver power state, as reported by the `PW?` query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DenonPower {
    On,
    Standby,
}

/// Parse an AVR power line. Accepts the classic `PW00`/`PW01` form and the
/// `PWSTANDBY`/`PWON` form an AVR-X1800H uses. A set command can be followed
/// by a status dump, so every `\r`/`\n`-separated token is scanned and the
/// first power token wins.
fn parse_denon_power(text: &str) -> Option<DenonPower> {
    for token in text.split(['\r', '\n']) {
        match token.trim() {
            "PWSTANDBY" | "PW00" => return Some(DenonPower::Standby),
            "PWON" | "PW01" => return Some(DenonPower::On),
            _ => {}
        }
    }
    None
}

/// AVR power-set command variants for one state, tried in order until the
/// re-read confirms. The X1800H accepts the keyword form; older receivers
/// take the numeric `PW00`/`PW01` form.
const fn denon_power_set_variants(state: DenonPower) -> [&'static str; 2] {
    match state {
        DenonPower::On => ["PWON", "PW01"],
        DenonPower::Standby => ["PWSTANDBY", "PW00"],
    }
}

/// Parse an AVR volume line: `MV` followed by digits in tenths of a dB
/// (`MV425` = 42.5). `MVMAX` carries no value and does not match.
fn parse_denon_volume(text: &str) -> Option<u16> {
    for token in text.split(['\r', '\n']) {
        if let Some(value) = token
            .trim()
            .strip_prefix("MV")
            .and_then(|digits| digits.parse::<u16>().ok())
        {
            return Some(value);
        }
    }
    None
}

/// Send one AVR command, terminated with a bare CR, and read the response
/// until the line goes quiet or the buffer cap is reached.
///
/// The X1800H silently ignores `PW=`-form commands carrying a CRLF
/// terminator; bare keywords (`PWON`, `PWSTANDBY`, `MV425`) work with any
/// terminator, so CR is the safe common denominator.
async fn denon_cmd(stream: &mut TcpStream, command: &str) -> Option<String> {
    tokio::time::timeout(
        IO_TIMEOUT,
        stream.write_all(format!("{command}\r").as_bytes()),
    )
    .await
    .ok()?
    .ok()?;

    let mut buffer: Vec<u8> = Vec::new();
    loop {
        match tokio::time::timeout(LINE_QUIET, stream.read_buf(&mut buffer)).await {
            Ok(Ok(read)) if read > 0 => {
                if buffer.len() >= MAX_LINE_BYTES {
                    break;
                }
            }
            // EOF, read error, or quiet: the response is complete.
            _ => break,
        }
    }
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

/// Connect and read the power state, retrying once on an empty first
/// response.
///
/// A concurrent banner grab (port 23 is in the banner scanner's set) can
/// hold the receiver's single control connection; the taken connection
/// answers nothing, so the retry gets a fresh one.
async fn denon_connect_read_power(addr: SocketAddr) -> Option<(TcpStream, String)> {
    for _ in 0..2 {
        let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .ok()?
            .ok()?;
        let resp = denon_cmd(&mut stream, "PW?").await?;
        if !resp.is_empty() {
            return Some((stream, resp));
        }
    }
    None
}

/// Read → act → re-read → restore → re-read over the receiver's telnet
/// control protocol. One connection carries the whole exchange: the receiver
/// accepts a single control connection.
async fn denon_actuation(ip: IpAddr, port: u16) -> Option<Finding> {
    let addr = SocketAddr::new(ip, port);
    let (mut stream, power_resp) = denon_connect_read_power(addr).await?;
    let initial = parse_denon_power(&power_resp)?;
    let volume = denon_cmd(&mut stream, "MV?")
        .await
        .and_then(|resp| parse_denon_volume(&resp));

    let target = match initial {
        DenonPower::On => DenonPower::Standby,
        DenonPower::Standby => DenonPower::On,
    };

    // Each set tries the keyword dialect, then the numeric one; the re-read
    // decides. Restore is attempted on every path that sent a set, so the
    // receiver never keeps the flipped state on a failed re-read.
    let mut after = None;
    for cmd in denon_power_set_variants(target) {
        let _ = denon_cmd(&mut stream, cmd).await;
        tokio::time::sleep(AVR_SETTLE).await;
        after = denon_cmd(&mut stream, "PW?")
            .await
            .as_deref()
            .and_then(parse_denon_power);
        if after == Some(target) {
            break;
        }
    }
    let mut restored = None;
    for cmd in denon_power_set_variants(initial) {
        let _ = denon_cmd(&mut stream, cmd).await;
        tokio::time::sleep(AVR_SETTLE).await;
        restored = denon_cmd(&mut stream, "PW?")
            .await
            .as_deref()
            .and_then(parse_denon_power);
        if restored == Some(initial) {
            break;
        }
    }
    if after != Some(target) {
        tracing::debug!(%ip, "AVR power command did not take effect");
        return None;
    }
    let (restore_phrase, restore_text, confidence) = restore_outcome(&initial, restored);
    let volume_text = volume.map_or_else(|| "unreadable".to_owned(), |v| format!("MV{v}"));

    Some(
        Finding::new(
            "actuation",
            &format!("Denon/Marantz receiver actuates without authentication on {ip}:{port}"),
            &format!(
                "The Denon/Marantz receiver at {ip}:{port} accepted an anonymous power \
                 command over its telnet control protocol: the scan read the power state, \
                 sent the set command with no credentials, observed the new state, and \
                 {restore_phrase}. Volume at scan time: {volume_text}. Any host on the \
                 LAN can operate the receiver; the control protocol has no authentication."
            ),
            Severity::Medium,
        )
        .with_confidence(confidence)
        .with_ip(ip)
        .with_port(port)
        .with_service("Telnet")
        .with_cwe("CWE-306")
        .with_remediation(open_control_remediation(false))
        .with_evidence(format!(
            "power {initial:?}->{target:?} ({restore_text}); volume {volume_text}"
        ))
        .with_references(refs![AVR_PROTOCOL_REF, AVR_HA_REF]),
    )
}

// ── Hue bridge control gate ─────────────────────────────────────────────────

/// Hue light-control gate: the bridge answers an unauthenticated
/// `/api/<user>/lights` request with HTTP 200 and an error body naming the
/// missing app-created user, so control is gated rather than open.
fn parse_hue_control_gate(text: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let first = value.as_array()?.first()?;
    first
        .get("error")?
        .get("description")?
        .as_str()
        .map(str::to_owned)
}

/// Philips/Signify vendor or a Hue-ish hostname. The bridge identifies
/// itself through its API response, so a miss here only skips the probe.
fn is_hue_bridge(device: &Device) -> bool {
    let vendor = device.vendor.as_deref().unwrap_or("").to_lowercase();
    let hostname = device.hostname.as_deref().unwrap_or("").to_lowercase();
    vendor.contains("philips") || vendor.contains("signify") || hostname.contains("hue")
}

/// The gate-probe URL. IPv6 literals need brackets in the authority.
fn hue_api_url(ip: IpAddr, port: u16) -> String {
    let scheme = if port == 443 { "https" } else { "http" };
    let authority = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    format!("{scheme}://{authority}:{port}/api/{HUE_PROBE_USER}/lights")
}

async fn hue_gate(client: &reqwest::Client, ip: IpAddr, port: u16) -> Option<Finding> {
    let url = hue_api_url(ip, port);
    let resp = client.get(&url).send().await.ok()?;
    let body = crate::http_util::read_body_capped(resp, MAX_HUE_BYTES).await;
    let gate = parse_hue_control_gate(&body)?;

    Some(
        Finding::new(
            "actuation",
            &format!("Hue bridge light control gated by app-created user on {ip}:{port}"),
            &format!(
                "The Hue bridge at {ip}:{port} serves /api/config to any LAN client, but \
                 light state control requires a user created by the companion app: an \
                 unauthenticated request to /api/{HUE_PROBE_USER}/lights was answered \
                 with \"{gate}\". A LAN attacker can read the bridge configuration but \
                 cannot actuate lights without first provisioning a user — control is \
                 gated, unlike the open Kasa and AVR control planes."
            ),
            Severity::Info,
        )
        .with_confidence(Confidence::Confirmed)
        .with_ip(ip)
        .with_port(port)
        .with_service("http")
        .with_evidence(format!("GET /api/{HUE_PROBE_USER}/lights -> {gate}"))
        .with_references(refs![HUE_BRIDGE_REF]),
    )
}

// ── Remediation ─────────────────────────────────────────────────────────────

/// Segmentation advice for a control port that any LAN host can operate.
fn open_control_remediation(switches_mains: bool) -> Remediation {
    let what = if switches_mains {
        "mains power"
    } else {
        "device state"
    };
    Remediation {
        description: format!(
            "The control port accepts commands from any host on the LAN: anyone here can \
             change the {what} of this device. Segment the device, or filter the control \
             port, if it should not be controllable by every client."
        ),
        steps: vec![
            "List the LAN clients that legitimately need to control the device.".to_owned(),
            "Filter the control port to those clients with a host firewall, or move the \
             device to an IoT VLAN with a gateway rule; note that same-subnet clients \
             bypass gateway rules entirely."
                .to_owned(),
            "Re-scan and confirm the actuation finding is gone or downgraded.".to_owned(),
        ],
        effort: Some("15 minutes".to_owned()),
    }
}

// ── Scanner ─────────────────────────────────────────────────────────────────

#[async_trait]
impl Scanner for ActuationScanner {
    fn id(&self) -> &'static str {
        "actuation"
    }

    fn name(&self) -> &'static str {
        "Verified LAN Actuation"
    }

    fn supported_perspectives(&self) -> &[Perspective] {
        &[
            Perspective::Unauthenticated,
            Perspective::Authenticated,
            Perspective::Privileged,
        ]
    }

    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, ScanError> {
        let mut findings = Vec::new();
        self.scan_collecting(ctx, &mut findings).await?;
        Ok(findings)
    }

    async fn scan_collecting(
        &self,
        ctx: &ScanContext,
        sink: &mut Vec<Finding>,
    ) -> Result<(), ScanError> {
        tracing::info!("running verified-actuation scan");

        if !ctx.config.intensity.at_least(ScanIntensity::Active) {
            tracing::info!("skipping actuation scan in quick scan mode");
            return Ok(());
        }

        let exclusions = ctx
            .config
            .exclusions()
            .map_err(|e| ScanError::ScannerFailed {
                scanner: "actuation".to_owned(),
                message: e.to_string(),
            })?;

        // The Hue gate probe needs a client; a build failure skips only Hue.
        let hue_client = unauthenticated_hue_client();
        if hue_client.is_none() {
            tracing::warn!("could not build the Hue probe client; skipping Hue gate");
        }

        // Findings are pushed per device as each probe completes, so a budget
        // overrun keeps the devices that finished instead of none.
        for device in &ctx.discovered_devices {
            if exclusions.excludes_device(device) {
                continue;
            }
            let ports: Vec<u16> = device.open_ports.iter().map(|p| p.port).collect();

            if ports.contains(&KASA_PORT)
                && let Some(finding) = kasa_actuation(device.ip, KASA_PORT).await
            {
                sink.push(finding);
            }

            if ports.contains(&AVR_PORT)
                && crate::credentials::is_denon_marantz_avr(device)
                && let Some(finding) = denon_actuation(device.ip, AVR_PORT).await
            {
                sink.push(finding);
            }

            if let Some(client) = &hue_client
                && is_hue_bridge(device)
                && ports.iter().any(|p| HUE_API_PORTS.contains(p))
            {
                for port in HUE_API_PORTS {
                    if !ports.contains(port) {
                        continue;
                    }
                    if let Some(finding) = hue_gate(client, device.ip, *port).await {
                        sink.push(finding);
                        break;
                    }
                }
            }
        }

        tracing::info!(findings_count = sink.len(), "actuation scan complete");
        Ok(())
    }

    fn estimated_duration_secs(&self) -> u64 {
        60
    }

    fn relevant_ports(&self) -> &[u16] {
        &[KASA_PORT, AVR_PORT, 80, 443]
    }
}

fn unauthenticated_hue_client() -> Option<reqwest::Client> {
    crate::http_util::unauthenticated_probe_client(IO_TIMEOUT, reqwest::redirect::Policy::none())
        .ok()
}

/// Parser entry points for the fuzz harness.
#[cfg(feature = "fuzzing")]
pub mod fuzz {
    #[must_use]
    pub fn denon_power(text: &str) -> bool {
        super::parse_denon_power(text).is_some()
    }
    #[must_use]
    pub fn denon_volume(text: &str) -> bool {
        super::parse_denon_volume(text).is_some()
    }
    #[must_use]
    pub fn hue_gate(text: &str) -> bool {
        super::parse_hue_control_gate(text).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rikitikitavi_core::NetworkMode;
    use rikitikitavi_models::device::{OpenPort, PortProtocol};

    #[test]
    fn denon_power_parses_both_dialects() {
        assert_eq!(parse_denon_power("PWSTANDBY"), Some(DenonPower::Standby));
        assert_eq!(parse_denon_power("PWON"), Some(DenonPower::On));
        assert_eq!(parse_denon_power("PW00"), Some(DenonPower::Standby));
        assert_eq!(parse_denon_power("PW01"), Some(DenonPower::On));
    }

    #[test]
    fn denon_power_finds_the_first_token_in_a_dump() {
        // A set command can be followed by a status dump.
        assert_eq!(
            parse_denon_power("PWON\rZ2ON\rZ2SLPOFF\rSLPOFF\rMVMAX 98"),
            Some(DenonPower::On)
        );
        assert_eq!(
            parse_denon_power("\nPWSTANDBY\r\n"),
            Some(DenonPower::Standby)
        );
        assert_eq!(parse_denon_power("no power here"), None);
        assert_eq!(parse_denon_power(""), None);
    }

    #[test]
    fn denon_power_set_variants_try_keyword_first() {
        assert_eq!(denon_power_set_variants(DenonPower::On), ["PWON", "PW01"]);
        assert_eq!(
            denon_power_set_variants(DenonPower::Standby),
            ["PWSTANDBY", "PW00"]
        );
    }

    #[test]
    fn restore_outcome_downgrades_unconfirmed_restores() {
        let (phrase, text, conf) = restore_outcome(&0u8, Some(0));
        assert!(phrase.contains("restored the original"));
        assert_eq!(text, "restored");
        assert_eq!(conf, Confidence::Confirmed);

        let (phrase, text, conf) = restore_outcome(&0u8, Some(1));
        assert!(phrase.contains("not confirmed"));
        assert_eq!(text, "restore not confirmed");
        assert_eq!(conf, Confidence::Probable);

        let (phrase, text, conf) = restore_outcome(&0u8, None);
        assert!(phrase.contains("unobserved"));
        assert_eq!(text, "restore unobserved");
        assert_eq!(conf, Confidence::Probable);
    }

    #[test]
    fn hue_api_url_brackets_ipv6() {
        let v4: IpAddr = "192.168.1.169".parse().unwrap();
        let v6: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(
            hue_api_url(v4, 80),
            "http://192.168.1.169:80/api/rikitikitavi/lights"
        );
        assert_eq!(
            hue_api_url(v6, 80),
            "http://[fe80::1]:80/api/rikitikitavi/lights"
        );
    }

    #[test]
    fn kasa_outlet_positions_survive_children_without_state() {
        // A child lacking `state` must not shift later outlets' indices.
        let strip = kasa::parse_sysinfo(
            r#"{"system":{"get_sysinfo":{"model":"HS300","children":[{"id":"a"},{"state":1},{"state":0}]}}}"#,
        )
        .unwrap();
        assert_eq!(kasa_observe(&strip, KasaTarget::Outlet(0)), None);
        assert_eq!(kasa_observe(&strip, KasaTarget::Outlet(1)), Some(1));
        assert_eq!(kasa_observe(&strip, KasaTarget::Outlet(2)), Some(0));
        assert_eq!(
            kasa_targets(&strip),
            vec![KasaTarget::Outlet(1), KasaTarget::Outlet(2)]
        );
    }

    #[test]
    fn denon_volume_parses_tenths_and_ignores_mvmax() {
        assert_eq!(parse_denon_volume("MV425"), Some(425));
        assert_eq!(parse_denon_volume("MV425\rMVMAX 965"), Some(425));
        assert_eq!(parse_denon_volume("MVMAX 965"), None);
        assert_eq!(parse_denon_volume("MV"), None);
        assert_eq!(parse_denon_volume("MVabc"), None);
    }

    #[test]
    fn hue_gate_parses_the_unauthorized_error_body() {
        // The live BSB002 answer, HTTP 200 with an error body.
        let body =
            r#"[{"error":{"type":1,"address":"/lights","description":"unauthorized user"}}]"#;
        assert_eq!(
            parse_hue_control_gate(body),
            Some("unauthorized user".to_owned())
        );
        // A bridge that answered with lights would not be gated.
        assert_eq!(parse_hue_control_gate(r#"[{"state":{"on":false}}]"#), None);
        assert_eq!(parse_hue_control_gate("not json"), None);
        assert_eq!(parse_hue_control_gate("{}"), None);
    }

    #[test]
    fn kasa_set_variants_are_distinct_and_well_formed() {
        let variants = kasa_set_relay_variants(KasaTarget::Relay, 1);
        assert_eq!(variants.len(), 3);
        for variant in &variants {
            let parsed: serde_json::Value = serde_json::from_str(variant).unwrap();
            assert!(parsed.get("system").is_some(), "{variant}");
        }
        assert!(variants[0].contains(r#""state":1"#));
        assert!(variants[1].contains(r#""relay_state":1"#));
        assert!(variants[2].contains("set_relays_state"));

        let outlet = kasa_set_relay_variants(KasaTarget::Outlet(1), 0);
        assert_eq!(outlet.len(), 2);
        assert!(outlet[0].contains(r#""state":0"#));
        assert!(outlet[0].contains(r#""index":1"#));
        assert!(outlet[1].contains(r#""relay_state":0"#));
        assert!(outlet[1].contains(r#""index":1"#));
    }

    #[test]
    fn kasa_targets_prefer_relay_state_then_outlets() {
        // The live HS103(US) shape: one top-level relay.
        let plug = kasa::parse_sysinfo(
            r#"{"system":{"get_sysinfo":{"relay_state":1,"model":"HS103(US)"}}}"#,
        )
        .unwrap();
        assert_eq!(kasa_targets(&plug), vec![KasaTarget::Relay]);

        // The live EP40(US) shape: per-outlet states, no top-level relay.
        let ep40 = kasa::parse_sysinfo(
            r#"{"system":{"get_sysinfo":{"mic_type":"IOT.SMARTPLUGSWITCH","model":"EP40(US)",
               "children":[{"state":1},{"state":0}]}}}"#,
        )
        .unwrap();
        assert_eq!(
            kasa_targets(&ep40),
            vec![KasaTarget::Outlet(0), KasaTarget::Outlet(1)]
        );
        assert_eq!(kasa_observe(&ep40, KasaTarget::Outlet(0)), Some(1));
        assert_eq!(kasa_observe(&ep40, KasaTarget::Outlet(1)), Some(0));

        // A device with neither reports nothing to toggle.
        let bulb = kasa::parse_sysinfo(r#"{"system":{"get_sysinfo":{"model":"KL130"}}}"#).unwrap();
        assert!(kasa_targets(&bulb).is_empty());
    }

    #[test]
    fn hue_bridge_detection() {
        let mut device = Device::new("192.168.1.169".parse().unwrap());
        device.vendor = Some("Philips".to_owned());
        assert!(is_hue_bridge(&device));
        device.vendor = Some("TP-Link".to_owned());
        device.hostname = Some("hue-bridge".to_owned());
        assert!(is_hue_bridge(&device));
        device.hostname = Some("plant-1".to_owned());
        assert!(!is_hue_bridge(&device));
    }

    #[test]
    fn kasa_sysinfo_exposes_relay_state() {
        // The field the actuation probe reads; mirrors the live HS103 answer.
        let text = r#"{"system":{"get_sysinfo":{"relay_state":0,"type":"SMARTPLUG","model":"HS103(US)"}}}"#;
        let info = kasa::parse_sysinfo(text).expect("sysinfo");
        assert_eq!(info.relay_state, Some(0));
        assert!(info.switches_mains);
    }

    /// A loopback Kasa device: each new connection gets one framed exchange.
    /// `get_sysinfo` reports the current relay state; `set_relay_state` updates
    /// it and echoes an ack (the probe re-reads instead of trusting the ack).
    async fn kasa_loopback_on(port: u16, initial: u8) -> tokio::task::JoinHandle<()> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind loopback");
        let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(initial));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let state = std::sync::Arc::clone(&state);
                tokio::spawn(async move {
                    let mut len = [0u8; 4];
                    if sock.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let n = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
                    let mut body = vec![0u8; n];
                    if sock.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let request = String::from_utf8_lossy(&kasa::decrypt(&body)).into_owned();
                    let set_state = serde_json::from_str::<serde_json::Value>(&request)
                        .ok()
                        .and_then(|v| {
                            v["system"]["set_relay_state"]["state"]
                                .as_u64()
                                .or_else(|| v["system"]["set_relay_state"]["relay_state"].as_u64())
                        });
                    let response = set_state.map_or_else(
                        || {
                            let cur = state.load(std::sync::atomic::Ordering::SeqCst);
                            format!(
                                r#"{{"system":{{"get_sysinfo":{{"relay_state":{cur},"model":"HS103(US)"}}}}}}"#
                            )
                        },
                        |new| {
                            state.store(
                                u8::try_from(new).unwrap_or_default(),
                                std::sync::atomic::Ordering::SeqCst,
                            );
                            format!(r#"{{"system":{{"set_relay_state":{{"state":{new}}}}}}}"#)
                        },
                    );
                    let _ = sock.write_all(&kasa::frame(&response)).await;
                    let _ = sock.flush().await;
                });
            }
        })
    }

    #[tokio::test]
    async fn kasa_actuation_round_trips_on_loopback() {
        let free = free_loopback_port().await;
        let server = kasa_loopback_on(free, 0).await;
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let finding = kasa_actuation(ip, free).await.expect("probe finding");
        assert_eq!(finding.confidence, Confidence::Confirmed);
        let evidence = finding.evidence.unwrap_or_default();
        assert!(
            evidence.contains("relay_state 0->1; restored"),
            "{evidence}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn scan_collecting_streams_per_device() {
        let server = kasa_loopback_on(KASA_PORT, 0).await;
        let mut plug = Device::new("127.0.0.1".parse().unwrap());
        plug.open_ports.push(OpenPort {
            port: KASA_PORT,
            protocol: PortProtocol::Tcp,
            service: None,
            version: None,
            banner: None,
        });
        let mut idle = Device::new("127.0.0.2".parse().unwrap());
        idle.open_ports.push(OpenPort {
            port: 22,
            protocol: PortProtocol::Tcp,
            service: None,
            version: None,
            banner: None,
        });
        let ctx = ScanContext {
            target_network: None,
            gateway: None,
            perspective: Perspective::Unauthenticated,
            network_mode: NetworkMode::Auto,
            config: rikitikitavi_models::ScanConfig::default(),
            discovered_devices: vec![plug, idle],
        };
        let scanner = ActuationScanner;
        let mut sink = Vec::new();
        scanner.scan_collecting(&ctx, &mut sink).await.unwrap();
        assert_eq!(sink.len(), 1, "only the Kasa device produces a finding");
        assert_eq!(sink[0].confidence, Confidence::Confirmed);
        // scan() delegates to scan_collecting and agrees with it.
        assert_eq!(scanner.scan(&ctx).await.unwrap().len(), 1);
        server.abort();
    }

    /// An ephemeral loopback port; the listener is dropped, freeing the port.
    async fn free_loopback_port() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        l.local_addr().expect("local addr").port()
    }

    /// Which power-set dialect a loopback AVR accepts; the other form is
    /// ignored, as on receivers that predate the keyword dialect.
    #[derive(Clone, Copy)]
    enum DenonDialect {
        Keyword,
        Numeric,
    }

    /// A loopback AVR: `PW?` answers with the current power token, `MV?` with
    /// a fixed volume, and set commands apply only in the accepted dialect.
    /// Responses are followed by silence — the client's quiet-line loop ends
    /// each one. `hold_first` simulates a concurrent banner grab: the first
    /// connection accepts but never answers.
    async fn denon_loopback_on(
        port: u16,
        initial_token: &'static str,
        dialect: DenonDialect,
        hold_first: bool,
    ) -> tokio::task::JoinHandle<()> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind loopback");
        let state = std::sync::Arc::new(std::sync::Mutex::new(initial_token.to_owned()));
        let mut connections = 0u32;
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let state = std::sync::Arc::clone(&state);
                let hold = hold_first && connections == 0;
                connections += 1;
                tokio::spawn(serve_denon_connection(sock, state, dialect, hold));
            }
        })
    }

    /// One loopback AVR connection: hold-and-discard, or the command loop.
    async fn serve_denon_connection(
        mut sock: tokio::net::TcpStream,
        state: std::sync::Arc<std::sync::Mutex<String>>,
        dialect: DenonDialect,
        hold: bool,
    ) {
        if hold {
            let mut sink = [0u8; 64];
            while let Ok(n) = sock.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
            return;
        }
        loop {
            let mut line = Vec::new();
            while line.len() < 64 {
                let mut byte = [0u8; 1];
                match sock.read(&mut byte).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                if byte[0] == b'\r' {
                    break;
                }
                line.push(byte[0]);
            }
            let resp = match String::from_utf8_lossy(&line).as_ref() {
                "PW?" => state.lock().expect("state").clone(),
                "MV?" => "MV425".to_owned(),
                other => {
                    let accepted = matches!(
                        (dialect, other),
                        (DenonDialect::Keyword, "PWON" | "PWSTANDBY")
                            | (DenonDialect::Numeric, "PW01" | "PW00")
                    );
                    if accepted {
                        *state.lock().expect("state") = other.to_owned();
                    }
                    // No ack for sets: the client re-reads the state.
                    continue;
                }
            };
            if sock.write_all(resp.as_bytes()).await.is_err() {
                return;
            }
        }
    }

    #[tokio::test]
    async fn denon_actuation_round_trips_on_loopback() {
        let free = free_loopback_port().await;
        let server = denon_loopback_on(free, "PWSTANDBY", DenonDialect::Keyword, false).await;
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let finding = denon_actuation(ip, free).await.expect("probe finding");
        assert_eq!(finding.confidence, Confidence::Confirmed);
        let evidence = finding.evidence.unwrap_or_default();
        assert!(
            evidence.contains("power Standby->On (restored)"),
            "{evidence}"
        );
        assert!(evidence.contains("volume MV425"), "{evidence}");
        server.abort();
    }

    #[tokio::test]
    async fn denon_actuation_falls_back_to_the_numeric_dialect() {
        // A receiver that ignores the keyword form: the set loop must fall
        // through to PW01/PW00 for both the flip and the restore.
        let free = free_loopback_port().await;
        let server = denon_loopback_on(free, "PW00", DenonDialect::Numeric, false).await;
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let finding = denon_actuation(ip, free).await.expect("probe finding");
        assert_eq!(finding.confidence, Confidence::Confirmed);
        let evidence = finding.evidence.unwrap_or_default();
        assert!(
            evidence.contains("power Standby->On (restored)"),
            "{evidence}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn denon_actuation_retries_when_the_first_connection_is_taken() {
        // The first connection answers nothing (a banner grab holds it); the
        // retry connection completes the exchange.
        let free = free_loopback_port().await;
        let server = denon_loopback_on(free, "PWON", DenonDialect::Keyword, true).await;
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let finding = denon_actuation(ip, free).await.expect("probe finding");
        assert_eq!(finding.confidence, Confidence::Confirmed);
        let evidence = finding.evidence.unwrap_or_default();
        assert!(
            evidence.contains("power On->Standby (restored)"),
            "{evidence}"
        );
        server.abort();
    }

    #[test]
    fn open_control_remediation_names_the_capability() {
        let plug = open_control_remediation(true);
        assert!(plug.description.contains("mains power"));
        let receiver = open_control_remediation(false);
        assert!(receiver.description.contains("device state"));
    }
}
