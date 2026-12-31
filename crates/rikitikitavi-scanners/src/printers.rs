use async_trait::async_trait;
use rikitikitavi_core::{Confidence, Perspective, ScanError, Severity};
use rikitikitavi_models::{DeviceHint, DeviceType, Finding, Remediation, ScanContext};
use std::cmp::Ordering;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::Scanner;

/// Printer exposure scanner — detects unauthenticated printer control surfaces.
///
/// Observation only (no credential brute-forcing, no print jobs):
/// * `CUPS`/`IPP` on TCP 631 — `GET /` reads the `Server` header; a `CUPS`
///   banner is correlated with the September 2024 unauthenticated `RCE` chain.
///   A binary `Get-Printer-Attributes` read pulls the model and firmware; HP
///   series below the HPSBPI04074 fix floor are flagged.
/// * Raw `JetDirect`/`PDL` on TCP 9100 — the open port is itself an
///   unauthenticated print/control channel; a bounded `@PJL INFO ID` fingerprints
///   the model.
///
/// Only targets hosts Phase 1 found with the relevant port open.
pub struct PrinterScanner;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const WRITE_TIMEOUT: Duration = Duration::from_secs(3);
const READ_TIMEOUT: Duration = Duration::from_secs(4);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// `CUPS`/`IPP` administrative HTTP port.
const IPP_PORT: u16 = 631;
/// Raw `JetDirect`/`PDL` printing port.
const RAW_PRINT_PORT: u16 = 9100;

/// The four September-2024 `OpenPrinting` `CUPS` unauthenticated-RCE CVEs.
const CUPS_RCE_CVES: &[&str] = &[
    "CVE-2024-47076",
    "CVE-2024-47175",
    "CVE-2024-47176",
    "CVE-2024-47177",
];

/// Brother default-admin-password CVEs (password derivable from the serial
/// number → authentication bypass).
const BROTHER_DEFAULT_PW_CVES: &[&str] = &["CVE-2024-51977", "CVE-2024-51978"];

/// `PJL` model query, wrapped in the standard `UEL` prologue. `INFO ID` reads
/// the model string only; it does not change device state.
const PJL_INFO_ID: &[u8] = b"\x1b%-12345X@PJL INFO ID\r\n";

/// Upper bound on the binary IPP `Get-Printer-Attributes` response body.
const MAX_IPP_RESPONSE_BYTES: usize = 64 * 1024;

/// HP advisory HPSBPI04074: credential exposure by altering the scan/send
/// destination or the LDAP server, fixed in firmware `002_2539E`.
const HP_CRED_EXPOSURE_CVES: &[&str] = &["CVE-2025-12784", "CVE-2025-12785"];

// ── Pure classification / parsing logic (unit-tested below) ─────────────

/// Structured result of identifying a `CUPS` server from its `Server` header.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CupsInfo {
    /// Parsed version string (e.g. `2.4.7`), if the banner exposed one.
    version: Option<String>,
}

/// Classify an HTTP `Server` header as `CUPS`, extracting the version if present.
///
/// Matches forms like `CUPS/2.4.7 IPP/2.1` or `CUPS 1.x`; `version` is `None`
/// when no numeric version follows the token.
fn classify_cups_server(server: &str) -> Option<CupsInfo> {
    let lower = server.to_ascii_lowercase();
    let idx = lower.find("cups")?;
    // Skip the "cups" token and any '/' or space separator before the version.
    let rest = server[idx + "cups".len()..].trim_start_matches(['/', ' ']);
    let version: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let version = if version.is_empty() {
        None
    } else {
        Some(version)
    };
    Some(CupsInfo { version })
}

/// Parse the model string from a raw `@PJL INFO ID` response.
///
/// Skips echoed `@PJL` lines; returns the first meaningful line, quotes stripped.
fn parse_pjl_id(banner: &str) -> Option<String> {
    for line in banner.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("@PJL") {
            continue;
        }
        let cleaned = line.trim_matches('"').trim();
        if cleaned.is_empty() {
            continue;
        }
        return Some(cleaned.to_owned());
    }
    None
}

/// Case-insensitive test for a `Brother` printer signature in banner/HTML text.
fn looks_like_brother(text: &str) -> bool {
    text.to_ascii_lowercase().contains("brother")
}

/// Replace non-printable control bytes (except tab/newline/carriage-return) so
/// evidence strings stay log-safe.
fn sanitize_banner(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\r' && c != '\t' {
                '.'
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

// ── IPP Get-Printer-Attributes (binary TLV, RFC 8010) ────────────────────

/// Operation id for `Get-Printer-Attributes` (IANA IPP operations registry).
const IPP_GET_PRINTER_ATTRIBUTES: u16 = 0x000B;

/// Printer identification and firmware read from an IPP response.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct IppPrinterInfo {
    /// `printer-make-and-model`, e.g. `HP Color LaserJet Pro M478f-9f`.
    model: Option<String>,
    /// `printer-firmware-string-version`, falling back to `printer-firmware-name`.
    firmware: Option<String>,
}

/// Append one IPP attribute: value tag, name-length, name, value-length, value.
fn push_ipp_attr(out: &mut Vec<u8>, tag: u8, name: &str, value: &str) {
    out.push(tag);
    push_ipp_len(out, name.len());
    out.extend_from_slice(name.as_bytes());
    push_ipp_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

/// Append a multi-value continuation: value tag, zero-length name, value.
fn push_ipp_attr_more(out: &mut Vec<u8>, tag: u8, value: &str) {
    out.push(tag);
    push_ipp_len(out, 0);
    push_ipp_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

/// IPP lengths are SIGNED-SHORT; every field here is far below the bound.
fn push_ipp_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
}

/// Build an IPP 2.0 `Get-Printer-Attributes` request narrowed to the printer
/// identification and firmware attributes. `printer_uri` targets the printer.
fn build_get_printer_attributes(printer_uri: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(&[0x02, 0x00]); // version 2.0
    out.extend_from_slice(&IPP_GET_PRINTER_ATTRIBUTES.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes()); // request-id
    out.push(0x01); // operation-attributes-tag
    push_ipp_attr(&mut out, 0x47, "attributes-charset", "utf-8");
    push_ipp_attr(&mut out, 0x48, "attributes-natural-language", "en");
    push_ipp_attr(&mut out, 0x45, "printer-uri", printer_uri);
    // requested-attributes is 1setOf keyword: the first value carries the name,
    // the rest use the zero-length-name continuation (RFC 8010 §3.6).
    push_ipp_attr(
        &mut out,
        0x44,
        "requested-attributes",
        "printer-make-and-model",
    );
    push_ipp_attr_more(&mut out, 0x44, "printer-firmware-string-version");
    push_ipp_attr_more(&mut out, 0x44, "printer-firmware-name");
    out.push(0x03); // end-of-attributes-tag
    out
}

/// Parse an IPP response, extracting the model and firmware attributes.
///
/// Returns `None` when the header is too short or no requested attribute was
/// present. Bounds-checked throughout, so malformed device bytes never panic.
fn parse_ipp_printer_info(data: &[u8]) -> Option<IppPrinterInfo> {
    if data.len() < 8 {
        return None;
    }
    let mut info = IppPrinterInfo::default();
    let mut found = false;
    let mut i = 8; // past version, status-code and request-id
    let mut last_name: &[u8] = b"";
    while i < data.len() {
        let tag = data[i];
        i += 1;
        if tag <= 0x0F {
            // Delimiter tag; 0x03 (end-of-attributes) closes the groups.
            if tag == 0x03 {
                break;
            }
            continue;
        }
        let Some((name, value, next)) = read_ipp_attr(data, i) else {
            break;
        };
        i = next;
        let named = !name.is_empty();
        let name_bytes = if named { name } else { last_name };
        if named {
            last_name = name;
        }
        if !matches!(tag, 0x41 | 0x42 | 0x44) {
            continue;
        }
        if name_bytes == b"printer-make-and-model" {
            info.model = Some(String::from_utf8_lossy(value).into_owned());
            found = true;
        } else if name_bytes == b"printer-firmware-string-version" {
            // Preferred over `printer-firmware-name` regardless of order.
            info.firmware = Some(String::from_utf8_lossy(value).into_owned());
            found = true;
        } else if name_bytes == b"printer-firmware-name" && info.firmware.is_none() {
            info.firmware = Some(String::from_utf8_lossy(value).into_owned());
            found = true;
        }
    }
    found.then_some(info)
}

/// Read one attribute at `start`; returns `(name, value, next-offset)`.
fn read_ipp_attr(data: &[u8], start: usize) -> Option<(&[u8], &[u8], usize)> {
    let nlen = read_ipp_u16(data, start)?;
    let name_start = start + 2;
    let name = data.get(name_start..name_start + nlen)?;
    let vlen_start = name_start + nlen;
    let vlen = read_ipp_u16(data, vlen_start)?;
    let value_start = vlen_start + 2;
    let value = data.get(value_start..value_start + vlen)?;
    Some((name, value, value_start + vlen))
}

fn read_ipp_u16(data: &[u8], i: usize) -> Option<usize> {
    let b = data.get(i..i + 2)?;
    Some(usize::from(u16::from_be_bytes([b[0], b[1]])))
}

// ── HP firmware fix floor (version comparison) ──────────────────────────

/// Normalise an HP firmware string to its comparable version core: upper-case,
/// `_` treated as `.`, and the leading alphabetic build prefix dropped.
/// Returns `None` when the string holds no digit.
fn hp_version_core(raw: &str) -> Option<String> {
    let normalized: String = raw
        .trim()
        .to_ascii_uppercase()
        .chars()
        .map(|c| if c == '_' { '.' } else { c })
        .collect();
    let idx = normalized.find(|c: char| c.is_ascii_digit())?;
    Some(normalized[idx..].to_owned())
}

/// Compare two version cores token-by-token (split on `.`), each token ordered
/// by its leading integer then its suffix. A prefix of a longer core is smaller.
fn cmp_version_core(a: &str, b: &str) -> Ordering {
    let ta: Vec<&str> = a.split('.').collect();
    let tb: Vec<&str> = b.split('.').collect();
    for (x, y) in ta.iter().zip(tb.iter()) {
        let ord = cmp_version_token(x, y);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ta.len().cmp(&tb.len())
}

fn cmp_version_token(x: &str, y: &str) -> Ordering {
    let (nx, rx) = split_leading_number(x);
    let (ny, ry) = split_leading_number(y);
    match (nx, ny) {
        (Some(px), Some(py)) => px.cmp(&py).then_with(|| rx.cmp(ry)),
        _ => x.cmp(y),
    }
}

/// Split a token at its leading run of ASCII digits: `(value, suffix)`.
fn split_leading_number(s: &str) -> (Option<u64>, &str) {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    s[..end]
        .parse::<u64>()
        .map_or((None, s), |n| (Some(n), &s[end..]))
}

/// Extract the model-family number from a `printer-make-and-model` string: the
/// first `M` followed by digits (e.g. `M478f-9f` → 478).
fn extract_model_number(model: &str) -> Option<u16> {
    let bytes = model.to_ascii_uppercase().into_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'M' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            let mut j = i + 1;
            let mut num: u32 = 0;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                num = num
                    .saturating_mul(10)
                    .saturating_add(u32::from(bytes[j] - b'0'));
                j += 1;
            }
            if let Ok(n) = u16::try_from(num) {
                return Some(n);
            }
        }
        i += 1;
    }
    None
}

/// One HP advisory row: the model-series number range it covers and the
/// firmware release that fixes it. Floors use `printer-firmware-string-version`
/// form (`_` and `.` are equivalent separators).
#[derive(Debug, Clone, Copy)]
struct PrinterFixFloor {
    /// Inclusive `M`-number range from `printer-make-and-model`.
    series_start: u16,
    series_end: u16,
    /// Firmware release that fixes the advisory.
    floor: &'static str,
    cves: &'static [&'static str],
}

/// HPSBPI04074 covers six HP `LaserJet` series, all fixed in `002_2539E`; the
/// two `M428-M429` rows share a range and are merged here.
const PRINTER_FIX_FLOORS: &[PrinterFixFloor] = &[
    PrinterFixFloor {
        series_start: 478,
        series_end: 479,
        floor: "002_2539E",
        cves: HP_CRED_EXPOSURE_CVES,
    },
    PrinterFixFloor {
        series_start: 453,
        series_end: 454,
        floor: "002_2539E",
        cves: HP_CRED_EXPOSURE_CVES,
    },
    PrinterFixFloor {
        series_start: 304,
        series_end: 305,
        floor: "002_2539E",
        cves: HP_CRED_EXPOSURE_CVES,
    },
    PrinterFixFloor {
        series_start: 404,
        series_end: 405,
        floor: "002_2539E",
        cves: HP_CRED_EXPOSURE_CVES,
    },
    PrinterFixFloor {
        series_start: 428,
        series_end: 429,
        floor: "002_2539E",
        cves: HP_CRED_EXPOSURE_CVES,
    },
];

/// Firmware status of an HP printer against [`PRINTER_FIX_FLOORS`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum PrinterFirmwareVerdict {
    /// Model not in the table, or the firmware version did not parse.
    Unknown,
    /// At or above the fix of every applicable row.
    Fixed,
    /// Below the fix of at least one applicable row.
    Vulnerable {
        cves: Vec<&'static str>,
        /// Firmware release to install (from a flagging row).
        floor: &'static str,
    },
}

fn printer_firmware_verdict(model: Option<&str>, firmware: Option<&str>) -> PrinterFirmwareVerdict {
    let Some(number) = model.and_then(extract_model_number) else {
        return PrinterFirmwareVerdict::Unknown;
    };
    let rows: Vec<&PrinterFixFloor> = PRINTER_FIX_FLOORS
        .iter()
        .filter(|r| r.series_start <= number && number <= r.series_end)
        .collect();
    if rows.is_empty() {
        return PrinterFirmwareVerdict::Unknown;
    }
    let Some(core) = firmware.and_then(hp_version_core) else {
        return PrinterFirmwareVerdict::Unknown;
    };
    let mut cves: Vec<&'static str> = Vec::new();
    let mut floor: Option<&'static str> = None;
    for row in rows {
        let Some(row_core) = hp_version_core(row.floor) else {
            continue;
        };
        if cmp_version_core(&core, &row_core) == Ordering::Less {
            for cve in row.cves {
                if !cves.contains(cve) {
                    cves.push(cve);
                }
            }
            floor.get_or_insert(row.floor);
        }
    }
    floor.map_or(PrinterFirmwareVerdict::Fixed, |floor| {
        PrinterFirmwareVerdict::Vulnerable { cves, floor }
    })
}

// ── Finding builders (pure, unit-tested) ────────────────────────────────

/// Build the informational `CUPS` exposure finding (version-inferred, so
/// [`Confidence::Probable`]) with the unauthenticated-RCE CVE set attached.
fn build_cups_finding(ip: IpAddr, port: u16, info: &CupsInfo) -> Finding {
    let version_label = info
        .version
        .as_deref()
        .map_or_else(|| "(version undisclosed)".to_owned(), ToOwned::to_owned);

    Finding::new(
        "printers",
        &format!("CUPS printing service {version_label} exposed on {ip}:{port}"),
        &format!(
            "The host at {ip}:{port} identifies as CUPS {version_label} via its \
             HTTP Server header. CUPS versions in the affected range are subject \
             to an unauthenticated remote-code-execution chain (cups-browsed / \
             foomatic-rip, CVSS ~9.9): an attacker on the LAN can register a \
             malicious IPP printer and execute commands when a job is printed. \
             The version is inferred from the banner and may be back-patched, so \
             confirm the installed package version.",
        ),
        Severity::High,
    )
    .with_ip(ip)
    .with_port(port)
    .with_service("IPP/CUPS")
    .with_confidence(Confidence::Probable)
    .with_cwe("CWE-78")
    .with_cve_ids(CUPS_RCE_CVES.iter().map(|s| (*s).to_owned()).collect())
    .with_references(refs![
        "https://www.evilsocket.net/2024/09/26/Attacking-UNIX-systems-via-CUPS-Part-I/",
        "https://github.com/OpenPrinting/cups-browsed/security/advisories/GHSA-rj88-6mr5-rcw8",
    ])
    .with_remediation(Remediation {
        description: "Restrict or disable CUPS network exposure and patch the \
                      cups-filters / cups-browsed stack."
            .to_owned(),
        steps: vec![
            "Stop and disable cups-browsed if not required: \
             `systemctl stop cups-browsed && systemctl disable cups-browsed`."
                .to_owned(),
            "Block UDP/631 and restrict TCP/631 to trusted hosts at the firewall.".to_owned(),
            "Update cups, cups-filters, libcupsfilters and libppd to patched versions.".to_owned(),
        ],
        effort: Some("15 minutes".to_owned()),
    })
}

/// Build the raw-printing (port 9100) exposure finding. The open port *is* the
/// unauthenticated channel, so this is [`Confidence::Confirmed`]. A parsed model
/// string is attached as evidence when available.
fn build_raw_printing_finding(ip: IpAddr, port: u16, model: Option<&str>) -> Finding {
    let finding = Finding::new(
        "printers",
        &format!(
            "Raw printing (JetDirect/PJL) port open — unauthenticated \
             print/control channel on {ip}:{port}"
        ),
        &format!(
            "TCP {port} on {ip} is an open raw printing port (JetDirect/PDL). It \
             is an unauthenticated channel: anyone on the network can submit \
             print jobs and issue PJL/PostScript control commands (read the \
             display, change settings, exhaust consumables, and on some models \
             access the filesystem). Raw printing has no authentication by design.",
        ),
        Severity::Medium,
    )
    .with_ip(ip)
    .with_port(port)
    .with_service("RAW-Printing")
    .with_confidence(Confidence::Confirmed)
    .with_cwe("CWE-306")
    .with_references(refs![
        "http://hacking-printers.net/wiki/index.php/Port_9100_printing",
        "https://github.com/RUB-NDS/PRET",
    ])
    .with_remediation(Remediation {
        description: "Restrict access to the raw printing (JetDirect) port.".to_owned(),
        steps: vec![
            "Disable the raw/PDL (port 9100) service on the printer if it is unused.".to_owned(),
            "Restrict TCP/9100 to trusted print servers with firewall/VLAN rules.".to_owned(),
            "Prefer authenticated, encrypted printing (IPPS) over raw port 9100.".to_owned(),
        ],
        effort: Some("15 minutes".to_owned()),
    });

    match model {
        Some(m) if !m.is_empty() => finding.with_evidence(format!("PJL INFO ID: {m}")),
        _ => finding,
    }
}

/// Build the `Brother` default-admin-password advisory. Inferred from a model
/// signature we cannot fully verify, so [`Confidence::Probable`].
fn build_brother_finding(ip: IpAddr, port: u16, service: &str) -> Finding {
    Finding::new(
        "printers",
        &format!("Brother printer default admin password risk on {ip}:{port}"),
        &format!(
            "The device at {ip}:{port} appears to be a Brother printer. A range \
             of Brother (and rebadged) printers ship with a default administrator \
             password that is derivable from the device serial number, allowing \
             authentication bypass. The model is inferred from a banner/HTML \
             signature and cannot be confirmed remotely; verify the model and \
             change the default administrator password.",
        ),
        Severity::High,
    )
    .with_ip(ip)
    .with_port(port)
    .with_service(service)
    .with_confidence(Confidence::Probable)
    .with_cwe("CWE-1392")
    .with_cve_ids(
        BROTHER_DEFAULT_PW_CVES
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    )
    .with_references(refs![
        "https://nvd.nist.gov/vuln/detail/CVE-2024-51978",
        "https://nvd.nist.gov/vuln/detail/CVE-2024-51977",
    ])
    .with_remediation(Remediation {
        description: "Change the printer's default administrator password.".to_owned(),
        steps: vec![
            "Log in to the printer's Web Based Management console.".to_owned(),
            "Set a unique, strong administrator password; do not rely on the \
             factory default derived from the serial number."
                .to_owned(),
            "Update the printer firmware to the latest available version.".to_owned(),
        ],
        effort: Some("10 minutes".to_owned()),
    })
}

/// Device hint for an HP printer identified over IPP.
fn printer_device_hint(info: &IppPrinterInfo) -> DeviceHint {
    let mut hint = DeviceHint::new().with_device_type(DeviceType::Printer);
    if let Some(model) = info.model.as_deref() {
        hint = hint.with_model(model);
    }
    hint
}

/// Build the printer firmware finding for an HP printer whose model is in
/// [`PRINTER_FIX_FLOORS`]. Firmware below the fix is a Medium credential-exposure
/// advisory; current firmware is an Info assurance note. `None` for `Unknown`.
fn build_printer_firmware_finding(
    ip: IpAddr,
    port: u16,
    info: &IppPrinterInfo,
    verdict: &PrinterFirmwareVerdict,
) -> Option<Finding> {
    let model = info.model.as_deref().unwrap_or("(model undisclosed)");
    let firmware = info.firmware.as_deref().unwrap_or("(firmware undisclosed)");
    let advisory = "https://support.hp.com/us-en/document/ish_13229161-13229183-16/hpsbpi04074";
    match verdict {
        PrinterFirmwareVerdict::Unknown => None,
        PrinterFirmwareVerdict::Vulnerable { cves, floor } => {
            let cve_list = cves.join(", ");
            Some(
                Finding::new(
                    "printers",
                    &format!(
                        "HP printer firmware below the credential-exposure fix on {ip}:{port}"
                    ),
                    &format!(
                        "{model} at {ip}:{port} reports firmware {firmware} over IPP, below \
                         {floor}. {cve_list} (HP HPSBPI04074, CVSS 6.9): an attacker who can \
                         reach the printer's embedded server can alter the scan/send destination \
                         or the LDAP server and read back the credentials stored there."
                    ),
                    Severity::Medium,
                )
                .with_ip(ip)
                .with_port(port)
                .with_service("IPP")
                .with_confidence(Confidence::Probable)
                .with_cwe("CWE-200")
                .with_cve_ids(cves.iter().map(|c| (*c).to_owned()).collect())
                .with_references(refs![
                    advisory,
                    "https://www.iana.org/assignments/ipp-registrations/ipp-registrations.xml",
                ])
                .with_remediation(Remediation {
                    description: "Update the printer firmware to the fixed release.".to_owned(),
                    steps: vec![
                        format!(
                            "Update the printer firmware to {floor} or later from the HP Smart \
                             app, the embedded web server, or HP Image Assistant."
                        ),
                        "Re-scan to verify the firmware version reported over IPP.".to_owned(),
                        "Treat credentials stored in scan/send destinations and the LDAP server \
                         as reachable by anything on the printer's network segment."
                            .to_owned(),
                    ],
                    effort: Some("30 minutes".to_owned()),
                })
                .with_device_hint(printer_device_hint(info))
                .with_evidence(format!("IPP firmware {firmware}; fixed={floor}")),
            )
        }
        PrinterFirmwareVerdict::Fixed => Some(
            Finding::new(
                "printers",
                &format!(
                    "HP printer firmware current for the credential-exposure fix on {ip}:{port}"
                ),
                &format!(
                    "{model} at {ip}:{port} reports firmware {firmware} over IPP, at or above the \
                     002_2539E fix for CVE-2025-12784 / CVE-2025-12785 (HP HPSBPI04074). The \
                     scan/send-destination and LDAP credential-exposure advisory is patched."
                ),
                Severity::Info,
            )
            .with_ip(ip)
            .with_port(port)
            .with_service("IPP")
            .with_confidence(Confidence::Probable)
            .with_references(refs![advisory])
            .with_device_hint(printer_device_hint(info))
            .with_evidence(format!("IPP firmware {firmware}")),
        ),
    }
}

// ── Network probes (all I/O bounded by tokio::time::timeout) ────────────

/// Data gathered from an HTTP probe of the `CUPS`/`IPP` port.
struct IppHttpProbe {
    server: Option<String>,
    /// Whether a `Brother` signature was seen in the `Server` header or body.
    brother: bool,
}

/// Probe the `CUPS`/`IPP` HTTP port: `GET /`, read the `Server` header, and scan
/// a bounded body for a `Brother` signature. Read errors yield `None`.
async fn probe_ipp_http(ip: IpAddr, port: u16) -> Option<IppHttpProbe> {
    let client = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;

    let url = format!("http://{ip}:{port}/");
    let resp = tokio::time::timeout(HTTP_TIMEOUT, client.get(&url).send())
        .await
        .ok()?
        .ok()?;

    let server = resp
        .headers()
        .get("server")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let brother_header = server.as_deref().is_some_and(looks_like_brother);

    let body = crate::http_util::read_body_capped(resp, crate::http_util::MAX_BODY_BYTES).await;
    let brother = brother_header || looks_like_brother(&body);

    Some(IppHttpProbe { server, brother })
}

/// Send a bounded, non-destructive `@PJL INFO ID` to the raw printing port and
/// return the sanitized banner. Any failure (no PJL support, timeout) is `None`;
/// the caller still reports the open-port exposure regardless.
async fn grab_pjl_banner(ip: IpAddr, port: u16) -> Option<String> {
    let addr = SocketAddr::new(ip, port);
    let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;

    tokio::time::timeout(WRITE_TIMEOUT, stream.write_all(PJL_INFO_ID))
        .await
        .ok()?
        .ok()?;

    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;

    if n == 0 {
        return None;
    }

    let banner = sanitize_banner(&String::from_utf8_lossy(&buf[..n]));
    if banner.is_empty() {
        None
    } else {
        Some(banner)
    }
}

/// Read printer identification and firmware over a binary IPP
/// `Get-Printer-Attributes` request. Read errors and non-IPP replies yield
/// `None`.
async fn probe_printer_attributes(ip: IpAddr, port: u16) -> Option<IppPrinterInfo> {
    let printer_uri = format!("ipp://{ip}:{port}/");
    let request = build_get_printer_attributes(&printer_uri);
    let client = crate::http_util::unauthenticated_probe_client(
        HTTP_TIMEOUT,
        reqwest::redirect::Policy::none(),
    )
    .ok()?;
    let url = format!("http://{ip}:{port}/");
    let resp = tokio::time::timeout(
        HTTP_TIMEOUT,
        client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/ipp")
            .body(request)
            .send(),
    )
    .await
    .ok()?
    .ok()?;
    let body = tokio::time::timeout(
        READ_TIMEOUT,
        crate::http_util::read_body_capped_bytes(resp, MAX_IPP_RESPONSE_BYTES),
    )
    .await
    .ok()?;
    parse_ipp_printer_info(&body)
}

// ── Per-port orchestration ──────────────────────────────────────────────

async fn check_cups(ip: IpAddr, port: u16, findings: &mut Vec<Finding>) {
    let Some(probe) = probe_ipp_http(ip, port).await else {
        return;
    };

    if let Some(ref server) = probe.server
        && let Some(info) = classify_cups_server(server)
    {
        findings.push(build_cups_finding(ip, port, &info));
    }

    if probe.brother {
        findings.push(build_brother_finding(ip, port, "IPP/CUPS"));
    }
}

async fn check_printer_firmware(ip: IpAddr, port: u16, findings: &mut Vec<Finding>) {
    let Some(info) = probe_printer_attributes(ip, port).await else {
        return;
    };
    let verdict = printer_firmware_verdict(info.model.as_deref(), info.firmware.as_deref());
    if let Some(finding) = build_printer_firmware_finding(ip, port, &info, &verdict) {
        findings.push(finding);
    }
}

async fn check_raw_printing(ip: IpAddr, port: u16, findings: &mut Vec<Finding>) {
    // The open port itself is the exposure — reported unconditionally.
    let banner = grab_pjl_banner(ip, port).await;
    let model = banner.as_deref().and_then(parse_pjl_id);
    if let Some(model) = model.as_deref() {
        findings.extend(crate::recog::identify_finding(
            "printers",
            ip,
            Some(port),
            crate::recog_db::RecogKey::HpPjlId,
            model,
        ));
    }

    findings.push(build_raw_printing_finding(ip, port, model.as_deref()));

    // Fingerprint enrichment: flag Brother default-password risk if seen.
    let brother = model.as_deref().is_some_and(looks_like_brother)
        || banner.as_deref().is_some_and(looks_like_brother);
    if brother {
        findings.push(build_brother_finding(ip, port, "RAW-Printing"));
    }
}

#[async_trait]
impl Scanner for PrinterScanner {
    fn id(&self) -> &'static str {
        "printers"
    }

    fn name(&self) -> &'static str {
        "Printer Exposure"
    }

    fn supported_perspectives(&self) -> &[Perspective] {
        &[
            Perspective::Unauthenticated,
            Perspective::Authenticated,
            Perspective::Privileged,
        ]
    }

    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, ScanError> {
        tracing::info!("running printer exposure scan");
        let mut findings = Vec::new();

        // Skip below Active intensity.
        if !ctx
            .config
            .intensity
            .at_least(rikitikitavi_models::config::ScanIntensity::Active)
        {
            tracing::info!("skipping printer scan in quick scan mode");
            return Ok(findings);
        }

        if ctx.discovered_devices.is_empty() {
            tracing::info!("no discovered devices, skipping printer scan");
            return Ok(findings);
        }

        for device in &ctx.discovered_devices {
            for open in &device.open_ports {
                match open.port {
                    IPP_PORT => {
                        check_cups(device.ip, open.port, &mut findings).await;
                        check_printer_firmware(device.ip, open.port, &mut findings).await;
                    }
                    RAW_PRINT_PORT => {
                        check_raw_printing(device.ip, open.port, &mut findings).await;
                    }
                    _ => {}
                }
            }
        }

        tracing::info!(
            findings_count = findings.len(),
            "printer exposure scan complete"
        );
        Ok(findings)
    }

    fn estimated_duration_secs(&self) -> u64 {
        20
    }

    fn relevant_ports(&self) -> &[u16] {
        &[IPP_PORT, RAW_PRINT_PORT]
    }
}

/// Parser entry points for the fuzz harness.
#[cfg(feature = "fuzzing")]
pub mod fuzz {
    pub fn pjl(text: &str) {
        let _ = super::parse_pjl_id(text);
    }
    pub fn ipp(data: &[u8]) {
        let _ = super::parse_ipp_printer_info(data);
        let text = String::from_utf8_lossy(data);
        let _ = super::hp_version_core(&text);
        let _ = super::extract_model_number(&text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A PJL model string identifies the printer through Recog.
    #[test]
    fn recog_identifies_a_pjl_model() {
        let ip: std::net::IpAddr = "192.168.1.40".parse().unwrap();
        let model = parse_pjl_id("@PJL INFO ID\r\n\"HP LaserJet 4100 Series\"\r\n").unwrap();
        let finding = crate::recog::identify_finding(
            "printers",
            ip,
            Some(RAW_PRINT_PORT),
            crate::recog_db::RecogKey::HpPjlId,
            &model,
        )
        .unwrap();
        assert_eq!(finding.severity, Severity::Info);
        let hint = finding.device_hint.as_ref().unwrap();
        assert_eq!(hint.vendor.as_deref(), Some("HP"));
        assert_eq!(
            hint.device_type,
            Some(rikitikitavi_models::DeviceType::Printer)
        );
    }

    // ── classify_cups_server ────────────────────────────────────────

    #[test]
    fn test_cups_server_with_version() {
        let info = classify_cups_server("CUPS/2.4.7 IPP/2.1").unwrap();
        assert_eq!(info.version.as_deref(), Some("2.4.7"));
    }

    #[test]
    fn test_cups_server_space_form() {
        let info = classify_cups_server("CUPS 1.7.5").unwrap();
        assert_eq!(info.version.as_deref(), Some("1.7.5"));
    }

    #[test]
    fn test_cups_server_case_insensitive() {
        let info = classify_cups_server("cups/2.3.3op2").unwrap();
        // Version stops at the first non [0-9.] char.
        assert_eq!(info.version.as_deref(), Some("2.3.3"));
    }

    #[test]
    fn test_cups_server_no_version() {
        let info = classify_cups_server("CUPS").unwrap();
        assert!(info.version.is_none());
    }

    #[test]
    fn test_cups_server_not_cups() {
        assert!(classify_cups_server("Apache/2.4.57 (Debian)").is_none());
        assert!(classify_cups_server("").is_none());
        assert!(classify_cups_server("nginx").is_none());
    }

    #[test]
    fn test_cups_server_embedded() {
        // Some builds prepend an OS token before the CUPS token.
        let info = classify_cups_server("Linux CUPS/2.4.2").unwrap();
        assert_eq!(info.version.as_deref(), Some("2.4.2"));
    }

    // ── parse_pjl_id ────────────────────────────────────────────────

    #[test]
    fn test_pjl_id_quoted_with_echo() {
        let banner = "@PJL INFO ID\r\n\"Brother HL-L2350DW series\"\r\n";
        assert_eq!(
            parse_pjl_id(banner).as_deref(),
            Some("Brother HL-L2350DW series")
        );
    }

    #[test]
    fn test_pjl_id_unquoted() {
        let banner = "HP LaserJet 4250\n";
        assert_eq!(parse_pjl_id(banner).as_deref(), Some("HP LaserJet 4250"));
    }

    #[test]
    fn test_pjl_id_only_echo() {
        assert!(parse_pjl_id("@PJL INFO ID\r\n").is_none());
    }

    #[test]
    fn test_pjl_id_empty() {
        assert!(parse_pjl_id("").is_none());
        assert!(parse_pjl_id("\r\n\r\n").is_none());
    }

    #[test]
    fn test_pjl_id_form_feed_stripped() {
        // Trailing form-feed (0x0c) is whitespace and must be trimmed away.
        let banner = "@PJL INFO ID\r\n\"KONICA MINOLTA C258\"\r\n\x0c";
        assert_eq!(parse_pjl_id(banner).as_deref(), Some("KONICA MINOLTA C258"));
    }

    // ── looks_like_brother ──────────────────────────────────────────

    #[test]
    fn test_brother_detection() {
        assert!(looks_like_brother("Brother HL-L2350DW"));
        assert!(looks_like_brother("brother mfc-j4335dw"));
        assert!(looks_like_brother("<title>BROTHER MFC</title>"));
        assert!(!looks_like_brother("HP LaserJet"));
        assert!(!looks_like_brother(""));
    }

    // ── sanitize_banner ─────────────────────────────────────────────

    #[test]
    fn test_sanitize_banner_replaces_control() {
        let raw = "model\x00\x07name";
        assert_eq!(sanitize_banner(raw), "model..name");
    }

    #[test]
    fn test_sanitize_banner_keeps_newlines() {
        assert_eq!(sanitize_banner("a\nb\t"), "a\nb");
    }

    // ── Finding builders ────────────────────────────────────────────

    #[test]
    fn test_build_cups_finding_probable_high_with_cves() {
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let f = build_cups_finding(
            ip,
            631,
            &CupsInfo {
                version: Some("2.4.7".to_owned()),
            },
        );
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.confidence, Confidence::Probable);
        assert_eq!(f.affected_port, Some(631));
        assert_eq!(f.cwe_id.as_deref(), Some("CWE-78"));
        assert_eq!(f.cve_ids.len(), 4);
        assert!(f.cve_ids.contains(&"CVE-2024-47176".to_owned()));
        assert!(f.remediation.is_some());
    }

    #[test]
    fn test_build_raw_printing_finding_confirmed_medium() {
        let ip: IpAddr = "192.168.1.60".parse().unwrap();
        let f = build_raw_printing_finding(ip, 9100, None);
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.confidence, Confidence::Confirmed);
        assert_eq!(f.affected_port, Some(9100));
        assert_eq!(f.cwe_id.as_deref(), Some("CWE-306"));
        assert!(f.cve_ids.is_empty());
        assert!(f.evidence.is_none());
    }

    #[test]
    fn test_build_raw_printing_finding_with_model_evidence() {
        let ip: IpAddr = "192.168.1.60".parse().unwrap();
        let f = build_raw_printing_finding(ip, 9100, Some("HP LaserJet 4250"));
        assert!(
            f.evidence
                .as_deref()
                .is_some_and(|e| e.contains("HP LaserJet 4250"))
        );
    }

    #[test]
    fn test_build_brother_finding_probable_with_cves() {
        let ip: IpAddr = "192.168.1.70".parse().unwrap();
        let f = build_brother_finding(ip, 9100, "RAW-Printing");
        assert_eq!(f.confidence, Confidence::Probable);
        assert_eq!(f.cwe_id.as_deref(), Some("CWE-1392"));
        assert_eq!(f.cve_ids.len(), 2);
        assert!(f.cve_ids.contains(&"CVE-2024-51978".to_owned()));
        assert!(f.remediation.is_some());
    }

    // ── Proptests: parsers never panic ──────────────────────────────

    proptest! {
        #[test]
        fn prop_classify_cups_no_panic(server in ".*") {
            let _ = classify_cups_server(&server);
        }

        #[test]
        fn prop_parse_pjl_no_panic(banner in ".*") {
            let _ = parse_pjl_id(&banner);
        }

        #[test]
        fn prop_sanitize_banner_no_panic(raw in ".*") {
            let _ = sanitize_banner(&raw);
        }

        #[test]
        fn prop_looks_like_brother_no_panic(text in ".*") {
            let _ = looks_like_brother(&text);
        }
    }

    // ── IPP printer firmware ───────────────────────────────────────────

    /// Assemble a minimal successful IPP response carrying the given
    /// printer-group string attributes.
    fn ipp_response(attrs: &[(u8, &str, &str)]) -> Vec<u8> {
        let mut out = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
        out.push(0x04); // printer-attributes-tag
        for (tag, name, value) in attrs {
            out.push(*tag);
            out.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        out.push(0x03); // end-of-attributes-tag
        out
    }

    #[test]
    fn test_parse_ipp_extracts_model_and_firmware() {
        let resp = ipp_response(&[
            (
                0x41,
                "printer-make-and-model",
                "HP Color LaserJet Pro M478f-9f",
            ),
            (
                0x41,
                "printer-firmware-string-version",
                "CLRWTRXXXN002.2626A.00",
            ),
        ]);
        let info = parse_ipp_printer_info(&resp).unwrap();
        assert_eq!(
            info.model.as_deref(),
            Some("HP Color LaserJet Pro M478f-9f")
        );
        assert_eq!(info.firmware.as_deref(), Some("CLRWTRXXXN002.2626A.00"));
    }

    #[test]
    fn test_parse_ipp_firmware_falls_back_to_name() {
        let resp = ipp_response(&[(0x42, "printer-firmware-name", "002.2500A.00")]);
        let info = parse_ipp_printer_info(&resp).unwrap();
        assert_eq!(info.firmware.as_deref(), Some("002.2500A.00"));
        assert!(info.model.is_none());
    }

    #[test]
    fn test_parse_ipp_prefers_string_version_over_name() {
        // `-name` arrives first; `-string-version` must still win.
        let resp = ipp_response(&[
            (0x42, "printer-firmware-name", "NAME-LOSES"),
            (0x41, "printer-firmware-string-version", "STRING-WINS"),
        ]);
        let info = parse_ipp_printer_info(&resp).unwrap();
        assert_eq!(info.firmware.as_deref(), Some("STRING-WINS"));
    }

    #[test]
    fn test_parse_ipp_zero_name_continuation() {
        // A zero-length name continues the previous attribute; last wins.
        let name = b"printer-make-and-model";
        let mut resp = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04];
        resp.push(0x41);
        resp.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        resp.extend_from_slice(name);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(b"A");
        resp.push(0x41);
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(b"B");
        resp.push(0x03);
        let info = parse_ipp_printer_info(&resp).unwrap();
        assert_eq!(info.model.as_deref(), Some("B"));
    }

    #[test]
    fn test_parse_ipp_none_when_no_requested_attribute() {
        let resp = ipp_response(&[(0x41, "printer-name", "HP7BA8A8")]);
        assert!(parse_ipp_printer_info(&resp).is_none());
    }

    #[test]
    fn test_parse_ipp_truncated_prefixes_no_panic() {
        let full = ipp_response(&[
            (0x41, "printer-make-and-model", "HP LaserJet Pro M428f"),
            (0x41, "printer-firmware-string-version", "002.2500A.00"),
        ]);
        for end in 0..full.len() {
            let _ = parse_ipp_printer_info(&full[..end]);
        }
    }

    #[test]
    fn test_build_get_printer_attributes_shape() {
        let req = build_get_printer_attributes("ipp://192.168.1.2:631/");
        assert_eq!(&req[..8], &[0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(req[req.len() - 1], 0x03);
        let text = String::from_utf8_lossy(&req);
        assert!(text.contains("printer-make-and-model"));
        assert!(text.contains("printer-firmware-string-version"));
        assert!(text.contains("ipp://192.168.1.2:631/"));
    }

    #[test]
    fn test_hp_version_core_normalises() {
        assert_eq!(
            hp_version_core("CLRWTRXXXN002.2626A.00").as_deref(),
            Some("002.2626A.00")
        );
        assert_eq!(hp_version_core("002_2539E").as_deref(), Some("002.2539E"));
        assert_eq!(
            hp_version_core("  002.2539e  ").as_deref(),
            Some("002.2539E")
        );
        assert_eq!(hp_version_core("NOVERSION"), None);
        assert_eq!(hp_version_core(""), None);
    }

    #[test]
    fn test_cmp_version_core_orders() {
        assert_eq!(
            cmp_version_core("002.2626A.00", "002.2539E"),
            Ordering::Greater
        );
        assert_eq!(cmp_version_core("002.2539E", "002.2626A"), Ordering::Less);
        assert_eq!(cmp_version_core("002.2539E", "002.2539E"), Ordering::Equal);
        // A token prefix of a longer core is smaller.
        assert_eq!(cmp_version_core("002.2539", "002.2539E"), Ordering::Less);
    }

    #[test]
    fn test_extract_model_number() {
        assert_eq!(
            extract_model_number("HP Color LaserJet Pro M478f-9f"),
            Some(478)
        );
        assert_eq!(
            extract_model_number("HP LaserJet Pro MFP M428-M429"),
            Some(428)
        );
        assert_eq!(
            extract_model_number("HP Color LaserJet MFP M479"),
            Some(479)
        );
        assert_eq!(extract_model_number("HP DesignJet"), None);
        assert_eq!(extract_model_number(""), None);
        // A digit run too wide for u16 is not a model number; scanning
        // continues past it.
        assert_eq!(extract_model_number("M6666656570"), None);
        assert_eq!(extract_model_number("M99999999999M478"), Some(478));
    }

    #[test]
    fn test_verdict_lan_printer_is_fixed() {
        // The LAN M478f reports firmware above the 002_2539E floor.
        let verdict = printer_firmware_verdict(
            Some("HP Color LaserJet Pro M478f-9f"),
            Some("CLRWTRXXXN002.2626A.00"),
        );
        assert_eq!(verdict, PrinterFirmwareVerdict::Fixed);
    }

    #[test]
    fn test_verdict_below_floor_is_vulnerable() {
        let verdict = printer_firmware_verdict(
            Some("HP Color LaserJet Pro M478f-9f"),
            Some("CLRWTRXXXN002.2500A.00"),
        );
        match verdict {
            PrinterFirmwareVerdict::Vulnerable { cves, floor } => {
                assert_eq!(floor, "002_2539E");
                assert!(cves.contains(&"CVE-2025-12784"));
                assert!(cves.contains(&"CVE-2025-12785"));
            }
            other => panic!("expected Vulnerable, got {other:?}"),
        }
    }

    #[test]
    fn test_verdict_unknown_cases() {
        // Model outside the advisory series.
        assert_eq!(
            printer_firmware_verdict(Some("HP DesignJet T1920"), Some("002.2626A.00")),
            PrinterFirmwareVerdict::Unknown
        );
        // Matching model but no firmware read.
        assert_eq!(
            printer_firmware_verdict(Some("HP LaserJet Pro M478f"), None),
            PrinterFirmwareVerdict::Unknown
        );
    }

    #[test]
    fn test_firmware_finding_severity_and_cves() {
        let ip: IpAddr = "192.168.1.2".parse().unwrap();
        let info = IppPrinterInfo {
            model: Some("HP Color LaserJet Pro M478f-9f".to_owned()),
            firmware: Some("CLRWTRXXXN002.2626A.00".to_owned()),
        };
        let fixed =
            build_printer_firmware_finding(ip, 631, &info, &PrinterFirmwareVerdict::Fixed).unwrap();
        assert_eq!(fixed.severity, Severity::Info);
        let vuln = build_printer_firmware_finding(
            ip,
            631,
            &info,
            &PrinterFirmwareVerdict::Vulnerable {
                cves: vec!["CVE-2025-12784", "CVE-2025-12785"],
                floor: "002_2539E",
            },
        )
        .unwrap();
        assert_eq!(vuln.severity, Severity::Medium);
        assert_eq!(vuln.cwe_id.as_deref(), Some("CWE-200"));
        assert_eq!(vuln.cve_ids.len(), 2);
        assert!(
            build_printer_firmware_finding(ip, 631, &info, &PrinterFirmwareVerdict::Unknown)
                .is_none()
        );
    }

    proptest! {
        #[test]
        fn prop_parse_ipp_no_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = parse_ipp_printer_info(&data);
            let text = String::from_utf8_lossy(&data);
            let _ = hp_version_core(&text);
            let _ = extract_model_number(&text);
        }
    }
}
