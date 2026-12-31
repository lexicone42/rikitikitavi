use std::collections::BTreeMap;
use std::net::IpAddr;

use rikitikitavi_models::attack_path::{AttackDifficulty, AttackPath, AttackStep};
use rikitikitavi_models::finding::Finding;

use rikitikitavi_core::{Confidence, Severity};
use uuid::Uuid;

/// Control-plane ports of the verdicts path 5 cites (Kasa, Denon/Marantz).
/// Matching is structural (scanner + port) so a title rename cannot break
/// the chain silently.
const KASA_CONTROL_PORT: u16 = 9999;
const AVR_CONTROL_PORT: u16 = 23;

/// Builds attack paths from seven fixed finding patterns.
/// Paths 1, 3 and 4 chain findings on the same device IP; path 2 matches
/// network-wide; path 5 chains one device at a time on verified open control.
///
/// Path 6 marks each `WiFi` network whose encryption is no barrier (open or
/// WEP) as an entry point; path 7 chains each internet-forwarded port to the
/// scan's internal evidence for it. Paths come back worst-first (stable sort
/// by severity).
pub fn generate_attack_paths(findings: &[Finding]) -> Vec<AttackPath> {
    tracing::info!(findings_count = findings.len(), "generating attack paths");
    let mut paths = Vec::new();

    let mut by_ip: BTreeMap<IpAddr, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        if let Some(ip) = f.affected_ip {
            by_ip.entry(ip).or_default().push(f);
        }
    }

    for ip_findings in by_ip.values() {
        paths.extend(default_credentials_path(ip_findings));
    }

    paths.extend(cleartext_lateral_path(findings));

    for ip_findings in by_ip.values() {
        paths.extend(certificate_admin_path(ip_findings));
    }

    for (ip, ip_findings) in &by_ip {
        paths.extend(high_value_target_path(*ip, ip_findings));
    }

    paths.extend(open_control_paths(findings));
    paths.extend(open_wifi_entry_paths(findings));
    paths.extend(internet_exposure_paths(findings));

    // Worst first; the stable sort keeps generation order within a severity.
    paths.sort_by_key(|p| std::cmp::Reverse(p.severity));
    paths
}

/// Path 1: critical credentials finding + any other High+ finding on the same host.
fn default_credentials_path(host: &[&Finding]) -> Option<AttackPath> {
    let cred = host
        .iter()
        .find(|f| f.severity == Severity::Critical && f.scanner == "credentials")?;
    let other = host
        .iter()
        .find(|f| f.severity >= Severity::High && f.scanner != "credentials")?;

    Some(AttackPath {
        id: Uuid::new_v4(),
        name: "Default Credentials to Network Compromise".to_owned(),
        description: format!(
            "Attacker exploits {} then leverages {}",
            cred.title, other.title
        ),
        severity: Severity::Critical,
        steps: vec![
            AttackStep {
                order: 1,
                title: cred.title.clone(),
                description: cred.description.clone(),
                technique: Some("T1078 - Valid Accounts".to_owned()),
                difficulty: AttackDifficulty::Trivial,
                finding_id: Some(cred.id),
            },
            AttackStep {
                order: 2,
                title: other.title.clone(),
                description: other.description.clone(),
                technique: None,
                difficulty: AttackDifficulty::Easy,
                finding_id: Some(other.id),
            },
        ],
        finding_ids: vec![cred.id, other.id],
    })
}

/// Path 2: Telnet (23) + SMB (445) anywhere on the network, optionally preceded by anonymous FTP.
fn cleartext_lateral_path(findings: &[Finding]) -> Option<AttackPath> {
    let tel = findings
        .iter()
        .find(|f| f.scanner == "ports" && f.affected_port == Some(23))?;
    let s = findings
        .iter()
        .find(|f| f.scanner == "ports" && f.affected_port == Some(445))?;

    let mut step_findings = vec![tel.id, s.id];
    let mut steps = vec![
        AttackStep {
            order: 1,
            title: "Telnet cleartext access".to_owned(),
            description: "Attacker connects via Telnet and captures credentials \
                          transmitted in cleartext."
                .to_owned(),
            technique: Some("T1021.001 - Remote Services: Telnet".to_owned()),
            difficulty: AttackDifficulty::Trivial,
            finding_id: Some(tel.id),
        },
        AttackStep {
            order: 2,
            title: "Credential harvest".to_owned(),
            description: "Captured credentials are used to authenticate.".to_owned(),
            technique: Some("T1078 - Valid Accounts".to_owned()),
            difficulty: AttackDifficulty::Easy,
            finding_id: None,
        },
        AttackStep {
            order: 3,
            title: "Lateral movement via SMB".to_owned(),
            description: "Attacker pivots to SMB shares using harvested \
                          credentials to access files on other devices."
                .to_owned(),
            technique: Some("T1021.002 - Remote Services: SMB".to_owned()),
            difficulty: AttackDifficulty::Easy,
            finding_id: Some(s.id),
        },
    ];

    if let Some(ftp) = findings
        .iter()
        .find(|f| f.scanner == "credentials" && f.title.to_lowercase().contains("anonymous ftp"))
    {
        steps.insert(
            0,
            AttackStep {
                order: 0,
                title: "Anonymous FTP access".to_owned(),
                description: "Attacker uploads tools via anonymous FTP.".to_owned(),
                technique: Some("T1105 - Ingress Tool Transfer".to_owned()),
                difficulty: AttackDifficulty::Trivial,
                finding_id: Some(ftp.id),
            },
        );
        step_findings.push(ftp.id);
        for (i, step) in steps.iter_mut().enumerate() {
            step.order = u32::try_from(i + 1).unwrap_or(0);
        }
    }

    Some(AttackPath {
        id: Uuid::new_v4(),
        name: "Cleartext Protocol to Lateral Movement".to_owned(),
        description: "Attacker uses cleartext protocols to capture credentials \
                      and pivot across the network via SMB."
            .to_owned(),
        severity: Severity::High,
        steps,
        finding_ids: step_findings,
    })
}

/// Path 3: self-signed cert + admin-interface finding on the same host.
fn certificate_admin_path(host: &[&Finding]) -> Option<AttackPath> {
    let cert = host
        .iter()
        .find(|f| f.scanner == "ssl" && f.title.to_lowercase().contains("self-signed"))?;
    let admin = host.iter().find(|f| {
        (f.scanner == "credentials" || f.scanner == "http_audit")
            && f.title.to_lowercase().contains("admin")
    })?;

    Some(AttackPath {
        id: Uuid::new_v4(),
        name: "Certificate Weakness to Router Compromise".to_owned(),
        description: "Self-signed certificate on router enables MITM \
                      interception of admin credentials."
            .to_owned(),
        severity: Severity::High,
        steps: vec![
            AttackStep {
                order: 1,
                title: "MITM via self-signed certificate".to_owned(),
                description: "Attacker performs ARP spoofing and presents \
                              own certificate; user accepts because the \
                              legitimate cert is also self-signed."
                    .to_owned(),
                technique: Some("T1557.002 - LLMNR/mDNS Poisoning".to_owned()),
                difficulty: AttackDifficulty::Moderate,
                finding_id: Some(cert.id),
            },
            AttackStep {
                order: 2,
                title: "Router admin credential capture".to_owned(),
                description: admin.description.clone(),
                technique: Some("T1056 - Input Capture".to_owned()),
                difficulty: AttackDifficulty::Easy,
                finding_id: Some(admin.id),
            },
        ],
        finding_ids: vec![cert.id, admin.id],
    })
}

/// Path 4: any device with 3+ Medium+ findings.
fn high_value_target_path(ip: IpAddr, host: &[&Finding]) -> Option<AttackPath> {
    let high_plus: Vec<&Finding> = host
        .iter()
        .copied()
        .filter(|f| f.severity >= Severity::Medium)
        .collect();

    if high_plus.len() < 3 {
        return None;
    }

    let ids: Vec<Uuid> = high_plus.iter().map(|f| f.id).collect();
    let steps: Vec<AttackStep> = high_plus
        .iter()
        .enumerate()
        .map(|(i, f)| AttackStep {
            order: u32::try_from(i + 1).unwrap_or(0),
            title: f.title.clone(),
            description: f.description.clone(),
            technique: None,
            difficulty: AttackDifficulty::Easy,
            finding_id: Some(f.id),
        })
        .collect();

    Some(AttackPath {
        id: Uuid::new_v4(),
        name: format!("High-value target: {ip}"),
        description: format!(
            "Device {ip} has {} medium+ severity findings, making it \
             a high-value target for attackers.",
            high_plus.len()
        ),
        severity: Severity::High,
        steps,
        finding_ids: ids,
    })
}

/// Path 5: verified open control — a device the scan actuated without
/// credentials. One path per device. The `actuation` scanner's GATED
/// verdicts (Info) do not fire it; neither do unconfirmed attempts.
fn open_control_paths(findings: &[Finding]) -> Vec<AttackPath> {
    let mut paths = Vec::new();
    for act in findings {
        if act.scanner != "actuation"
            || act.confidence != Confidence::Confirmed
            || act.severity < Severity::Medium
        {
            continue;
        }
        let Some(ip) = act.affected_ip else {
            continue;
        };

        // Cite the host's open-control-plane finding when one exists: the
        // kasa/credentials verdicts the actuation probe demonstrated. On
        // EP40-class devices the firmware CVE finding replaces the control
        // finding and is cited instead.
        let open_ctrl = findings.iter().find(|f| {
            f.affected_ip == Some(ip)
                && f.id != act.id
                && ((f.scanner == "kasa" && f.affected_port == Some(KASA_CONTROL_PORT))
                    || (f.scanner == "credentials" && f.affected_port == Some(AVR_CONTROL_PORT)))
        });

        let mut steps = Vec::new();
        let mut finding_ids = Vec::new();
        if let Some(open) = open_ctrl {
            steps.push(AttackStep {
                order: 1,
                title: open.title.clone(),
                description: "The control port answers any LAN host without credentials."
                    .to_owned(),
                technique: None,
                difficulty: AttackDifficulty::Trivial,
                finding_id: Some(open.id),
            });
            finding_ids.push(open.id);
        }
        steps.push(AttackStep {
            order: u32::try_from(steps.len() + 1).unwrap_or(0),
            title: "Device actuates without credentials".to_owned(),
            description: act.description.clone(),
            technique: None,
            difficulty: AttackDifficulty::Easy,
            finding_id: Some(act.id),
        });
        finding_ids.push(act.id);

        paths.push(AttackPath {
            id: Uuid::new_v4(),
            name: format!("Open LAN control: {ip}"),
            description: format!(
                "Any host on the LAN actuates the device at {ip} through its \
                 unauthenticated control port; the scan verified the state \
                 change and restored the prior state."
            ),
            severity: act.severity,
            steps,
            finding_ids,
        });
    }
    paths
}

/// Path 6: wireless entry — open and WEP networks grade Critical from the
/// wifi scanner; either lets anyone in radio range onto the LAN. One path
/// per finding, citing it.
fn open_wifi_entry_paths(findings: &[Finding]) -> Vec<AttackPath> {
    findings
        .iter()
        .filter(|f| f.scanner == "wifi" && f.severity == Severity::Critical)
        .map(|f| {
            // Naming only: the SSID sits in quotes in the finding title; a
            // title reformat falls back to the generic name.
            let ssid = f.title.split('"').nth(1).unwrap_or("");
            AttackPath {
                id: Uuid::new_v4(),
                name: if ssid.is_empty() {
                    "Wireless entry".to_owned()
                } else {
                    format!("Wireless entry: {ssid}")
                },
                description: "The network's encryption is no practical barrier: \
                              anyone within radio range joins it and reaches \
                              every device on the LAN."
                    .to_owned(),
                severity: f.severity,
                steps: vec![AttackStep {
                    order: 1,
                    title: f.title.clone(),
                    description: f.description.clone(),
                    technique: None,
                    difficulty: AttackDifficulty::Trivial,
                    finding_id: Some(f.id),
                }],
                finding_ids: vec![f.id],
            }
        })
        .collect()
}

/// Path 7: internet exposure — a port the exposure scanner grades as
/// forwarded to the internet (High; hairpin NAT is Info and does not fire)
/// chains to the scan's internal evidence for what serves that port.
fn internet_exposure_paths(findings: &[Finding]) -> Vec<AttackPath> {
    findings
        .iter()
        .filter(|f| {
            f.scanner == "exposure" && f.severity >= Severity::High && f.affected_port.is_some()
        })
        .filter_map(|f| {
            let port = f.affected_port?;
            // Strongest internal evidence for the port, deterministic across
            // scans: severity, then IP, then title.
            let inner = findings
                .iter()
                .filter(|g| g.id != f.id && g.affected_port == Some(port))
                .min_by(|a, b| {
                    b.severity
                        .cmp(&a.severity)
                        .then_with(|| a.affected_ip.cmp(&b.affected_ip))
                        .then_with(|| a.title.cmp(&b.title))
                });

            let mut steps = vec![AttackStep {
                order: 1,
                title: f.title.clone(),
                description: "The port forward makes the service reachable from \
                              the entire internet."
                    .to_owned(),
                technique: None,
                difficulty: AttackDifficulty::Trivial,
                finding_id: Some(f.id),
            }];
            let mut finding_ids = vec![f.id];
            if let Some(inner) = inner {
                steps.push(AttackStep {
                    order: 2,
                    title: inner.title.clone(),
                    description: inner.description.clone(),
                    technique: None,
                    difficulty: AttackDifficulty::Easy,
                    finding_id: Some(inner.id),
                });
                finding_ids.push(inner.id);
            }

            let name = f.affected_service.as_deref().map_or_else(
                || format!("Internet exposure: port {port}"),
                |s| format!("Internet exposure: port {port} ({s})"),
            );
            Some(AttackPath {
                id: Uuid::new_v4(),
                name,
                description: format!(
                    "Port {port} on the public IP is forwarded to the LAN; any \
                     internet host reaches the internal service directly."
                ),
                severity: f.severity,
                steps,
                finding_ids,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST_A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 10));
    const HOST_B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20));

    fn critical_creds(ip: IpAddr) -> Finding {
        Finding::new(
            "credentials",
            "Default credentials on admin panel",
            "desc",
            Severity::Critical,
        )
        .with_ip(ip)
    }

    fn high_ports(ip: IpAddr) -> Finding {
        Finding::new("ports", "Exposed RDP", "desc", Severity::High).with_ip(ip)
    }

    fn self_signed(ip: IpAddr) -> Finding {
        Finding::new("ssl", "Self-signed certificate", "desc", Severity::Medium).with_ip(ip)
    }

    fn admin_http(ip: IpAddr) -> Finding {
        Finding::new("http_audit", "Admin panel exposed", "desc", Severity::High).with_ip(ip)
    }

    fn by_name<'a>(paths: &'a [AttackPath], name: &str) -> Vec<&'a AttackPath> {
        paths.iter().filter(|p| p.name == name).collect()
    }

    #[test]
    fn default_credentials_path_requires_same_host() {
        let findings = vec![critical_creds(HOST_A), high_ports(HOST_B)];
        let paths = generate_attack_paths(&findings);
        assert!(by_name(&paths, "Default Credentials to Network Compromise").is_empty());
    }

    #[test]
    fn default_credentials_path_chains_same_host() {
        let cred = critical_creds(HOST_A);
        let other = high_ports(HOST_A);
        let findings = vec![cred.clone(), high_ports(HOST_B), other.clone()];
        let paths = generate_attack_paths(&findings);
        let matched = by_name(&paths, "Default Credentials to Network Compromise");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].finding_ids, vec![cred.id, other.id]);
    }

    #[test]
    fn default_credentials_path_ignores_findings_without_ip() {
        let findings = vec![
            Finding::new("credentials", "Default creds", "desc", Severity::Critical),
            high_ports(HOST_A),
        ];
        let paths = generate_attack_paths(&findings);
        assert!(by_name(&paths, "Default Credentials to Network Compromise").is_empty());
    }

    #[test]
    fn certificate_admin_path_requires_same_host() {
        let findings = vec![self_signed(HOST_A), admin_http(HOST_B)];
        let paths = generate_attack_paths(&findings);
        assert!(by_name(&paths, "Certificate Weakness to Router Compromise").is_empty());
    }

    #[test]
    fn certificate_admin_path_chains_same_host() {
        let cert = self_signed(HOST_B);
        let admin = admin_http(HOST_B);
        let findings = vec![self_signed(HOST_A), cert.clone(), admin.clone()];
        let paths = generate_attack_paths(&findings);
        let matched = by_name(&paths, "Certificate Weakness to Router Compromise");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].finding_ids, vec![cert.id, admin.id]);
    }

    #[test]
    fn one_path_per_matching_host() {
        let findings = vec![
            critical_creds(HOST_A),
            high_ports(HOST_A),
            critical_creds(HOST_B),
            high_ports(HOST_B),
        ];
        let paths = generate_attack_paths(&findings);
        assert_eq!(
            by_name(&paths, "Default Credentials to Network Compromise").len(),
            2
        );
    }

    #[test]
    fn cleartext_lateral_path_spans_hosts() {
        let findings = vec![
            Finding::new("ports", "Telnet", "desc", Severity::High)
                .with_ip(HOST_A)
                .with_port(23),
            Finding::new("ports", "SMB", "desc", Severity::Medium)
                .with_ip(HOST_B)
                .with_port(445),
        ];
        let paths = generate_attack_paths(&findings);
        assert_eq!(
            by_name(&paths, "Cleartext Protocol to Lateral Movement").len(),
            1
        );
    }

    #[test]
    fn high_value_target_needs_three_medium_plus_on_one_host() {
        let findings = vec![
            high_ports(HOST_A),
            self_signed(HOST_A),
            high_ports(HOST_B),
            self_signed(HOST_B),
            admin_http(HOST_B),
        ];
        let paths = generate_attack_paths(&findings);
        assert!(by_name(&paths, &format!("High-value target: {HOST_A}")).is_empty());
        assert_eq!(
            by_name(&paths, &format!("High-value target: {HOST_B}")).len(),
            1
        );
    }

    fn actuation(ip: IpAddr, severity: Severity, confidence: Confidence) -> Finding {
        Finding::new(
            "actuation",
            &format!("TP-Link Kasa device actuates without authentication on {ip}:9999"),
            "desc",
            severity,
        )
        .with_ip(ip)
        .with_port(9999)
        .with_confidence(confidence)
    }

    fn kasa_open_control(ip: IpAddr) -> Finding {
        Finding::new(
            "kasa",
            &format!("TP-Link Kasa device accepts unauthenticated local control on {ip}:9999"),
            "desc",
            Severity::High,
        )
        .with_ip(ip)
        .with_port(9999)
    }

    fn denon_control_port(ip: IpAddr) -> Finding {
        Finding::new(
            "credentials",
            &format!("Denon/Marantz receiver control port open without authentication on {ip}:23"),
            "desc",
            Severity::Medium,
        )
        .with_ip(ip)
        .with_port(23)
    }

    #[test]
    fn paths_come_back_worst_first() {
        // High before Medium; within a severity the stable sort keeps
        // generation order — open-control paths follow the findings' input
        // order, so HOST_B's Medium path stays ahead of HOST_A's.
        let high = actuation(HOST_A, Severity::High, Confidence::Confirmed);
        let medium_a = actuation(HOST_A, Severity::Medium, Confidence::Confirmed);
        let medium_b = actuation(HOST_B, Severity::Medium, Confidence::Confirmed);
        let paths = generate_attack_paths(&[medium_b, medium_a, high]);
        assert_eq!(paths.len(), 3);
        assert_eq!(paths[0].severity, Severity::High);
        assert_eq!(paths[1].name, format!("Open LAN control: {HOST_B}"));
        assert_eq!(paths[2].name, format!("Open LAN control: {HOST_A}"));
    }

    #[test]
    fn open_control_path_chains_the_credentials_verdict() {
        let act = actuation(HOST_A, Severity::Medium, Confidence::Confirmed);
        let open = denon_control_port(HOST_A);
        let paths = generate_attack_paths(&[act.clone(), open.clone()]);
        let matched = by_name(&paths, &format!("Open LAN control: {HOST_A}"));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].finding_ids, vec![open.id, act.id]);
        assert_eq!(matched[0].steps.len(), 2);
    }

    #[test]
    fn open_control_path_matches_on_scanner_and_port_not_title() {
        // The citation must survive any wording: only scanner + port match.
        let act = actuation(HOST_A, Severity::High, Confidence::Confirmed);
        let mut open = kasa_open_control(HOST_A);
        open.title = "wording no current title uses".to_owned();
        let paths = generate_attack_paths(&[act.clone(), open.clone()]);
        let matched = by_name(&paths, &format!("Open LAN control: {HOST_A}"));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].finding_ids, vec![open.id, act.id]);
        assert_eq!(matched[0].steps[0].title, open.title);
    }

    #[test]
    fn open_control_path_chains_verified_actuation() {
        let act = actuation(HOST_A, Severity::High, Confidence::Confirmed);
        let open = kasa_open_control(HOST_A);
        let findings = vec![act.clone(), open.clone()];
        let paths = generate_attack_paths(&findings);
        let matched = by_name(&paths, &format!("Open LAN control: {HOST_A}"));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].finding_ids, vec![open.id, act.id]);
        assert_eq!(matched[0].steps.len(), 2);
    }

    #[test]
    fn open_control_path_skips_gated_and_unconfirmed() {
        // The Hue gate verdict is Info: control is gated, not open.
        let gated = actuation(HOST_A, Severity::Info, Confidence::Confirmed);
        // An attempt that did not demonstrate a state change is not Confirmed.
        let probable = actuation(HOST_A, Severity::High, Confidence::Probable);
        let paths = generate_attack_paths(&[gated, probable]);
        assert!(by_name(&paths, &format!("Open LAN control: {HOST_A}")).is_empty());
    }

    #[test]
    fn open_control_path_without_open_control_finding_has_one_step() {
        let act = actuation(HOST_A, Severity::Medium, Confidence::Confirmed);
        let paths = generate_attack_paths(std::slice::from_ref(&act));
        let matched = by_name(&paths, &format!("Open LAN control: {HOST_A}"));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].steps.len(), 1);
        assert_eq!(matched[0].finding_ids, vec![act.id]);
    }

    #[test]
    fn open_control_path_is_one_per_device() {
        let findings = vec![
            actuation(HOST_A, Severity::High, Confidence::Confirmed),
            actuation(HOST_B, Severity::Medium, Confidence::Confirmed),
        ];
        let paths = generate_attack_paths(&findings);
        assert_eq!(
            by_name(&paths, &format!("Open LAN control: {HOST_A}")).len(),
            1
        );
        assert_eq!(
            by_name(&paths, &format!("Open LAN control: {HOST_B}")).len(),
            1
        );
    }

    fn open_wifi(ssid: &str) -> Finding {
        Finding::new(
            "wifi",
            &format!("Open WiFi network: \"{ssid}\""),
            "desc",
            Severity::Critical,
        )
    }

    #[test]
    fn open_wifi_entry_path_per_critical_wifi_finding() {
        let open = open_wifi("testnet");
        let paths = generate_attack_paths(std::slice::from_ref(&open));
        let matched = by_name(&paths, "Wireless entry: testnet");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].steps.len(), 1);
        assert_eq!(matched[0].steps[0].finding_id, Some(open.id));
        assert_eq!(matched[0].finding_ids, vec![open.id]);
        assert_eq!(matched[0].severity, Severity::Critical);
        assert_eq!(matched[0].steps[0].difficulty, AttackDifficulty::Trivial);
    }

    #[test]
    fn wep_network_also_enters() {
        // WEP grades Critical too; the rule keys on scanner + severity,
        // not on the title wording.
        let wep = Finding::new(
            "wifi",
            "WEP-encrypted network: \"wepnet\"",
            "desc",
            Severity::Critical,
        );
        let paths = generate_attack_paths(std::slice::from_ref(&wep));
        assert_eq!(by_name(&paths, "Wireless entry: wepnet").len(), 1);
    }

    #[test]
    fn open_wifi_entry_ignores_stronger_wifi_findings() {
        // Hidden (Low), encryption info (Info): not entry paths.
        let hidden = Finding::new("wifi", "Hidden network detected", "desc", Severity::Low);
        let enc = Finding::new(
            "wifi",
            "WiFi \"orzammar\": WPA3-SAE",
            "desc",
            Severity::Info,
        );
        let paths = generate_attack_paths(&[hidden, enc]);
        assert!(paths.is_empty());
    }

    #[test]
    fn open_wifi_entry_name_falls_back_without_quoted_ssid() {
        let odd = Finding::new(
            "wifi",
            "Open WiFi network (reformatted)",
            "desc",
            Severity::Critical,
        );
        let paths = generate_attack_paths(std::slice::from_ref(&odd));
        assert_eq!(by_name(&paths, "Wireless entry").len(), 1);
    }

    fn forwarded(port: u16, service: Option<&str>) -> Finding {
        let public_ip: IpAddr = std::net::Ipv4Addr::new(203, 0, 113, 1).into();
        let mut f = Finding::new(
            "exposure",
            &format!("Port {port} (Test) is forwarded to the internet"),
            "desc",
            Severity::High,
        )
        .with_ip(public_ip)
        .with_port(port);
        if let Some(s) = service {
            f = f.with_service(s);
        }
        f
    }

    #[test]
    fn internet_exposure_chains_internal_evidence() {
        let exp = forwarded(8080, Some("HTTP-Alt"));
        let inner = Finding::new(
            "http_audit",
            "Missing CSP on 192.168.1.1:8080",
            "desc",
            Severity::Low,
        )
        .with_ip(HOST_A)
        .with_port(8080);
        let paths = generate_attack_paths(&[exp.clone(), inner.clone()]);
        let matched = by_name(&paths, "Internet exposure: port 8080 (HTTP-Alt)");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].finding_ids, vec![exp.id, inner.id]);
        assert_eq!(matched[0].steps.len(), 2);
    }

    #[test]
    fn internet_exposure_hairpin_does_not_fire() {
        // Hairpin NAT grades Info: not externally exposed, no path.
        let hairpin = Finding::new(
            "exposure",
            "Hairpin NAT on port 22 (SSH) — not externally exposed",
            "desc",
            Severity::Info,
        )
        .with_port(22);
        let paths = generate_attack_paths(std::slice::from_ref(&hairpin));
        assert!(paths.is_empty());
    }

    #[test]
    fn internet_exposure_without_internal_evidence_has_one_step() {
        let exp = forwarded(8443, None);
        let paths = generate_attack_paths(std::slice::from_ref(&exp));
        let matched = by_name(&paths, "Internet exposure: port 8443");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].steps.len(), 1);
    }

    #[test]
    fn internet_exposure_cites_strongest_internal_evidence() {
        // Severity first: the High finding wins over the Medium one.
        let exp = forwarded(443, Some("HTTPS"));
        let medium = Finding::new("ports", "Medium on 443", "desc", Severity::Medium)
            .with_ip(HOST_A)
            .with_port(443);
        let high = Finding::new("ssl", "High on 443", "desc", Severity::High)
            .with_ip(HOST_B)
            .with_port(443);
        let paths = generate_attack_paths(&[exp.clone(), medium, high.clone()]);
        let matched = by_name(&paths, "Internet exposure: port 443 (HTTPS)");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].finding_ids, vec![exp.id, high.id]);
    }

    #[test]
    fn internet_exposure_pick_is_deterministic_on_ties() {
        // Equal severity and IP: the lower title wins, whatever the order.
        let exp = forwarded(443, Some("HTTPS"));
        let title_a = Finding::new("ssl", "A on 443", "desc", Severity::Low)
            .with_ip(HOST_A)
            .with_port(443);
        let title_b = Finding::new("ssl", "B on 443", "desc", Severity::Low)
            .with_ip(HOST_A)
            .with_port(443);
        let paths_ab = generate_attack_paths(&[exp.clone(), title_b.clone(), title_a.clone()]);
        let paths_ba = generate_attack_paths(&[exp.clone(), title_a.clone(), title_b]);
        assert_eq!(
            paths_ab[0].finding_ids, paths_ba[0].finding_ids,
            "the pick must not depend on input order"
        );
        assert_eq!(paths_ab[0].finding_ids, vec![exp.id, title_a.id]);
    }
}
