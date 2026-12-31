# Fuzz targets

libFuzzer harnesses for the parsers that consume network-sourced bytes. Requires nightly and
`cargo install cargo-fuzz`. The repo pins stable in rust-toolchain.toml, so pass `+nightly`.

```sh
cargo +nightly fuzz list
cargo +nightly fuzz run dns_packet -- -max_total_time=60
cargo +nightly fuzz build            # compile every target without running
```

Seed corpora are committed under `fuzz/corpus/<target>/` (minimised, about
46 MB in all). A run adds new inputs there; before committing them, minimise
with `cargo +nightly fuzz cmin <target>`.

`fuzz/coverage.sh` reports which parser and classifier functions the corpora reach
(63% of their lines as of 2026-11-17) and lists the ones never entered.

Soak record (2026-12-31): `smart_home` 2,437,294 runs and `line_protocols`
1,193,377 runs, 60 s each, no failures — the targets covering the actuation
parsers (Kasa sysinfo, Hue gate, Denon power/volume).

Soak record (2026-12-31, second): `line_protocols` 461,252 runs, 60 s, no
failures after one fix — the IPP fuzz input `M6666656570…` overflowed the
`extract_model_number` accumulator; it now saturates.

Crashes land in `fuzz/artifacts/<target>/`; reproduce with `cargo +nightly fuzz run <target> <artifact>`.

## Targets

| Target | Input |
|---|---|
| `dns_packet` | mDNS / DNS wire format |
| `wifi_frame` | radiotap and 802.11 management frames |
| `ssh_kex`, `service_banners` | SSH KEXINIT, SMTP, FTP and HTTP `Server` banners |
| `http_headers` | CSP, `Set-Cookie`, default-page and directory-listing bodies |
| `ssdp_upnp` | SSDP responses and UPnP device XML |
| `x509_der` | certificates |
| `snmp_ber` | SNMP BER TLVs |
| `smb_nbns` | SMB negotiate replies, NetBIOS node status |
| `databases` | Redis RESP, MySQL greeting, MongoDB reply, MQTT CONNACK |
| `line_protocols` | RTSP, FTP, telnet, PJL, IPP printer attributes, UPnP IGD, AirPlay TXT, admin-page classification |
| `smart_home`, `ot_protocols`, `web_apps` | Cast, Kasa, Tuya, Spotify; Modbus, KNX, SADP; Hue, Plex, Jellyfin, PaperCut, 3D printers |
| `recog`, `tables`, `identifiers` | fingerprint matching, embedded tables, MAC/fingerprint/SPF/DMARC text |
| `exports` | property test: device text cannot break out of HTML, Markdown, Prometheus or JSON output |

Private parsers are reached through a `fuzz` module in their file, compiled only with the
scanners crate's `fuzzing` feature.

Not fuzzed: reverse-DNS replies (parsed by hickory), UniFi controller JSON and local files
(config, accept file, rules, saved scans), which go through serde.
