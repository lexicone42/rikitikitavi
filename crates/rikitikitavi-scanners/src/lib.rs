/// Build a `Vec<String>` of reference URLs from string literals.
macro_rules! refs {
    ($($url:expr),+ $(,)?) => {
        vec![$($url.to_owned()),+]
    };
}

pub mod remediation;
pub mod traits;

pub mod actuation;
pub mod arp;
pub mod cast;
pub mod credentials;
pub mod database;
pub mod ddwrt_upnp;
pub mod default_creds_db;
pub mod device;
pub mod dhcp;
pub mod dns;
pub mod eol_db;
pub mod exposure;
pub mod ha_discovery_db;
pub mod hostname_db;
pub mod http_audit;
pub mod http_util;
pub mod hue;
pub mod isolation;
pub mod kasa;
pub mod knx;
pub mod lan_client_exposure;
pub mod mdns;
pub mod media_server;
pub mod mgmt_plane;
pub mod modbus;
pub mod mqtt;
pub mod neighbor;
pub mod network;
pub mod nuclei_db;
pub mod nuclei_detect;
pub mod oui_db;
pub mod papercut;
#[cfg(feature = "monitor")]
pub mod passive_wifi;
pub mod ports;
pub mod print3d;
pub mod printers;
pub mod recog;
pub mod recog_db;
pub mod router;
pub mod rtsp;
pub mod sadp;
pub mod services;
pub mod smb;
pub mod snmp;
pub mod spotify_zc;
pub mod ssl;
pub mod tr069;
pub mod tuya;
pub mod upnp_igd;
pub mod wifi;
mod xml;

pub use traits::{Scanner, ScannerRegistry};
