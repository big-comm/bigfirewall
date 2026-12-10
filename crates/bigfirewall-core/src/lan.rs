//! The local network: the networks of this computer's Ethernet and Wi-Fi links,
//! read from `ip -json -details address`. A bridge, bond or VLAN over them counts;
//! tunnels and the interfaces of containers, VMs and Tailscale
//! ([`crate::config::DEFAULT_TRUSTED_INTERFACES`]) do not.

use std::net::IpAddr;

use serde::Deserialize;

use crate::config::{Family, Interface, Network, default_trusted_interfaces};

/// Link-local IPv6 is always local: neighbor discovery and DHCPv6 use it.
const IPV6_LINK_LOCAL: &str = "fe80::/10";
/// Link kinds that can carry the local network; a plain NIC has none.
const LAN_KINDS: [&str; 5] = ["bridge", "bond", "vlan", "macvlan", "team"];

/// Networks that make up the local network, each list sorted and free of duplicates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lan {
    /// IPv4 networks.
    pub v4: Vec<Network>,
    /// IPv6 networks, link-local included.
    pub v6: Vec<Network>,
}

#[derive(Deserialize)]
struct Link {
    #[serde(default)]
    ifname: String,
    #[serde(default)]
    link_type: String,
    linkinfo: Option<LinkInfo>,
    #[serde(default)]
    addr_info: Vec<Address>,
}

#[derive(Deserialize)]
struct LinkInfo {
    info_kind: Option<String>,
}

#[derive(Deserialize)]
struct Address {
    local: IpAddr,
    prefixlen: u8,
    #[serde(default)]
    scope: String,
}

impl Lan {
    /// Only IPv6 link-local, which every IPv6 link has.
    ///
    /// # Panics
    /// Never: the constant is checked by a test.
    #[must_use]
    pub fn link_local_only() -> Self {
        Self {
            v4: Vec::new(),
            v6: vec![Network::parse(IPV6_LINK_LOCAL).expect("constant network parses")],
        }
    }

    /// Builds the local network from the JSON `ip -json -details address` prints.
    ///
    /// # Errors
    /// The parser's message when the text is not that JSON.
    pub fn from_ip_json(json: &str) -> Result<Self, String> {
        let links: Vec<Link> = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let trusted: Vec<Interface> = default_trusted_interfaces();
        let mut lan = Self::link_local_only();
        for link in links {
            let kind = link.linkinfo.and_then(|info| info.info_kind);
            let lan_kind = kind.as_deref().is_none_or(|kind| LAN_KINDS.contains(&kind));
            let trusted_name = trusted.iter().any(|t| t.matches(&link.ifname));
            if link.link_type != "ether" || !lan_kind || trusted_name {
                continue;
            }
            for address in link.addr_info {
                if address.scope != "global" {
                    continue;
                }
                let network = Network::containing(address.local, address.prefixlen);
                match network.family() {
                    Family::V4 => lan.v4.push(network),
                    Family::V6 => lan.v6.push(network),
                }
            }
        }
        lan.v4.sort();
        lan.v4.dedup();
        lan.v6.sort();
        lan.v6.dedup();
        Ok(lan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape `ip -json -details address` prints (iproute2 6.x), with a Wi-Fi
    /// link, loopback, a home bridge, a VLAN, a Docker bridge, a libvirt bridge,
    /// a veth and a Tailscale tunnel.
    const SAMPLE: &str = r#"[
      {"ifname":"lo","link_type":"loopback","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
      {"ifname":"wlp2s0","link_type":"ether","addr_info":[
        {"family":"inet","local":"192.168.68.124","prefixlen":24,"scope":"global"},
        {"family":"inet6","local":"2001:db8:1:2::10","prefixlen":64,"scope":"global"},
        {"family":"inet6","local":"fe80::46fa:9ce4:2db0:fe6a","prefixlen":64,"scope":"link"}]},
      {"ifname":"enp3s0","link_type":"ether","linkinfo":{},"addr_info":[{"family":"inet","local":"10.1.2.3","prefixlen":16,"scope":"global"}]},
      {"ifname":"br0","link_type":"ether","linkinfo":{"info_kind":"bridge"},"addr_info":[{"family":"inet","local":"192.168.1.5","prefixlen":24,"scope":"global"}]},
      {"ifname":"enp3s0.20","link_type":"ether","linkinfo":{"info_kind":"vlan"},"addr_info":[{"family":"inet","local":"10.20.0.2","prefixlen":24,"scope":"global"}]},
      {"ifname":"virbr0","link_type":"ether","linkinfo":{"info_kind":"bridge"},"addr_info":[{"family":"inet","local":"192.168.122.1","prefixlen":24,"scope":"global"}]},
      {"ifname":"veth1","link_type":"ether","linkinfo":{"info_kind":"veth"},"addr_info":[{"family":"inet","local":"10.99.0.1","prefixlen":24,"scope":"global"}]},
      {"ifname":"docker0","link_type":"ether","linkinfo":{"info_kind":"bridge"},"addr_info":[{"family":"inet","local":"172.17.0.1","prefixlen":16,"scope":"global"}]},
      {"ifname":"tailscale0","link_type":"none","linkinfo":{"info_kind":"tun"},"addr_info":[{"family":"inet","local":"100.64.0.38","prefixlen":32,"scope":"global"}]}
    ]"#;

    #[test]
    fn lan_links_only() {
        let lan = Lan::from_ip_json(SAMPLE).expect("sample parses");
        let v4: Vec<String> = lan.v4.iter().map(ToString::to_string).collect();
        let v6: Vec<String> = lan.v6.iter().map(ToString::to_string).collect();
        assert_eq!(
            v4,
            [
                "10.1.0.0/16",
                "10.20.0.0/24",
                "192.168.1.0/24",
                "192.168.68.0/24"
            ]
        );
        assert_eq!(v6, ["2001:db8:1:2::/64", "fe80::/10"]);
    }

    #[test]
    fn malformed_output_refused() {
        for bad in [
            "",
            "{}",
            "[{\"addr_info\":[{\"local\":\"x\",\"prefixlen\":8}]}]",
        ] {
            assert!(Lan::from_ip_json(bad).is_err(), "{bad:?} accepted");
        }
    }
}
