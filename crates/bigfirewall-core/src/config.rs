//! The configuration a person or the window writes (`firewall.toml` and
//! `raw/*.nft`), and its validation into a model the compiler can trust.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{Error, tr};

/// Main configuration file, inside the configuration directory.
pub const CONFIG_FILE: &str = "firewall.toml";
/// Directory of hand-written nftables blocks, inside the configuration directory.
pub const RAW_DIR: &str = "raw";
/// The configuration `bigfirewall init` writes: desktop defaults, commented.
pub const DEFAULT_CONFIG: &str = include_str!("../default-firewall.toml");

const BUILTIN_SERVICES: &str = include_str!("../services.toml");
/// Largest `firewall.toml` accepted.
pub const MAX_CONFIG_BYTES: u64 = 1 << 20;
const MAX_RAW_BYTES: u64 = 256 << 10;
const MAX_RAW_FILES: usize = 64;
/// Linux interface names hold at most 15 bytes (`IFNAMSIZ` minus the NUL).
const MAX_INTERFACE_BYTES: usize = 15;
const MAX_NAME_BYTES: usize = 31;
const MIN_GUARD_SECONDS: u32 = 10;
const MAX_GUARD_SECONDS: u32 = 3600;
/// Interfaces of containers, virtual machines and Tailscale, trusted on input by
/// the shipped configuration and by the safe rules, and never the local network.
pub const DEFAULT_TRUSTED_INTERFACES: [&str; 5] =
    ["docker0", "br-*", "virbr*", "podman*", "tailscale0"];
/// Sets the compiler defines itself; a configuration may not reuse their names.
const RESERVED_SETS: [&str; 2] = ["lan_v4", "lan_v6"];

/// The text of a configuration as read from disk, kept so a generation stores
/// exactly what was validated.
#[derive(Clone, Debug)]
pub struct Source {
    /// Contents of `firewall.toml`.
    pub config: String,
    /// Raw blocks as (file name, contents), sorted by file name.
    pub raw: Vec<(String, String)>,
}

impl Source {
    /// Reads `firewall.toml` and `raw/*.nft` from `dir`.
    ///
    /// # Errors
    /// [`Error::Config`] when `firewall.toml` is missing, a file exceeds its size
    /// cap, is not UTF-8, a raw file name is not `[A-Za-z0-9._-]+.nft`, or there
    /// are more than 64 raw files; [`Error::Io`] when reading fails.
    pub fn read(dir: &Path) -> Result<Self, Error> {
        let config = read_capped(&dir.join(CONFIG_FILE), MAX_CONFIG_BYTES)?;
        Ok(Self {
            config,
            raw: Self::read_raw(dir)?,
        })
    }

    /// `config` as the text of `firewall.toml`, with the raw blocks in `dir`:
    /// a configuration edited elsewhere (the window) before it is written.
    ///
    /// # Errors
    /// [`Error::Config`] when `config` exceeds the size cap or is not UTF-8, or a raw block is
    /// refused as [`Source::read`] refuses it.
    pub fn with_config(dir: &Path, config: Vec<u8>) -> Result<Self, Error> {
        if u64::try_from(config.len()).map_or(true, |len| len > MAX_CONFIG_BYTES) {
            return Err(config_error(
                &dir.join(CONFIG_FILE),
                &crate::tr!("larger than {count} bytes", count = MAX_CONFIG_BYTES),
            ));
        }
        let config = String::from_utf8(config)
            .map_err(|_| config_error(&dir.join(CONFIG_FILE), &crate::tr!("not UTF-8 text")))?;
        Ok(Self {
            config,
            raw: Self::read_raw(dir)?,
        })
    }

    fn read_raw(dir: &Path) -> Result<Vec<(String, String)>, Error> {
        let raw_dir = dir.join(RAW_DIR);
        let mut raw = Vec::new();
        let entries = match fs::read_dir(&raw_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(raw);
            }
            Err(error) => {
                return Err(Error::io(
                    crate::tr!("reading {path}", path = raw_dir.display()),
                    error,
                ));
            }
        };
        for entry in entries {
            let entry = entry.map_err(|e| {
                Error::io(crate::tr!("reading {path}", path = raw_dir.display()), e)
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(config_error(
                    &entry.path(),
                    &crate::tr!("file name is not UTF-8"),
                ));
            };
            if !name.ends_with(".nft") {
                continue;
            }
            if !valid_raw_file_name(name) {
                return Err(config_error(
                    &entry.path(),
                    &crate::tr!("raw file names use only letters, digits, '.', '_' and '-'"),
                ));
            }
            if raw.len() >= MAX_RAW_FILES {
                return Err(config_error(
                    &raw_dir,
                    &crate::tr!("more than {count} raw files", count = MAX_RAW_FILES),
                ));
            }
            raw.push((name.to_owned(), read_capped(&entry.path(), MAX_RAW_BYTES)?));
        }
        raw.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(raw)
    }

    /// Parses and validates the source; `dir` only names files in messages.
    ///
    /// # Errors
    /// [`Error::Config`] naming the file and the rule, set or key that is wrong.
    pub fn parse(&self, dir: &Path) -> Result<Config, Error> {
        let config_path = dir.join(CONFIG_FILE);
        let mut config = parse_text(&self.config).map_err(|m| config_error(&config_path, &m))?;
        for (name, text) in &self.raw {
            let path = dir.join(RAW_DIR).join(name);
            let block = RawBlock::parse(name, text).map_err(|m| config_error(&path, &m))?;
            config.raw.push(block);
        }
        Ok(config)
    }
}

fn read_capped(path: &Path, cap: u64) -> Result<String, Error> {
    let file = fs::File::open(path)
        .map_err(|e| Error::io(crate::tr!("opening {path}", path = path.display()), e))?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| Error::io(crate::tr!("reading {path}", path = path.display()), e))?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > cap) {
        return Err(config_error(
            path,
            &crate::tr!("larger than {count} bytes", count = cap),
        ));
    }
    String::from_utf8(bytes).map_err(|_| config_error(path, &crate::tr!("not UTF-8 text")))
}

fn config_error(path: &Path, message: &str) -> Error {
    Error::Config {
        path: path.to_path_buf(),
        message: message.to_owned(),
    }
}

fn valid_raw_file_name(name: &str) -> bool {
    !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A validated firewall: every value is in the form nftables expects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// What each chain does with connections no rule decides.
    pub policy: Policy,
    /// Seconds a change waits for confirmation before the previous rules return.
    pub guard_timeout: u32,
    /// Interfaces whose incoming traffic is trusted (containers, VMs, VPNs).
    pub trusted_interfaces: Vec<Interface>,
    /// Named address lists.
    pub sets: Vec<AddressSet>,
    /// Rules in the order they are checked.
    pub rules: Vec<Rule>,
    /// Hand-written nftables blocks, in file name order.
    pub raw: Vec<RawBlock>,
}

/// The verdict of a policy or a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Let the connection through.
    Accept,
    /// Discard it without an answer.
    Drop,
    /// Refuse it with an answer, so the other side fails at once.
    Reject,
}

/// The policy of each chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Connections arriving at this computer.
    pub input: Verdict,
    /// Connections routed through this computer (containers, VMs, sharing).
    pub forward: Verdict,
    /// Connections this computer opens.
    pub output: Verdict,
}

impl Default for Policy {
    /// Desktop defaults: incoming connections are dropped; routed traffic is
    /// accepted because a drop there also stops Docker's and libvirt's.
    fn default() -> Self {
        Self {
            input: Verdict::Drop,
            forward: Verdict::Accept,
            output: Verdict::Accept,
        }
    }
}

/// The chain a rule belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Connections arriving at this computer.
    #[default]
    Input,
    /// Connections routed through this computer.
    Forward,
    /// Connections this computer opens.
    Output,
}

/// A rule after validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Unique id, carried into nftables as `comment "bf:<id>"`.
    pub id: String,
    /// The chain it belongs to.
    pub direction: Direction,
    /// What it does with matching connections.
    pub action: Verdict,
    /// Destination ports, resolved from the service and `ports`; empty matches every port.
    pub ports: Vec<PortRange>,
    /// Where the connection comes from (source address).
    pub from: Peer,
    /// Where the connection goes (destination address).
    pub to: Peer,
    /// The interface the connection uses: incoming for input and forward, outgoing for output.
    pub interface: Option<Interface>,
}

/// One side of a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Peer {
    /// Any address.
    Any,
    /// The networks this computer is attached to, kept current at run time.
    Lan,
    /// The listed networks, IPv4 and IPv6 mixed.
    Networks(Vec<Network>),
    /// A named set of one family.
    Set {
        /// The set's name.
        name: String,
        /// The set's address family.
        family: Family,
    },
}

impl Peer {
    /// The address families this peer can match.
    #[must_use]
    pub fn families(&self) -> Families {
        match self {
            Self::Any | Self::Lan => Families::BOTH,
            Self::Networks(networks) => Families {
                v4: networks.iter().any(|n| n.family() == Family::V4),
                v6: networks.iter().any(|n| n.family() == Family::V6),
            },
            Self::Set { family, .. } => Families::only(*family),
        }
    }
}

/// An IP address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub enum Family {
    /// IPv4.
    #[serde(rename = "ipv4")]
    V4,
    /// IPv6.
    #[serde(rename = "ipv6")]
    V6,
}

/// Which address families something applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Families {
    /// IPv4 applies.
    pub v4: bool,
    /// IPv6 applies.
    pub v6: bool,
}

impl Families {
    /// Both families.
    pub const BOTH: Self = Self { v4: true, v6: true };

    /// Only `family`.
    #[must_use]
    pub fn only(family: Family) -> Self {
        Self {
            v4: family == Family::V4,
            v6: family == Family::V6,
        }
    }

    /// The families both apply to.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self {
            v4: self.v4 && other.v4,
            v6: self.v6 && other.v6,
        }
    }
}

/// An IP network with no host bits set; a host is a network of full length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    /// Parses `address` or `address/prefix`.
    ///
    /// # Errors
    /// A message when the text is not an address, the prefix is out of range,
    /// or host bits are set (it names the network that was probably meant).
    pub fn parse(text: &str) -> Result<Self, String> {
        let (address_text, prefix_text) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address_text
            .parse()
            .map_err(|_| crate::tr!("“{text}” is not an IP address or network", text = text))?;
        let full = full_prefix(address);
        let prefix = match prefix_text {
            None => full,
            Some(prefix_text) => prefix_text
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= full)
                .ok_or_else(|| {
                    crate::tr!(
                        "“{text}” has a prefix outside 0 to {full}",
                        text = text,
                        full = full
                    )
                })?,
        };
        let network = Self::containing(address, prefix);
        if network.address != address {
            return Err(crate::tr!(
                "“{text}” has host bits set; did you mean {network}?",
                text = text,
                network = network
            ));
        }
        Ok(network)
    }

    /// The network of `prefix` bits that contains `address`; a prefix above the
    /// family's length is treated as the full length.
    #[must_use]
    pub fn containing(address: IpAddr, prefix: u8) -> Self {
        let prefix = prefix.min(full_prefix(address));
        let address = match address {
            IpAddr::V4(v4) => {
                let shift = 32_u32.saturating_sub(u32::from(prefix));
                let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
                IpAddr::V4((u32::from(v4) & mask).into())
            }
            IpAddr::V6(v6) => {
                let shift = 128_u32.saturating_sub(u32::from(prefix));
                let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
                IpAddr::V6((u128::from(v6) & mask).into())
            }
        };
        Self { address, prefix }
    }

    /// The network's family.
    #[must_use]
    pub fn family(&self) -> Family {
        match self.address {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }
}

fn full_prefix(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.prefix == full_prefix(self.address) {
            write!(f, "{}", self.address)
        } else {
            write!(f, "{}/{}", self.address, self.prefix)
        }
    }
}

/// A transport protocol a port belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// A port or an inclusive range of ports of one protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRange {
    /// The protocol.
    pub protocol: Protocol,
    /// First port.
    pub first: u16,
    /// Last port, equal to `first` for a single port.
    pub last: u16,
}

impl PortRange {
    /// Parses `22/tcp` or `1714-1764/udp`.
    ///
    /// # Errors
    /// A message when the protocol is not tcp or udp, a port is not 1 to
    /// 65535, or the range runs backwards.
    pub fn parse(text: &str) -> Result<Self, String> {
        let wrong = || {
            crate::tr!(
                "“{text}” is not a port like 22/tcp or 1714-1764/udp",
                text = text
            )
        };
        let (ports, protocol) = text.split_once('/').ok_or_else(wrong)?;
        let protocol = match protocol {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return Err(wrong()),
        };
        let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(wrong);
        let (first, last) = match ports.split_once('-') {
            Some((first, last)) => (port(first)?, port(last)?),
            None => {
                let single = port(ports)?;
                (single, single)
            }
        };
        if first > last {
            return Err(crate::tr!("“{text}” runs backwards", text = text));
        }
        Ok(Self {
            protocol,
            first,
            last,
        })
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

/// An interface name, optionally ending in `*` to match every name with that start.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interface(String);

impl Interface {
    /// Parses an interface name or a `prefix*` pattern.
    ///
    /// # Errors
    /// A message when the name is empty, longer than 15 bytes, or uses
    /// characters other than letters, digits, '.', '_' and '-'.
    pub fn parse(text: &str) -> Result<Self, String> {
        let stem = text.strip_suffix('*').unwrap_or(text);
        let valid = !stem.is_empty()
            && text.len() <= MAX_INTERFACE_BYTES
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(crate::tr!(
                "“{text}” is not an interface name: up to 15 letters, digits, '.', '_' or '-', optionally ending in '*'",
                text = text
            ))
        }
    }

    /// The name as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `name` is this interface, or starts with this pattern's stem.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        match self.0.strip_suffix('*') {
            Some(stem) => name.starts_with(stem),
            None => name == self.0,
        }
    }
}

/// A named list of addresses of one family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressSet {
    /// Name, used as `@name` in rules and nftables.
    pub name: String,
    /// The family of every element.
    pub family: Family,
    /// Seconds an element added at run time stays; none keeps it until removed.
    pub timeout: Option<u32>,
    /// Elements loaded with the rules; a set with a timeout has none.
    pub elements: Vec<Network>,
}

/// Where a raw block goes in the generated table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Anchor {
    /// Inside the table, before the chains (sets, maps, own chains).
    Table,
    /// First in the input chain, after the essential rules.
    InputStart,
    /// Last in the input chain, before the policy.
    InputEnd,
    /// First in the forward chain.
    ForwardStart,
    /// Last in the forward chain.
    ForwardEnd,
    /// First in the output chain.
    OutputStart,
    /// Last in the output chain.
    OutputEnd,
}

impl Anchor {
    const NAMES: [(&'static str, Self); 7] = [
        ("table", Self::Table),
        ("input.start", Self::InputStart),
        ("input.end", Self::InputEnd),
        ("forward.start", Self::ForwardStart),
        ("forward.end", Self::ForwardEnd),
        ("output.start", Self::OutputStart),
        ("output.end", Self::OutputEnd),
    ];
}

/// A hand-written nftables block and where it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawBlock {
    /// File name inside `raw/`.
    pub file_name: String,
    /// Where it goes.
    pub anchor: Anchor,
    /// Its text after the anchor line.
    pub text: String,
}

impl RawBlock {
    /// Parses a raw file whose first non-empty line is `# anchor: <place>`.
    ///
    /// # Errors
    /// A message when the anchor line is missing or names an unknown place, or
    /// when the braces of the block do not close inside it, which would let it
    /// reach outside the bigfirewall table.
    pub fn parse(file_name: &str, text: &str) -> Result<Self, String> {
        let mut lines = text.lines().skip_while(|line| line.trim().is_empty());
        let first = lines.next().unwrap_or_default().trim();
        let place = first
            .strip_prefix('#')
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix("anchor:"))
            .map(str::trim)
            .ok_or_else(|| crate::tr!("the first line must be “# anchor: <place>”"))?;
        let anchor = Anchor::NAMES
            .iter()
            .find(|(name, _)| *name == place)
            .map(|(_, anchor)| *anchor)
            .ok_or_else(|| {
                let names: Vec<&str> = Anchor::NAMES.iter().map(|(name, _)| *name).collect();
                crate::tr!(
                    "unknown anchor “{place}”; use one of {names}",
                    place = place,
                    names = names.join(", ")
                )
            })?;
        let body: Vec<&str> = lines.collect();
        let body = body.join("\n");
        check_braces(&body)?;
        Ok(Self {
            file_name: file_name.to_owned(),
            anchor,
            text: body,
        })
    }
}

/// Refuses text whose braces close more than they open at any point, or stay
/// open at the end; strings and comments are skipped.
fn check_braces(text: &str) -> Result<(), String> {
    let mut depth: usize = 0;
    for line in text.lines() {
        let mut in_string = false;
        for c in line.chars() {
            match c {
                '"' => in_string = !in_string,
                '#' if !in_string => break,
                '{' if !in_string => depth = depth.saturating_add(1),
                '}' if !in_string => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or_else(|| crate::tr!("a '}' closes a brace the block did not open"))?;
                }
                _ => {}
            }
        }
    }
    if depth == 0 {
        Ok(())
    } else {
        Err(crate::tr!("a '{' is never closed"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default)]
    trusted_interfaces: Vec<String>,
    #[serde(default)]
    policy: Policy,
    #[serde(default)]
    guard: GuardFile,
    #[serde(default)]
    service: BTreeMap<String, ServiceFile>,
    #[serde(default)]
    set: Vec<SetFile>,
    #[serde(default)]
    rule: Vec<RuleFile>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GuardFile {
    timeout: u32,
}

impl Default for GuardFile {
    fn default() -> Self {
        Self { timeout: 60 }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceFile {
    /// What a person calls it; the window shows it. Built-in services take
    /// theirs from [`builtin_service_title`], in the person's language.
    #[serde(default, rename = "title")]
    _title: Option<String>,
    ports: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetFile {
    name: String,
    family: Family,
    timeout: Option<String>,
    #[serde(default)]
    elements: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    id: String,
    #[serde(default)]
    direction: Direction,
    action: Verdict,
    service: Option<String>,
    #[serde(default)]
    ports: Vec<String>,
    from: Option<PeerFile>,
    to: Option<PeerFile>,
    interface: Option<String>,
    #[serde(default = "enabled_by_default")]
    enabled: bool,
    #[serde(rename = "description")]
    _description: Option<String>,
}

fn enabled_by_default() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PeerFile {
    Word(String),
    List(Vec<String>),
}

#[derive(Deserialize)]
struct Catalog {
    service: BTreeMap<String, ServiceFile>,
}

/// The built-in service catalog: service name to its ports.
///
/// # Panics
/// Never at run time: the catalog is compiled in, and a test parses it.
#[must_use]
pub fn builtin_services() -> BTreeMap<String, Vec<PortRange>> {
    let catalog: Catalog = toml::from_str(BUILTIN_SERVICES).expect("the built-in catalog parses");
    catalog
        .service
        .into_iter()
        .map(|(name, service)| {
            let ports = service
                .ports
                .iter()
                .map(|p| PortRange::parse(p).expect("the built-in catalog's ports parse"))
                .collect();
            (name, ports)
        })
        .collect()
}

/// Validates the text of `firewall.toml` alone, without raw blocks.
///
/// # Errors
/// A message naming the rule, set or key that is wrong.
pub fn parse_text(text: &str) -> Result<Config, String> {
    let file: ConfigFile = toml::from_str(text).map_err(|e| e.to_string())?;
    if !(MIN_GUARD_SECONDS..=MAX_GUARD_SECONDS).contains(&file.guard.timeout) {
        return Err(crate::tr!(
            "guard.timeout must be between {min} and {max} seconds",
            min = MIN_GUARD_SECONDS,
            max = MAX_GUARD_SECONDS
        ));
    }
    let trusted_interfaces = file
        .trusted_interfaces
        .iter()
        .map(|name| Interface::parse(name).map_err(|m| format!("trusted_interfaces: {m}")))
        .collect::<Result<Vec<_>, _>>()?;

    let mut services = builtin_services();
    for (name, service) in &file.service {
        check_name(name)
            .map_err(|m| crate::tr!("service “{name}”: {message}", name = name, message = m))?;
        let ports = parse_ports(&service.ports)
            .map_err(|m| crate::tr!("service “{name}”: {message}", name = name, message = m))?;
        services.insert(name.clone(), ports);
    }

    let mut sets = Vec::new();
    for set in &file.set {
        let parsed = parse_set(set)
            .map_err(|m| crate::tr!("set “{name}”: {message}", name = set.name, message = m))?;
        if sets.iter().any(|s: &AddressSet| s.name == parsed.name) {
            return Err(crate::tr!("set “{name}” is defined twice", name = set.name));
        }
        sets.push(parsed);
    }

    let mut rules = Vec::new();
    let mut ids = BTreeSet::new();
    for rule in &file.rule {
        if !ids.insert(rule.id.as_str()) {
            return Err(crate::tr!("rule id “{id}” is used twice", id = rule.id));
        }
        if let Some(parsed) = parse_rule(rule, &services, &sets)
            .map_err(|m| crate::tr!("rule “{id}”: {message}", id = rule.id, message = m))?
        {
            rules.push(parsed);
        }
    }

    Ok(Config {
        policy: file.policy,
        guard_timeout: file.guard.timeout,
        trusted_interfaces,
        sets,
        rules,
        raw: Vec::new(),
    })
}

fn check_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let valid = name.len() <= MAX_NAME_BYTES
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(crate::tr!(
            "the name “{name}” must be up to 31 lowercase letters, digits and '-', starting with a letter or digit",
            name = name
        ))
    }
}

fn check_set_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let valid = name.len() <= MAX_NAME_BYTES
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(crate::tr!(
            "set names are up to 31 lowercase letters, digits and '_', starting with a letter"
        ));
    }
    if RESERVED_SETS.contains(&name) {
        return Err(crate::tr!("this name is reserved for the local network"));
    }
    Ok(())
}

fn parse_ports(ports: &[String]) -> Result<Vec<PortRange>, String> {
    let mut parsed = ports
        .iter()
        .map(|p| PortRange::parse(p))
        .collect::<Result<Vec<_>, _>>()?;
    parsed.sort();
    parsed.dedup();
    Ok(parsed)
}

fn parse_duration(text: &str) -> Result<u32, String> {
    let wrong = || {
        crate::tr!(
            "“{text}” is not a duration like 90s, 10m, 1h or 1d",
            text = text
        )
    };
    let (number, unit) = text
        .split_at_checked(text.len().saturating_sub(1))
        .ok_or_else(wrong)?;
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(wrong()),
    };
    number
        .parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .filter(|seconds| *seconds > 0)
        .ok_or_else(wrong)
}

fn parse_set(set: &SetFile) -> Result<AddressSet, String> {
    check_set_name(&set.name)?;
    let timeout = set.timeout.as_deref().map(parse_duration).transpose()?;
    if timeout.is_some() && !set.elements.is_empty() {
        return Err(crate::tr!(
            "a set with a timeout only holds addresses added while running; its elements would expire"
        ));
    }
    let mut elements = Vec::new();
    for element in &set.elements {
        let network = Network::parse(element)?;
        if network.family() != set.family {
            return Err(crate::tr!(
                "{network} is not of the set's family",
                network = network
            ));
        }
        elements.push(network);
    }
    elements.sort();
    elements.dedup();
    Ok(AddressSet {
        name: set.name.clone(),
        family: set.family,
        timeout,
        elements,
    })
}

fn parse_peer(peer: Option<&PeerFile>, sets: &[AddressSet]) -> Result<Peer, String> {
    match peer {
        None => Ok(Peer::Any),
        Some(PeerFile::Word(word)) if word == "any" => Ok(Peer::Any),
        Some(PeerFile::Word(word)) if word == "lan" => Ok(Peer::Lan),
        Some(PeerFile::Word(word)) => {
            if let Some(name) = word.strip_prefix('@') {
                let set = sets
                    .iter()
                    .find(|s| s.name == name)
                    .ok_or_else(|| crate::tr!("there is no set “{name}”", name = name))?;
                Ok(Peer::Set {
                    name: set.name.clone(),
                    family: set.family,
                })
            } else {
                Ok(Peer::Networks(vec![Network::parse(word)?]))
            }
        }
        Some(PeerFile::List(list)) => {
            if list.is_empty() {
                return Err(crate::tr!(
                    "an empty address list matches nothing; leave the key out to match any address"
                ));
            }
            let mut networks = list
                .iter()
                .map(|n| Network::parse(n))
                .collect::<Result<Vec<_>, _>>()?;
            networks.sort();
            networks.dedup();
            Ok(Peer::Networks(networks))
        }
    }
}

/// Validates a rule; a disabled rule is checked too and then left out.
fn parse_rule(
    rule: &RuleFile,
    services: &BTreeMap<String, Vec<PortRange>>,
    sets: &[AddressSet],
) -> Result<Option<Rule>, String> {
    check_name(&rule.id)?;
    let mut ports = match &rule.service {
        Some(name) => services
            .get(name)
            .cloned()
            .ok_or_else(|| crate::tr!("there is no service “{name}”", name = name))?,
        None => Vec::new(),
    };
    ports.extend(parse_ports(&rule.ports)?);
    ports.sort();
    ports.dedup();
    let from = parse_peer(rule.from.as_ref(), sets).map_err(|m| format!("from: {m}"))?;
    let to = parse_peer(rule.to.as_ref(), sets).map_err(|m| format!("to: {m}"))?;
    match rule.direction {
        Direction::Input if to != Peer::Any => {
            return Err(crate::tr!(
                "an input rule has no “to”: the destination is this computer"
            ));
        }
        Direction::Output if from != Peer::Any => {
            return Err(crate::tr!(
                "an output rule has no “from”: the source is this computer"
            ));
        }
        Direction::Input | Direction::Forward | Direction::Output => {}
    }
    let families = from.families().and(to.families());
    if !families.v4 && !families.v6 {
        return Err(crate::tr!(
            "“from” and “to” share no address family, so the rule matches nothing"
        ));
    }
    let interface = rule
        .interface
        .as_deref()
        .map(Interface::parse)
        .transpose()
        .map_err(|m| format!("interface: {m}"))?;
    if !rule.enabled {
        return Ok(None);
    }
    Ok(Some(Rule {
        id: rule.id.clone(),
        direction: rule.direction,
        action: rule.action,
        ports,
        from,
        to,
        interface,
    }))
}

/// The configuration used when nothing else can be loaded: incoming
/// connections dropped except answers, ping, IPv6 essentials, containers and
/// virtual machines, and SSH from private networks and Tailscale
/// (100.64.0.0/10), so a remote administrator keeps a way in.
///
/// # Panics
/// Never at run time: the names and addresses are constants checked by a test.
#[must_use]
pub fn safe_config() -> Config {
    let private = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        "fe80::/10",
    ]
    .map(|n| Network::parse(n).expect("constant networks parse"));
    Config {
        policy: Policy::default(),
        guard_timeout: 60,
        trusted_interfaces: default_trusted_interfaces(),
        sets: Vec::new(),
        rules: vec![Rule {
            id: "safe-ssh".to_owned(),
            direction: Direction::Input,
            action: Verdict::Accept,
            ports: vec![PortRange {
                protocol: Protocol::Tcp,
                first: 22,
                last: 22,
            }],
            from: Peer::Networks(private.to_vec()),
            to: Peer::Any,
            interface: None,
        }],
        raw: Vec::new(),
    }
}

/// [`DEFAULT_TRUSTED_INTERFACES`], parsed.
///
/// # Panics
/// Never at run time: the names are constants checked by a test.
#[must_use]
pub fn default_trusted_interfaces() -> Vec<Interface> {
    DEFAULT_TRUSTED_INTERFACES
        .iter()
        .map(|name| Interface::parse(name).expect("constant interface names parse"))
        .collect()
}

/// The title of a built-in service, in the person's language.
#[must_use]
pub fn builtin_service_title(name: &str) -> Option<String> {
    let title = match name {
        "ssh" => tr!("Remote access (SSH)"),
        "http" => tr!("Web server (HTTP)"),
        "https" => tr!("Secure web server (HTTPS)"),
        "samba" => tr!("File sharing (Samba)"),
        "kdeconnect" => tr!("KDE Connect and GSConnect"),
        "mdns" => tr!("Printer and device discovery (mDNS)"),
        "ipp" => tr!("Printer sharing (IPP)"),
        "syncthing" => tr!("Syncthing"),
        "steam-lan" => tr!("Steam games on the local network"),
        "minecraft" => tr!("Minecraft server"),
        "vnc" => tr!("Remote desktop (VNC)"),
        "rdp" => tr!("Remote desktop (RDP)"),
        "jellyfin" => tr!("Jellyfin media server"),
        "transmission" => tr!("BitTorrent (Transmission)"),
        _ => return None,
    };
    Some(title)
}

/// Path of the configuration file inside `dir`.
#[must_use]
pub fn config_path(dir: &Path) -> PathBuf {
    dir.join(CONFIG_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, String> {
        parse_text(text)
    }

    #[test]
    fn builtin_catalog_parses() {
        let services = builtin_services();
        assert!(services.contains_key("ssh"));
        assert!(services.values().all(|ports| !ports.is_empty()));
        for name in services.keys() {
            assert!(builtin_service_title(name).is_some(), "{name} has no title");
        }
    }

    #[test]
    fn default_config_parses() {
        let config = parse(DEFAULT_CONFIG).expect("the shipped default parses");
        assert_eq!(config.policy, Policy::default());
        assert_eq!(config.trusted_interfaces, default_trusted_interfaces());
    }

    #[test]
    fn network_parse_table() {
        let cases = [
            ("192.168.1.5", Ok("192.168.1.5")),
            ("192.168.1.0/24", Ok("192.168.1.0/24")),
            ("0.0.0.0/0", Ok("0.0.0.0/0")),
            ("fd00::/8", Ok("fd00::/8")),
            ("2001:db8::1/128", Ok("2001:db8::1")),
            ("192.168.1.5/24", Err("did you mean 192.168.1.0/24")),
            ("10.0.0.0/33", Err("prefix")),
            ("fe80::/129", Err("prefix")),
            ("example.com", Err("not an IP")),
            ("1.2.3.4 }", Err("not an IP")),
            ("", Err("not an IP")),
        ];
        for (input, expected) in cases {
            match (Network::parse(input), expected) {
                (Ok(network), Ok(text)) => assert_eq!(network.to_string(), text, "{input}"),
                (Err(message), Err(fragment)) => {
                    assert!(message.contains(fragment), "{input}: {message}")
                }
                (got, want) => panic!("{input}: got {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn port_parse_table() {
        let ok = [
            ("22/tcp", 22, 22),
            ("1714-1764/udp", 1714, 1764),
            ("65535/tcp", 65535, 65535),
        ];
        for (input, first, last) in ok {
            let port = PortRange::parse(input).expect(input);
            assert_eq!((port.first, port.last), (first, last), "{input}");
        }
        for bad in [
            "22",
            "0/tcp",
            "65536/tcp",
            "22/sctp",
            "30-20/tcp",
            "22/tcp;",
            "-1/udp",
            "a/tcp",
        ] {
            assert!(PortRange::parse(bad).is_err(), "{bad} should be refused");
        }
    }

    /// Guards: security refusal: values that would inject nftables syntax.
    #[test]
    fn injection_attempts_refused() {
        let cases = [
            r#"[[rule]]
id = "x"
action = "accept"
interface = "eth0\" accept #""#,
            r#"[[rule]]
id = "x\" drop"
action = "accept""#,
            r#"[[set]]
name = "a } flush ruleset"
family = "ipv4""#,
            r#"[[rule]]
id = "x"
action = "accept"
from = ["1.2.3.4 } accept"]"#,
            r#"[[rule]]
id = "x"
action = "accept"
ports = ["22/tcp accept"]"#,
            r#"trusted_interfaces = ["lo\n"]"#,
        ];
        for text in cases {
            assert!(parse(text).is_err(), "accepted: {text}");
        }
    }

    #[test]
    fn rule_validation_table() {
        let refused = [
            (
                "unknown service",
                "[[rule]]\nid = \"a\"\naction = \"accept\"\nservice = \"nope\"",
            ),
            (
                "duplicate id",
                "[[rule]]\nid = \"a\"\naction = \"accept\"\n[[rule]]\nid = \"a\"\naction = \"drop\"",
            ),
            (
                "to on input",
                "[[rule]]\nid = \"a\"\naction = \"accept\"\nto = \"lan\"",
            ),
            (
                "from on output",
                "[[rule]]\nid = \"a\"\ndirection = \"output\"\naction = \"accept\"\nfrom = \"lan\"",
            ),
            (
                "no shared family",
                "[[rule]]\nid = \"a\"\ndirection = \"forward\"\naction = \"accept\"\nfrom = \"10.0.0.0/8\"\nto = \"fd00::/8\"",
            ),
            (
                "unknown set",
                "[[rule]]\nid = \"a\"\naction = \"drop\"\nfrom = \"@nope\"",
            ),
            (
                "empty list",
                "[[rule]]\nid = \"a\"\naction = \"drop\"\nfrom = []",
            ),
            (
                "typo key",
                "[[rule]]\nid = \"a\"\naction = \"accept\"\nprots = [\"22/tcp\"]",
            ),
            ("bad action", "[[rule]]\nid = \"a\"\naction = \"allow\""),
            ("guard too short", "[guard]\ntimeout = 5"),
            (
                "reserved set",
                "[[set]]\nname = \"lan_v4\"\nfamily = \"ipv4\"",
            ),
            (
                "expiring elements",
                "[[set]]\nname = \"s\"\nfamily = \"ipv4\"\ntimeout = \"1h\"\nelements = [\"10.0.0.1\"]",
            ),
            (
                "element family",
                "[[set]]\nname = \"s\"\nfamily = \"ipv6\"\nelements = [\"10.0.0.1\"]",
            ),
            (
                "disabled but invalid",
                "[[rule]]\nid = \"a\"\naction = \"accept\"\nenabled = false\nservice = \"nope\"",
            ),
        ];
        for (name, text) in refused {
            assert!(parse(text).is_err(), "{name} was accepted");
        }
        let disabled =
            parse("[[rule]]\nid = \"a\"\naction = \"accept\"\nenabled = false\nservice = \"ssh\"")
                .expect("a valid disabled rule parses");
        assert!(disabled.rules.is_empty());
    }

    #[test]
    fn duration_table() {
        for (input, seconds) in [("90s", 90), ("10m", 600), ("1h", 3600), ("2d", 172_800)] {
            assert_eq!(parse_duration(input), Ok(seconds), "{input}");
        }
        for bad in ["", "h", "0s", "1w", "-1h", "99999999d"] {
            assert!(parse_duration(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn interface_table() {
        for good in [
            "eth0",
            "wlp2s0",
            "br-*",
            "virbr*",
            "enp0s31f6.100",
            "abcdefghijklmno",
        ] {
            assert!(Interface::parse(good).is_ok(), "{good} refused");
        }
        for bad in [
            "",
            "*",
            "abcdefghijklmnop",
            "eth 0",
            "eth0\"",
            "eth/0",
            "e*th",
        ] {
            assert!(Interface::parse(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn raw_block_table() {
        let ok = RawBlock::parse(
            "a.nft",
            "\n# anchor: input.start\ntcp dport 22 limit rate over 10/minute drop\n",
        )
        .expect("a valid block parses");
        assert_eq!(ok.anchor, Anchor::InputStart);
        let refused = [
            ("no anchor", "tcp dport 22 drop"),
            ("unknown anchor", "# anchor: prerouting\ntcp dport 22 drop"),
            (
                "escapes table",
                "# anchor: table\n}\nflush ruleset\ntable inet bigfirewall {",
            ),
            ("unclosed", "# anchor: table\nchain x {"),
        ];
        for (name, text) in refused {
            assert!(RawBlock::parse("a.nft", text).is_err(), "{name} accepted");
        }
        let quoted = RawBlock::parse(
            "a.nft",
            "# anchor: input.end\nlog prefix \"}{ \" # } stray\n",
        );
        assert!(
            quoted.is_ok(),
            "braces in strings and comments count: {quoted:?}"
        );
    }
}
