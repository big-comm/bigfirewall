//! The draft: `firewall.toml` as the window edits it, before it is applied.
//!
//! Edits go through `toml_edit`, so comments, order and formatting a person
//! wrote by hand survive every change made here. The draft is compared with
//! the configuration of the running generation to list what applying changes.
//! Validation and compilation stay in `bigfirewall_core`; this file only reads
//! and writes the keys the window shows.

use std::fs;
use std::io;
use std::path::Path;

use bigfirewall_core::config::{self, CONFIG_FILE, DEFAULT_CONFIG, Direction, Source, Verdict};
use bigfirewall_core::{Error, tr};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, Value};

/// Where a rule's connections come from (or go to, for outgoing rules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// Every address.
    Any,
    /// The networks this computer is connected to.
    Lan,
    /// Addresses and networks as written.
    Addresses(Vec<String>),
    /// A named address list (`@name`).
    List(String),
}

/// A rule as the window shows and edits it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftRule {
    /// The `id` key, unique in the file.
    pub id: String,
    /// The chain the rule goes in.
    pub direction: Direction,
    /// What happens to matching connections.
    pub verdict: Verdict,
    /// A catalog or configured service name.
    pub service: Option<String>,
    /// Ports beside the service, as written (`22/tcp`).
    pub ports: Vec<String>,
    /// The remote side: `from` for input and forward rules, `to` for output.
    pub place: Place,
    /// An interface name or `prefix*` pattern.
    pub interface: Option<String>,
    /// Off keeps the rule in the file and out of the firewall.
    pub enabled: bool,
}

/// What the person can change about the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policies {
    /// Connections that reach this computer and match no rule.
    pub input: Verdict,
    /// Connections this computer starts that match no rule.
    pub output: Verdict,
}

/// The edited configuration.
#[derive(Clone)]
pub struct Draft {
    document: DocumentMut,
}

impl Draft {
    /// Reads `firewall.toml` from `config_dir`, or starts from the shipped
    /// defaults when none was written yet.
    ///
    /// # Errors
    /// When the file exists but cannot be read or is not TOML.
    pub fn load(config_dir: &Path) -> Result<Self, Error> {
        let path = config_dir.join(CONFIG_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text).map_err(|message| Error::Config { path, message }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Self::parse(DEFAULT_CONFIG).map_err(|message| Error::Config { path, message })
            }
            Err(e) => Err(Error::io(tr!("reading {path}", path = path.display()), e)),
        }
    }

    /// The draft of `text`.
    ///
    /// # Errors
    /// The parser's message when `text` is not TOML.
    pub fn parse(text: &str) -> Result<Self, String> {
        let document = text.parse::<DocumentMut>().map_err(|e| e.to_string())?;
        Ok(Self { document })
    }

    /// The file text, as it will be written.
    #[must_use]
    pub fn text(&self) -> String {
        self.document.to_string()
    }

    /// Validates the draft as the command line does, with the raw blocks of
    /// `config_dir`.
    ///
    /// # Errors
    /// [`Error::Config`] naming what is wrong.
    pub fn validate(&self, config_dir: &Path) -> Result<config::Config, Error> {
        Source::with_config(config_dir, self.text().into_bytes())?.parse(config_dir)
    }

    /// The rules in file order, the order the firewall checks them.
    #[must_use]
    pub fn rules(&self) -> Vec<DraftRule> {
        let Some(tables) = self.rule_tables() else {
            return Vec::new();
        };
        tables.iter().map(read_rule).collect()
    }

    /// The default verdicts of incoming and outgoing connections.
    #[must_use]
    pub fn policies(&self) -> Policies {
        let policy = self.document.get("policy").and_then(Item::as_table_like);
        let read = |key: &str, default: Verdict| {
            policy
                .and_then(|table| table.get(key))
                .and_then(Item::as_str)
                .and_then(verdict_from_word)
                .unwrap_or(default)
        };
        Policies {
            input: read("input", Verdict::Drop),
            output: read("output", Verdict::Accept),
        }
    }

    /// Sets the default verdict of connections in `direction`; routed
    /// connections keep theirs (accepting them is what containers need).
    pub fn set_policy(&mut self, direction: Direction, verdict: Verdict) {
        let key = match direction {
            Direction::Input => "input",
            Direction::Output => "output",
            Direction::Forward => return,
        };
        let policy = self.document["policy"].or_insert(Item::Table(Table::new()));
        policy[key] = toml_edit::value(verdict_word(verdict));
    }

    /// Appends `rule`, after the rules already there.
    pub fn add_rule(&mut self, rule: &DraftRule) {
        let tables = self.document["rule"].or_insert(Item::ArrayOfTables(ArrayOfTables::new()));
        if let Some(tables) = tables.as_array_of_tables_mut() {
            tables.push(write_rule(rule, Table::new()));
        }
    }

    /// Replaces the rule at `index` with `rule`, keeping the comments and keys of
    /// that table the window does not edit.
    pub fn replace_rule(&mut self, index: usize, rule: &DraftRule) {
        if let Some(table) = self.rule_tables_mut().and_then(|t| t.get_mut(index)) {
            let kept = std::mem::take(table);
            *table = write_rule(rule, kept);
        }
    }

    /// Turns the rule at `index` on or off.
    pub fn set_enabled(&mut self, index: usize, enabled: bool) {
        if let Some(table) = self.rule_tables_mut().and_then(|t| t.get_mut(index)) {
            if enabled {
                table.remove("enabled");
            } else {
                table["enabled"] = toml_edit::value(false);
            }
        }
    }

    /// Removes the rule at `index`.
    pub fn remove_rule(&mut self, index: usize) {
        if let Some(tables) = self.rule_tables_mut()
            && index < tables.len()
        {
            tables.remove(index);
        }
    }

    /// Moves the rule at `from` to position `to`; the first matching rule decides.
    pub fn move_rule(&mut self, from: usize, to: usize) {
        let Some(tables) = self.rule_tables_mut() else {
            return;
        };
        if from >= tables.len() || to >= tables.len() || from == to {
            return;
        }
        let mut all: Vec<Table> = tables.iter().cloned().collect();
        let moved = all.remove(from);
        all.insert(to, moved);
        tables.clear();
        for table in all {
            tables.push(table);
        }
    }

    /// An id no rule uses yet, built from `stem`.
    #[must_use]
    pub fn free_id(&self, stem: &str) -> String {
        let used: Vec<String> = self.rules().into_iter().map(|rule| rule.id).collect();
        let stem = id_stem(stem);
        if !used.contains(&stem) {
            return stem;
        }
        (2_u32..)
            .map(|n| format!("{stem}-{n}"))
            .find(|candidate| !used.contains(candidate))
            .unwrap_or(stem)
    }

    fn rule_tables(&self) -> Option<&ArrayOfTables> {
        self.document.get("rule").and_then(Item::as_array_of_tables)
    }

    fn rule_tables_mut(&mut self) -> Option<&mut ArrayOfTables> {
        self.document
            .get_mut("rule")
            .and_then(Item::as_array_of_tables_mut)
    }
}

/// Lowercase letters, digits and '-', at most 24 bytes, never empty: the shape
/// `config` accepts for ids, with room for a `-N` suffix.
fn id_stem(text: &str) -> String {
    let mut stem = String::new();
    for c in text.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            stem.push(c);
        } else if !stem.is_empty() && !stem.ends_with('-') {
            stem.push('-');
        }
        if stem.len() >= 24 {
            break;
        }
    }
    let stem = stem.trim_end_matches('-').to_owned();
    if stem.is_empty() {
        "rule".to_owned()
    } else {
        stem
    }
}

fn read_rule(table: &Table) -> DraftRule {
    let text = |key: &str| table.get(key).and_then(Item::as_str).map(str::to_owned);
    let direction = match text("direction").as_deref() {
        Some("output") => Direction::Output,
        Some("forward") => Direction::Forward,
        _ => Direction::Input,
    };
    let remote_key = if direction == Direction::Output {
        "to"
    } else {
        "from"
    };
    DraftRule {
        id: text("id").unwrap_or_default(),
        direction,
        verdict: text("action")
            .as_deref()
            .and_then(verdict_from_word)
            .unwrap_or(Verdict::Accept),
        service: text("service"),
        ports: strings(table.get("ports")),
        place: read_place(table.get(remote_key)),
        interface: text("interface"),
        enabled: table.get("enabled").and_then(Item::as_bool).unwrap_or(true),
    }
}

fn read_place(item: Option<&Item>) -> Place {
    match item {
        None => Place::Any,
        Some(item) => match item.as_str() {
            Some("any") => Place::Any,
            Some("lan") => Place::Lan,
            Some(word) => match word.strip_prefix('@') {
                Some(name) => Place::List(name.to_owned()),
                None => Place::Addresses(vec![word.to_owned()]),
            },
            None => Place::Addresses(strings(Some(item))),
        },
    }
}

fn strings(item: Option<&Item>) -> Vec<String> {
    item.and_then(Item::as_array)
        .map(|array| {
            array
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn write_rule(rule: &DraftRule, mut table: Table) -> Table {
    table["id"] = toml_edit::value(rule.id.as_str());
    match rule.direction {
        Direction::Input => {
            table.remove("direction");
        }
        Direction::Output => table["direction"] = toml_edit::value("output"),
        Direction::Forward => table["direction"] = toml_edit::value("forward"),
    }
    table["action"] = toml_edit::value(verdict_word(rule.verdict));
    match &rule.service {
        Some(service) => table["service"] = toml_edit::value(service.as_str()),
        None => {
            table.remove("service");
        }
    }
    if rule.ports.is_empty() {
        table.remove("ports");
    } else {
        table["ports"] = toml_edit::value(rule.ports.iter().collect::<Array>());
    }
    let (remote_key, other_key) = if rule.direction == Direction::Output {
        ("to", "from")
    } else {
        ("from", "to")
    };
    table.remove(other_key);
    match &rule.place {
        Place::Any => {
            table.remove(remote_key);
        }
        Place::Lan => table[remote_key] = toml_edit::value("lan"),
        Place::List(name) => table[remote_key] = toml_edit::value(format!("@{name}")),
        Place::Addresses(addresses) => {
            table[remote_key] = toml_edit::value(addresses.iter().collect::<Array>());
        }
    }
    match &rule.interface {
        Some(interface) => table["interface"] = toml_edit::value(interface.as_str()),
        None => {
            table.remove("interface");
        }
    }
    if rule.enabled {
        table.remove("enabled");
    } else {
        table["enabled"] = toml_edit::value(false);
    }
    table
}

fn verdict_from_word(word: &str) -> Option<Verdict> {
    match word {
        "accept" => Some(Verdict::Accept),
        "drop" => Some(Verdict::Drop),
        "reject" => Some(Verdict::Reject),
        _ => None,
    }
}

fn verdict_word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Accept => "accept",
        Verdict::Drop => "drop",
        Verdict::Reject => "reject",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HAND_WRITTEN: &str = r#"# My firewall, edited by hand.
trusted_interfaces = ["docker0"]

[policy]
input = "drop" # keep it closed

# SSH for the office.
[[rule]]
id = "ssh-office"
action = "accept"
service = "ssh"
from = ["10.1.0.0/16"]
"#;

    #[test]
    fn edits_keep_hand_written_comments() {
        let mut draft = Draft::parse(HAND_WRITTEN).expect("parses");
        let steam = DraftRule {
            id: draft.free_id("steam lan"),
            direction: Direction::Input,
            verdict: Verdict::Accept,
            service: Some("steam-lan".to_owned()),
            ports: Vec::new(),
            place: Place::Lan,
            interface: None,
            enabled: true,
        };
        draft.add_rule(&steam);
        draft.set_enabled(0, false);
        let text = draft.text();
        for kept in [
            "# My firewall, edited by hand.",
            "# keep it closed",
            "# SSH for the office.",
        ] {
            assert!(text.contains(kept), "lost {kept:?} in:\n{text}");
        }
        let rules = Draft::parse(&text).expect("reparses").rules();
        assert_eq!(rules.len(), 2);
        assert!(!rules[0].enabled);
        assert_eq!(
            rules[0].place,
            Place::Addresses(vec!["10.1.0.0/16".to_owned()])
        );
        assert_eq!(rules[1], steam);
    }

    #[test]
    fn drafts_pass_core_validation() {
        let mut draft = Draft::parse(DEFAULT_CONFIG).expect("parses");
        draft.add_rule(&DraftRule {
            id: draft.free_id("ssh"),
            direction: Direction::Input,
            verdict: Verdict::Accept,
            service: Some("ssh".to_owned()),
            ports: vec!["2222/tcp".to_owned()],
            place: Place::Addresses(vec!["192.168.1.0/24".to_owned()]),
            interface: Some("wlan0".to_owned()),
            enabled: true,
        });
        draft.set_policy(Direction::Input, Verdict::Reject);
        draft.move_rule(1, 0);
        let config = config::parse_text(&draft.text()).expect("a draft the window wrote validates");
        assert_eq!(config.rules.first().map(|r| r.id.as_str()), Some("ssh"));
        assert_eq!(draft.policies().input, Verdict::Reject);
    }

    #[test]
    fn free_id_table() {
        let draft =
            Draft::parse("[[rule]]\nid = \"ssh\"\naction = \"accept\"\nservice = \"ssh\"\n")
                .expect("parses");
        assert_eq!(draft.free_id("ssh"), "ssh-2");
        assert_eq!(
            draft.free_id("Jogos na rede (Steam)"),
            "jogos-na-rede-steam"
        );
        assert_eq!(draft.free_id("!!"), "rule");
    }
}
