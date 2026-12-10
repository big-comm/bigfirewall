//! Rules in the person's words: the chips of a rule sentence, what a rule means,
//! and what applying the draft changes, compared rule by rule with what runs.

use bigfirewall_core::config::{Direction, Verdict, builtin_service_title};
use bigfirewall_core::tr;

use crate::draft::{Draft, DraftRule, Place};

/// Services that give control of this computer: open to every address, they
/// earn a warning in the editor.
const REMOTE_CONTROL: [&str; 3] = ["ssh", "vnc", "rdp"];

/// The verdict as a button or chip says it.
#[must_use]
pub fn verdict_label(verdict: Verdict) -> String {
    match verdict {
        Verdict::Accept => tr!("Allow"),
        Verdict::Drop => tr!("Block"),
        Verdict::Reject => tr!("Refuse"),
    }
}

/// What a rule matches: its service, its ports, or both.
#[must_use]
pub fn what_label(rule: &DraftRule) -> String {
    let service = rule
        .service
        .as_deref()
        .map(|name| builtin_service_title(name).unwrap_or_else(|| name.to_owned()));
    let ports =
        (!rule.ports.is_empty()).then(|| tr!("ports {ports}", ports = rule.ports.join(", ")));
    match (service, ports) {
        (Some(service), Some(ports)) => format!("{service} + {ports}"),
        (Some(service), None) => service,
        (None, Some(ports)) => ports,
        (None, None) => tr!("everything"),
    }
}

/// The remote side of a rule.
#[must_use]
pub fn place_label(place: &Place) -> String {
    match place {
        Place::Any => tr!("Anywhere"),
        Place::Lan => tr!("Local network"),
        Place::Addresses(addresses) => addresses.join(", "),
        Place::List(name) => tr!("List “{name}”", name = name),
    }
}

/// The words between the chips: "Allow [SSH] from [Local network]".
#[must_use]
pub fn place_preposition(direction: Direction) -> String {
    match direction {
        Direction::Output => tr!("to"),
        Direction::Input | Direction::Forward => tr!("from"),
    }
}

/// Who connects, as the subject of a sentence about incoming connections.
fn who(place: &Place) -> String {
    match place {
        Place::Any => tr!("Any computer, including on the internet,"),
        Place::Lan => tr!("Computers on the local network"),
        Place::Addresses(addresses) => {
            tr!(
                "The computers at {addresses}",
                addresses = addresses.join(", ")
            )
        }
        Place::List(name) => tr!("The computers in the list “{name}”", name = name),
    }
}

/// Where this computer connects to, at the end of a sentence.
fn destination(place: &Place) -> String {
    match place {
        Place::Any => tr!("anywhere"),
        Place::Lan => tr!("on the local network"),
        Place::Addresses(addresses) => tr!("at {addresses}", addresses = addresses.join(", ")),
        Place::List(name) => tr!("in the list “{name}”", name = name),
    }
}

/// One sentence saying what a rule does, for the editor and the review.
#[must_use]
pub fn meaning(rule: &DraftRule) -> String {
    let what = what_label(rule);
    match (rule.direction, rule.verdict) {
        (Direction::Input, Verdict::Accept) => tr!(
            "{who} can connect to {what} on this computer.",
            who = who(&rule.place),
            what = what
        ),
        (Direction::Input, Verdict::Drop | Verdict::Reject) => tr!(
            "{who} cannot connect to {what} on this computer.",
            who = who(&rule.place),
            what = what
        ),
        (Direction::Output, Verdict::Accept) => tr!(
            "This computer can reach {what} {destination}.",
            what = what,
            destination = destination(&rule.place)
        ),
        (Direction::Output, Verdict::Drop | Verdict::Reject) => tr!(
            "This computer cannot reach {what} {destination}.",
            what = what,
            destination = destination(&rule.place)
        ),
        (Direction::Forward, Verdict::Accept) => tr!(
            "{who} can reach {what} through this computer.",
            who = who(&rule.place),
            what = what
        ),
        (Direction::Forward, Verdict::Drop | Verdict::Reject) => tr!(
            "{who} cannot reach {what} through this computer.",
            who = who(&rule.place),
            what = what
        ),
    }
}

/// Whether a rule opens remote control of this computer to every address.
#[must_use]
pub fn opens_remote_control(rule: &DraftRule) -> bool {
    rule.direction == Direction::Input
        && rule.verdict == Verdict::Accept
        && rule.place == Place::Any
        && rule
            .service
            .as_deref()
            .is_some_and(|name| REMOTE_CONTROL.contains(&name))
}

/// One line of the review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// What happens, in one sentence.
    pub title: String,
    /// Which rule, or why.
    pub detail: String,
}

/// What applying the draft changes, in the review's groups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// Connections that stop reaching this computer.
    pub closes: Vec<Change>,
    /// Connections that start reaching this computer.
    pub opens: Vec<Change>,
    /// Everything else: outgoing and routed rules, order, edited rules, policy.
    pub other: Vec<Change>,
}

impl Changes {
    /// How many changes there are.
    #[must_use]
    pub fn count(&self) -> usize {
        self.closes
            .len()
            .saturating_add(self.opens.len())
            .saturating_add(self.other.len())
    }
}

/// Compares the draft with the configuration that runs; `running` is `None`
/// when nothing runs, so every rule of the draft is new.
#[must_use]
pub fn changes(running: Option<&Draft>, draft: &Draft) -> Changes {
    let enabled =
        |d: &Draft| -> Vec<DraftRule> { d.rules().into_iter().filter(|r| r.enabled).collect() };
    let before = running.map(enabled).unwrap_or_default();
    let after = enabled(draft);
    let mut changes = Changes::default();
    for rule in &after {
        match before.iter().find(|old| old.id == rule.id) {
            None => file(&mut changes, rule, true),
            Some(old) if old != rule => changes.other.push(Change {
                title: sentence(rule),
                detail: tr!("Changed from: {before}", before = sentence(old)),
            }),
            Some(_) => {}
        }
    }
    for rule in &before {
        if !after.iter().any(|new| new.id == rule.id) {
            file(&mut changes, rule, false);
        }
    }
    let order = |rules: &[DraftRule], others: &[DraftRule]| -> Vec<String> {
        rules
            .iter()
            .filter(|r| others.iter().any(|o| o.id == r.id))
            .map(|r| r.id.clone())
            .collect()
    };
    if order(&before, &after) != order(&after, &before) {
        changes.other.push(Change {
            title: tr!("The order of the rules changes"),
            detail: tr!("The first rule that matches a connection decides."),
        });
    }
    let input_before = running.map(|d| d.policies().input);
    let input_after = draft.policies().input;
    if input_before != Some(input_after) {
        let change = Change {
            title: tr!(
                "Connections that match no rule: {verdict}",
                verdict = verdict_label(input_after)
            ),
            detail: tr!("The default for incoming connections"),
        };
        let was_open = input_before.is_none_or(|before| before == Verdict::Accept);
        match input_after {
            Verdict::Accept => changes.opens.push(change),
            Verdict::Drop | Verdict::Reject if was_open => changes.closes.push(change),
            Verdict::Drop | Verdict::Reject => changes.other.push(change),
        }
    }
    changes
}

/// Files a rule that appears (`added`) or goes away under the group its effect
/// on incoming connections puts it in.
fn file(changes: &mut Changes, rule: &DraftRule, added: bool) {
    let title = sentence(rule);
    let detail = if added {
        tr!("New rule")
    } else {
        tr!("Rule removed or turned off")
    };
    let change = Change { title, detail };
    if rule.direction != Direction::Input {
        changes.other.push(change);
        return;
    }
    let opens = (rule.verdict == Verdict::Accept) == added;
    if opens {
        changes.opens.push(change);
    } else {
        changes.closes.push(change);
    }
}

/// "Allow Remote access (SSH) from Local network".
#[must_use]
pub fn sentence(rule: &DraftRule) -> String {
    let base = tr!(
        "{verdict} {what} {preposition} {place}",
        verdict = verdict_label(rule.verdict),
        what = what_label(rule),
        preposition = place_preposition(rule.direction),
        place = place_label(&rule.place)
    );
    match &rule.interface {
        Some(interface) => tr!("{rule} on {interface}", rule = base, interface = interface),
        None => base,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNNING: &str = r#"
[[rule]]
id = "ssh-lan"
action = "accept"
service = "ssh"
from = "lan"

[[rule]]
id = "block-50"
action = "drop"
from = "192.168.1.50"
"#;

    #[test]
    fn changes_grouped_by_effect() {
        let running = Draft::parse(RUNNING).expect("parses");
        let mut draft = running.clone();
        draft.set_enabled(0, false);
        draft.move_rule(1, 0);
        draft.add_rule(&DraftRule {
            id: "steam-lan".to_owned(),
            direction: Direction::Input,
            verdict: Verdict::Accept,
            service: Some("steam-lan".to_owned()),
            ports: Vec::new(),
            place: Place::Lan,
            interface: None,
            enabled: true,
        });
        draft.set_policy(Direction::Input, Verdict::Reject);
        let changes = changes(Some(&running), &draft);
        assert_eq!(changes.opens.len(), 1, "{changes:?}");
        assert_eq!(changes.closes.len(), 1, "{changes:?}");
        // The order of the rules both keep is unchanged; the policy changed.
        assert_eq!(changes.other.len(), 1, "{changes:?}");
        assert_eq!(changes.count(), 3);
    }

    #[test]
    fn nothing_running_makes_every_rule_new() {
        let draft = Draft::parse(RUNNING).expect("parses");
        let changes = changes(None, &draft);
        // The allow rule opens; the block rule and turning protection on close.
        assert_eq!((changes.opens.len(), changes.closes.len()), (1, 2));
        assert!(changes.other.is_empty());
    }

    #[test]
    fn same_draft_changes_nothing() {
        let draft = Draft::parse(RUNNING).expect("parses");
        assert_eq!(changes(Some(&draft), &draft), Changes::default());
    }
}
