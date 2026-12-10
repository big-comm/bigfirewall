//! Rules: the draft's rules of one direction as sentences, in the order the
//! firewall checks them, and with the Lens the nftables each one becomes.

use std::rc::Rc;

use adw::prelude::*;
use bigfirewall_core::config::{Direction, Verdict};
use bigfirewall_core::{ruleset, tr};

use crate::draft::DraftRule;
use crate::editor;
use crate::overview::{label, page_box};
use crate::sentence::{place_label, place_preposition, verdict_label, what_label};
use crate::ui::Ui;

/// The header of the rules page: direction in the middle, the Lens and Add rule
/// at the end.
pub fn rules_header(ui: &Rc<Ui>) -> adw::HeaderBar {
    let directions = adw::ToggleGroup::new();
    for (name, text) in [
        ("input", tr!("Incoming")),
        ("output", tr!("Outgoing")),
        ("forward", tr!("Routing")),
    ] {
        directions.add(adw::Toggle::builder().name(name).label(text).build());
    }
    directions.set_active_name(Some("input"));
    let weak = Rc::downgrade(ui);
    directions.connect_active_name_notify(move |group| {
        let Some(ui) = weak.upgrade() else { return };
        ui.direction.set(match group.active_name().as_deref() {
            Some("output") => Direction::Output,
            Some("forward") => Direction::Forward,
            _ => Direction::Input,
        });
        ui.refresh();
    });
    let header = adw::HeaderBar::builder().title_widget(&directions).build();
    let add = gtk::Button::builder()
        .child(
            &adw::ButtonContent::builder()
                .icon_name("list-add-symbolic")
                .label(tr!("Add rule"))
                .build(),
        )
        .build();
    let weak = Rc::downgrade(ui);
    add.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            editor::open_editor(&ui, None);
        }
    });
    let lens = gtk::ToggleButton::builder()
        .child(
            &adw::ButtonContent::builder()
                .icon_name("utilities-terminal-symbolic")
                .label("nftables")
                .build(),
        )
        .action_name("win.lens")
        .tooltip_text(tr!("Show the nftables of each rule (Ctrl+L)"))
        .build();
    header.pack_end(&add);
    header.pack_end(&lens);
    header
}

/// The rules page for the direction on screen.
pub fn rules_body(ui: &Rc<Ui>) -> gtk::Widget {
    let direction = ui.direction.get();
    let draft = ui.draft.borrow().clone();
    let policies = draft.policies();
    // The compiled draft feeds the Lens; an invalid draft has no nftables yet.
    let compiled = draft
        .validate(&ui.paths.config)
        .ok()
        .map(|config| ruleset::ruleset(&config));
    let page = page_box();
    let policy = match direction {
        Direction::Input => Some(policies.input),
        Direction::Output => Some(policies.output),
        Direction::Forward => None,
    };
    if direction == Direction::Input && policies.input != Verdict::Accept {
        page.append(&essentials());
    }

    let group = adw::PreferencesGroup::builder()
        .title(tr!("Your rules"))
        .description(tr!("The first rule that matches a connection decides."))
        .build();
    if ui.lens.get() {
        let chain = chain_name(direction);
        let header_line = compiled
            .as_deref()
            .and_then(|text| {
                text.lines().find(|line| {
                    line.trim_start().starts_with("type filter hook") && line.contains(chain)
                })
            })
            .map(str::trim)
            .unwrap_or_default();
        let place = code(&[format!(
            "table inet bigfirewall → chain {chain} {{ {header_line} }}"
        )]);
        place.set_margin_bottom(12);
        group.add(&place);
    }
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    let rules: Vec<(usize, DraftRule)> = draft
        .rules()
        .into_iter()
        .enumerate()
        .filter(|(_, rule)| rule.direction == direction)
        .collect();
    if rules.is_empty() {
        list.append(
            &adw::ActionRow::builder()
                .title(tr!("No rules yet"))
                .subtitle(tr!("Add one with the button at the top."))
                .build(),
        );
    }
    let positions: Vec<usize> = rules.iter().map(|(index, _)| *index).collect();
    for (number, (index, rule)) in (1_u32..).zip(&rules) {
        list.append(&rule_row(
            ui,
            *index,
            number,
            rule,
            &positions,
            compiled.as_deref(),
        ));
    }
    group.add(&list);
    page.append(&group);

    if let Some(policy) = policy {
        page.append(&policy_group(ui, direction, policy));
    }
    page.upcast()
}

fn chain_name(direction: Direction) -> &'static str {
    match direction {
        Direction::Input => "input",
        Direction::Output => "output",
        Direction::Forward => "forward",
    }
}

fn essentials() -> gtk::Widget {
    let expander = adw::ExpanderRow::builder()
        .title(tr!("Essential rules"))
        .subtitle(tr!(
            "Replies to what you opened, this computer itself, IPv6 and automatic addresses (DHCP)"
        ))
        .build();
    expander.add_prefix(&gtk::Image::from_icon_name("security-high-symbolic"));
    for title in [
        tr!("Replies to connections this computer opened"),
        tr!("Programs on this computer talking to each other"),
        tr!("Network diagnostics and IPv6 (ICMP)"),
        tr!("Automatic network address (DHCP)"),
    ] {
        let row = adw::ActionRow::builder().title(title).build();
        row.add_suffix(&label(&tr!("always on"), &["dimmed"]));
        expander.add_row(&row);
    }
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    list.append(&expander);
    list.upcast()
}

fn rule_row(
    ui: &Rc<Ui>,
    index: usize,
    number: u32,
    rule: &DraftRule,
    positions: &[usize],
    compiled: Option<&str>,
) -> gtk::ListBoxRow {
    let name = tr!("Rule {n}", n = number);
    let sentence = adw::WrapBox::builder()
        .child_spacing(8)
        .line_spacing(4)
        .hexpand(true)
        .valign(gtk::Align::Center)
        .build();
    let verdict_class = if rule.verdict == Verdict::Accept {
        "allow"
    } else {
        "block"
    };
    sentence.append(&chip(&verdict_label(rule.verdict), verdict_class));
    sentence.append(&chip(&what_label(rule), "object"));
    sentence.append(&gtk::Label::new(Some(&place_preposition(rule.direction))));
    sentence.append(&chip(&place_label(&rule.place), "object"));
    if let Some(interface) = &rule.interface {
        sentence.append(&gtk::Label::new(Some(&tr!("on"))));
        sentence.append(&chip(interface, "object"));
    }

    let line = gtk::Box::builder().spacing(8).build();
    line.append(
        &gtk::Label::builder()
            .label(number.to_string())
            .width_chars(2)
            .css_classes(["dimmed", "numeric"])
            .build(),
    );
    line.append(&sentence);
    let switch = gtk::Switch::builder()
        .active(rule.enabled)
        .valign(gtk::Align::Center)
        .tooltip_text(tr!("Turn {rule} on or off", rule = name))
        .build();
    let weak = Rc::downgrade(ui);
    switch.connect_active_notify(move |switch| {
        let on = switch.is_active();
        if let Some(ui) = weak.upgrade() {
            ui.edit(|draft| draft.set_enabled(index, on));
        }
    });
    line.append(&switch);
    line.append(&actions_menu(ui, index, &name, positions));

    let body = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(8)
        .margin_top(8)
        .margin_bottom(8)
        .margin_start(12)
        .margin_end(12)
        .build();
    body.append(&line);
    if ui.lens.get() {
        let marker = format!("comment \"bf:{}\"", rule.id);
        let lines: Vec<String> = if rule.enabled {
            compiled
                .map(|text| {
                    text.lines()
                        .filter(|line| line.contains(&marker))
                        .map(|line| line.trim().to_owned())
                        .collect()
                })
                .unwrap_or_default()
        } else {
            vec![tr!("# turned off: not in the firewall")]
        };
        if !lines.is_empty() {
            let block = code(&lines);
            block.set_margin_start(32);
            block.update_property(&[gtk::accessible::Property::Label(&tr!(
                "nftables of {rule}",
                rule = name
            ))]);
            body.append(&block);
        }
    }
    let row = gtk::ListBoxRow::builder()
        .child(&body)
        .activatable(false)
        .build();
    row.update_property(&[gtk::accessible::Property::Label(
        &crate::sentence::sentence(rule),
    )]);
    row
}

/// What a rule menu item does to the window.
type MenuAction = dyn Fn(&Rc<Ui>);

fn actions_menu(ui: &Rc<Ui>, index: usize, name: &str, positions: &[usize]) -> gtk::MenuButton {
    let place = positions.iter().position(|p| *p == index);
    let above = place
        .and_then(|p| p.checked_sub(1))
        .and_then(|p| positions.get(p))
        .copied();
    let below = place
        .and_then(|p| positions.get(p.saturating_add(1)))
        .copied();
    let items = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();
    let popover = gtk::Popover::builder().child(&items).build();
    let add = |text: String, enabled: bool, then: Box<MenuAction>| {
        let button = gtk::Button::builder()
            .label(text)
            .css_classes(["flat"])
            .sensitive(enabled)
            .build();
        if let Some(child) = button.child().and_then(|c| c.downcast::<gtk::Label>().ok()) {
            child.set_xalign(0.0);
        }
        let weak = Rc::downgrade(ui);
        let popover = popover.downgrade();
        button.connect_clicked(move |_| {
            if let Some(popover) = popover.upgrade() {
                popover.popdown();
            }
            if let Some(ui) = weak.upgrade() {
                then(&ui);
            }
        });
        items.append(&button);
    };
    add(
        tr!("Edit…"),
        true,
        Box::new(move |ui| editor::open_editor(ui, Some(index))),
    );
    add(
        tr!("Move up"),
        above.is_some(),
        Box::new(move |ui| {
            if let Some(to) = above {
                ui.edit(|draft| draft.move_rule(index, to));
            }
        }),
    );
    add(
        tr!("Move down"),
        below.is_some(),
        Box::new(move |ui| {
            if let Some(to) = below {
                ui.edit(|draft| draft.move_rule(index, to));
            }
        }),
    );
    add(
        tr!("Remove"),
        true,
        Box::new(move |ui| ui.edit(|draft| draft.remove_rule(index))),
    );
    gtk::MenuButton::builder()
        .icon_name("view-more-symbolic")
        .popover(&popover)
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .tooltip_text(tr!("More actions: {rule}", rule = name))
        .build()
}

fn policy_group(ui: &Rc<Ui>, direction: Direction, policy: Verdict) -> gtk::Widget {
    let choices = [Verdict::Drop, Verdict::Reject, Verdict::Accept];
    let labels: Vec<String> = choices.iter().map(|v| verdict_label(*v)).collect();
    let model = gtk::StringList::new(&labels.iter().map(String::as_str).collect::<Vec<_>>());
    let (title, subtitle) = match direction {
        Direction::Output => (
            tr!("Connections this computer starts that match no rule"),
            tr!("Allowing them is what most desktops need"),
        ),
        Direction::Input | Direction::Forward => (
            tr!("Connections that match no rule"),
            tr!("Block: who tried gets no answer. Refuse: who tried learns it was refused."),
        ),
    };
    let row = adw::ComboRow::builder()
        .title(title)
        .subtitle(subtitle)
        .model(&model)
        .selected(
            choices
                .iter()
                .position(|v| *v == policy)
                .and_then(|p| u32::try_from(p).ok())
                .unwrap_or(0),
        )
        .build();
    let weak = Rc::downgrade(ui);
    row.connect_selected_notify(move |row| {
        let Some(ui) = weak.upgrade() else { return };
        let chosen = usize::try_from(row.selected())
            .ok()
            .and_then(|i| choices.get(i))
            .copied();
        if let Some(verdict) = chosen
            && verdict != policy
        {
            ui.edit(|draft| draft.set_policy(direction, verdict));
        }
    });
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    list.append(&row);
    list.upcast()
}

/// A chip of a rule sentence: `allow`, `block` or `object`.
fn chip(text: &str, kind: &str) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .css_classes(["chip", kind])
        .build()
}

/// Monospace nftables text, selectable so it can be copied.
pub fn code(lines: &[String]) -> gtk::Label {
    gtk::Label::builder()
        .label(lines.join("\n"))
        .xalign(0.0)
        .selectable(true)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .css_classes(["code", "monospace", "caption"])
        .build()
}
