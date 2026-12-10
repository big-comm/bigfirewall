//! Overview: is this computer protected, and what did the person allow in.
//! It shows what runs, never the draft: the banner says when they differ.

use std::rc::Rc;

use adw::glib;
use adw::prelude::*;
use bigfirewall_core::config::{Direction, Verdict};
use bigfirewall_core::tr;

use crate::admin::{AdminError, run_as_admin};
use crate::draft::{Draft, DraftRule, Place};
use crate::running::Protection;
use crate::sentence::what_label;
use crate::ui::{Outcome, Page, Ui};

/// The overview for what runs now.
pub fn overview_body(ui: &Rc<Ui>) -> gtk::Widget {
    let running = ui.running.borrow().clone();
    let running = match running {
        Ok(running) => running,
        Err(message) => {
            return status(
                "dialog-error-symbolic",
                "bad",
                &tr!("The state of the firewall could not be read"),
                &message,
                None,
            );
        }
    };
    let rules = ui.running_draft();
    let open_to_all = rules
        .as_ref()
        .is_some_and(|draft| draft.policies().input == Verdict::Accept);
    if running.protection == Protection::Never || open_to_all {
        return status(
            "security-low-symbolic",
            "warn",
            &tr!("This computer accepts connections from anywhere"),
            &tr!(
                "Turn on protection to block connections that arrive without you asking. Websites, games, virtual machines and containers keep working."
            ),
            Some(go_button(
                ui,
                &tr!("Turn on protection"),
                Page::Review,
                true,
            )),
        );
    }
    let page = page_box();
    page.append(&summary(ui, running.protection));
    if let Some(draft) = &rules {
        page.append(&allowed(draft));
    }
    page.upcast()
}

fn summary(ui: &Rc<Ui>, protection: Protection) -> gtk::Widget {
    let (icon, kind, title, text, actions): (_, _, String, String, Vec<gtk::Button>) =
        match protection {
            Protection::Pending(_) => (
                "dialog-warning-symbolic",
                "warn",
                tr!("New rules wait for confirmation"),
                tr!("Unless you keep them, the previous rules come back on their own."),
                vec![
                    command_button(
                        ui,
                        &tr!("Go back to the previous rules"),
                        "rollback",
                        Outcome::WentBack,
                    ),
                    command_button(ui, &tr!("Keep the new rules"), "confirm", Outcome::Kept),
                ],
            ),
            Protection::Safe => (
                "dialog-warning-symbolic",
                "warn",
                tr!("The safe rules are on"),
                tr!(
                    "Only replies, ping, containers, virtual machines and SSH from private networks come in, also after a restart. Apply your rules to leave safe mode."
                ),
                vec![go_button(ui, &tr!("Review changes"), Page::Review, false)],
            ),
            Protection::Confirmed(_) | Protection::Never => (
                "security-high-symbolic",
                "good",
                tr!("Protected"),
                tr!("Connections that arrive from outside only reach what you allowed."),
                Vec::new(),
            ),
        };
    let mark = gtk::Box::builder()
        .css_classes(["summary-mark", kind])
        .valign(gtk::Align::Center)
        // The icon expands to center itself in the mark; the mark keeps its size.
        .hexpand(false)
        .build();
    mark.append(
        &gtk::Image::builder()
            .icon_name(icon)
            .pixel_size(24)
            .hexpand(true)
            .build(),
    );
    let words = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .hexpand(true)
        .valign(gtk::Align::Center)
        .build();
    words.append(&label(&title, &["title-3"]));
    words.append(&label(&text, &[]));
    let card = gtk::Box::builder()
        .css_classes(["card", "summary"])
        .spacing(16)
        .build();
    card.update_property(&[gtk::accessible::Property::Label(&tr!("Situation"))]);
    card.append(&mark);
    card.append(&words);
    for button in actions {
        button.set_valign(gtk::Align::Center);
        card.append(&button);
    }
    card.upcast()
}

/// Which places can reach what, per allow rule for incoming connections.
fn allowed(draft: &Draft) -> gtk::Widget {
    let group = adw::PreferencesGroup::builder()
        .title(tr!("Who can reach this computer"))
        .description(tr!(
            "What your rules allow in. Containers, virtual machines and VPN interfaces are always trusted."
        ))
        .build();
    let grid = gtk::Grid::builder()
        .column_spacing(16)
        .row_spacing(12)
        .css_classes(["card", "exposure"])
        .build();
    let places = [
        tr!("Internet"),
        tr!("Local network"),
        tr!("Containers, VMs and VPN"),
    ];
    let notes = [
        tr!("Anywhere outside this network"),
        tr!("The network this computer is on"),
        tr!("Trusted interfaces"),
    ];
    for (column, (place, note)) in (1..).zip(places.iter().zip(&notes)) {
        let head = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .build();
        head.append(&label(place, &["heading"]));
        head.append(&label(note, &["caption", "dimmed"]));
        grid.attach(&head, column, 0, 1, 1);
    }
    let rules: Vec<DraftRule> = draft
        .rules()
        .into_iter()
        .filter(|r| r.enabled && r.direction == Direction::Input && r.verdict == Verdict::Accept)
        .collect();
    if rules.is_empty() {
        grid.attach(
            &label(&tr!("Nothing: no rule lets connections in."), &["dimmed"]),
            0,
            1,
            4,
            1,
        );
    }
    for (row, rule) in (1..).zip(&rules) {
        let name = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .hexpand(true)
            .build();
        name.append(&label(&what_label(rule), &[]));
        if let Some(interface) = &rule.interface {
            name.append(&label(
                &tr!("only on {interface}", interface = interface),
                &["caption", "dimmed"],
            ));
        }
        grid.attach(&name, 0, row, 1, 1);
        let (internet, lan) = match &rule.place {
            Place::Any => (Reach::Open, Reach::Open),
            Place::Lan => (Reach::Shut, Reach::Open),
            Place::Addresses(_) | Place::List(_) => (Reach::Listed, Reach::Listed),
        };
        for (column, (reach, place)) in (1..).zip([
            (internet, &places[0]),
            (lan, &places[1]),
            (Reach::Open, &places[2]),
        ]) {
            grid.attach(
                &reach_cell(reach, place, &what_label(rule)),
                column,
                row,
                1,
                1,
            );
        }
    }
    group.add(&grid);
    group.upcast()
}

#[derive(Clone, Copy)]
enum Reach {
    Open,
    Shut,
    /// Only the addresses the rule lists.
    Listed,
}

fn reach_cell(reach: Reach, place: &str, service: &str) -> gtk::Widget {
    let (icon, word, class) = match reach {
        Reach::Open => ("emblem-ok-symbolic", tr!("Allowed"), Some("open")),
        Reach::Shut => ("changes-prevent-symbolic", tr!("Blocked"), None),
        Reach::Listed => ("view-list-symbolic", tr!("Listed addresses"), None),
    };
    let cell = gtk::Box::builder()
        .spacing(4)
        .css_classes(["reach"])
        .build();
    if let Some(class) = class {
        cell.add_css_class(class);
    }
    cell.append(&gtk::Image::from_icon_name(icon));
    // A short word: wrapped, Japanese and Chinese would break it after any character.
    let word_label = label(&word, &[]);
    word_label.set_wrap(false);
    cell.append(&word_label);
    cell.update_property(&[gtk::accessible::Property::Label(&format!(
        "{place}: {word} {service}"
    ))]);
    cell.upcast()
}

fn go_button(ui: &Rc<Ui>, text: &str, page: Page, pill: bool) -> gtk::Button {
    let button = gtk::Button::builder()
        .label(text)
        .halign(gtk::Align::Center)
        .build();
    if pill {
        button.add_css_class("pill");
        button.add_css_class("suggested-action");
    }
    let weak = Rc::downgrade(ui);
    button.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.show(page);
        }
    });
    button
}

/// A button that runs `bigfirewall COMMAND` as root and shows `outcome` after.
fn command_button(ui: &Rc<Ui>, text: &str, command: &'static str, outcome: Outcome) -> gtk::Button {
    let button = gtk::Button::with_label(text);
    if command == "confirm" {
        button.add_css_class("suggested-action");
    }
    let weak = Rc::downgrade(ui);
    button.connect_clicked(move |_| {
        let Some(ui) = weak.upgrade() else { return };
        glib::spawn_future_local(async move {
            match run_as_admin(&[command]).await {
                Ok(_) => {
                    ui.outcome.set(outcome);
                    ui.reload_running();
                    ui.show(Page::Outcome);
                }
                Err(AdminError::Dismissed) => ui.reload_running(),
                Err(AdminError::Failed(message)) => {
                    ui.reload_running();
                    ui.report(&tr!("The firewall did not change"), &message);
                }
            }
        });
    });
    button
}

fn status(
    icon: &str,
    kind: &str,
    title: &str,
    description: &str,
    action: Option<gtk::Button>,
) -> gtk::Widget {
    let page = adw::StatusPage::builder()
        .icon_name(icon)
        .title(title)
        .description(glib::markup_escape_text(description))
        .css_classes([kind])
        .vexpand(true)
        .build();
    if let Some(action) = action {
        page.set_child(Some(&action));
    }
    page.upcast()
}

/// A page's column: 24 px around and between its groups.
pub fn page_box() -> gtk::Box {
    gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(24)
        .margin_top(24)
        .margin_bottom(24)
        .margin_start(24)
        .margin_end(24)
        .build()
}

/// A wrapping label aligned at the start.
pub fn label(text: &str, classes: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .wrap(true)
        .xalign(0.0)
        .css_classes(classes)
        .build()
}
