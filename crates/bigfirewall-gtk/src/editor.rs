//! The rule editor: a sentence of choices ("Allow [service] from [place] on
//! [connection]"), what it means, whether it is valid, and the nftables it
//! becomes, all recomputed on every change.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use bigfirewall_core::config::{Verdict, builtin_service_title, builtin_services};
use bigfirewall_core::{ruleset, tr};

use crate::draft::{Draft, DraftRule, Place};
use crate::overview::label;
use crate::rules::code;
use crate::sentence::{meaning, opens_remote_control, place_preposition, verdict_label};
use crate::ui::Ui;

const VERDICTS: [Verdict; 3] = [Verdict::Accept, Verdict::Drop, Verdict::Reject];

/// The choices of the place menu, after which come the address lists the rule
/// already names.
#[derive(Clone, PartialEq, Eq)]
enum PlaceChoice {
    Any,
    Lan,
    Addresses,
    List(String),
}

struct Form {
    verdict: gtk::DropDown,
    service: gtk::DropDown,
    /// Service names in the order of the service menu; `None` is "other ports".
    services: Vec<Option<String>>,
    ports: gtk::Entry,
    place: gtk::DropDown,
    places: Vec<PlaceChoice>,
    addresses: gtk::Entry,
    interface: gtk::Entry,
    meaning: gtk::Label,
    verdict_box: gtk::Box,
    nft: gtk::Label,
    save: gtk::Button,
}

/// Opens the editor for the rule at `index` of the draft, or for a new rule of
/// the direction on screen.
pub fn open_editor(ui: &Rc<Ui>, index: Option<usize>) {
    let draft = ui.draft.borrow().clone();
    let existing = index.and_then(|i| draft.rules().into_iter().nth(i));
    let direction = existing
        .as_ref()
        .map_or(ui.direction.get(), |r| r.direction);

    let mut services: Vec<(String, Option<String>)> = builtin_services()
        .into_keys()
        .map(|name| {
            (
                builtin_service_title(&name).unwrap_or_else(|| name.clone()),
                Some(name),
            )
        })
        .collect();
    services.sort_by_key(|(title, _)| title.to_lowercase());
    if let Some(name) = existing.as_ref().and_then(|r| r.service.clone())
        && !services.iter().any(|(_, s)| s.as_deref() == Some(&name))
    {
        services.push((name.clone(), Some(name)));
    }
    services.push((tr!("Other ports…"), None));

    let mut places = vec![PlaceChoice::Any, PlaceChoice::Lan, PlaceChoice::Addresses];
    if let Some(Place::List(name)) = existing.as_ref().map(|r| &r.place) {
        places.push(PlaceChoice::List(name.clone()));
    }
    let place_titles: Vec<String> = places
        .iter()
        .map(|p| match p {
            PlaceChoice::Any => tr!("Anywhere"),
            PlaceChoice::Lan => tr!("Local network"),
            PlaceChoice::Addresses => tr!("Some addresses…"),
            PlaceChoice::List(name) => tr!("List “{name}”", name = name),
        })
        .collect();

    let menu = |items: &[String], name: String| {
        let refs: Vec<&str> = items.iter().map(String::as_str).collect();
        let dropdown = gtk::DropDown::from_strings(&refs);
        dropdown.update_property(&[gtk::accessible::Property::Label(&name)]);
        dropdown
    };
    let verdict_titles: Vec<String> = VERDICTS.iter().map(|v| verdict_label(*v)).collect();
    let service_titles: Vec<String> = services.iter().map(|(title, _)| title.clone()).collect();
    let form = Rc::new(Form {
        verdict: menu(&verdict_titles, tr!("Decision")),
        service: menu(&service_titles, tr!("Service")),
        services: services.into_iter().map(|(_, name)| name).collect(),
        ports: gtk::Entry::builder()
            .placeholder_text(tr!("Ports, like 8080/tcp, 27015-27030/udp"))
            .build(),
        place: menu(&place_titles, tr!("Where from")),
        places,
        addresses: gtk::Entry::builder()
            .placeholder_text(tr!("Addresses or networks, like 192.168.1.20, 10.0.0.0/8"))
            .build(),
        interface: gtk::Entry::builder()
            .placeholder_text(tr!("any connection"))
            .width_chars(14)
            .build(),
        meaning: label("", &[]),
        verdict_box: gtk::Box::builder().build(),
        nft: code(&[]),
        save: gtk::Button::builder()
            .label(if existing.is_some() {
                tr!("Save rule")
            } else {
                tr!("Add rule")
            })
            .css_classes(["suggested-action"])
            .build(),
    });
    form.interface
        .update_property(&[gtk::accessible::Property::Label(&tr!("Connection"))]);
    match &existing {
        Some(rule) => fill(&form, rule),
        // A new rule starts closed to the internet.
        None => form.place.set_selected(1),
    }

    let builder = adw::WrapBox::builder()
        .child_spacing(8)
        .line_spacing(8)
        .build();
    builder.append(&form.verdict);
    builder.append(&form.service);
    builder.append(&gtk::Label::new(Some(&place_preposition(direction))));
    builder.append(&form.place);
    builder.append(&gtk::Label::new(Some(&tr!("on"))));
    builder.append(&form.interface);

    let nft_heading = label(&tr!("How it looks in nftables"), &["heading"]);
    let body = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(16)
        .margin_top(12)
        .margin_bottom(24)
        .margin_start(24)
        .margin_end(24)
        .build();
    for widget in [
        builder.upcast_ref::<gtk::Widget>(),
        form.ports.upcast_ref(),
        form.addresses.upcast_ref(),
        form.meaning.upcast_ref(),
        form.verdict_box.upcast_ref(),
        nft_heading.upcast_ref(),
        form.nft.upcast_ref(),
    ] {
        body.append(widget);
    }

    let title = if existing.is_some() {
        tr!("Edit rule")
    } else {
        tr!("New rule")
    };
    let header = adw::HeaderBar::builder()
        .show_start_title_buttons(false)
        .show_end_title_buttons(false)
        .build();
    let cancel = gtk::Button::with_label(&tr!("Cancel"));
    header.pack_start(&cancel);
    header.pack_end(&form.save);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&body));
    let dialog = adw::Dialog::builder()
        .title(title)
        .content_width(640)
        .child(&view)
        .build();

    let id = existing
        .as_ref()
        .map_or_else(|| draft.free_id("rule"), |r| r.id.clone());
    let candidate: Rc<RefCell<Option<Draft>>> = Rc::new(RefCell::new(None));
    let update = {
        let (form, ui, candidate) = (form.clone(), Rc::downgrade(ui), candidate.clone());
        Rc::new(move || {
            let Some(ui) = ui.upgrade() else { return };
            let enabled = existing.as_ref().is_none_or(|r| r.enabled);
            let rule = read(&form, &id, direction, enabled);
            let mut next = ui.draft.borrow().clone();
            let rule = DraftRule {
                id: if existing.is_some() {
                    id.clone()
                } else {
                    next.free_id(&stem(&rule))
                },
                ..rule
            };
            match index {
                Some(index) => next.replace_rule(index, &rule),
                None => next.add_rule(&rule),
            }
            show(&form, &ui, &rule, &next);
            *candidate.borrow_mut() = Some(next);
        })
    };
    for dropdown in [&form.verdict, &form.service, &form.place] {
        let update = update.clone();
        dropdown.connect_selected_notify(move |_| update());
    }
    for entry in [&form.ports, &form.addresses, &form.interface] {
        let update = update.clone();
        entry.connect_changed(move |_| update());
    }
    update();

    let dialog_weak = dialog.downgrade();
    cancel.connect_clicked(move |_| {
        if let Some(dialog) = dialog_weak.upgrade() {
            dialog.close();
        }
    });
    let (dialog_weak, weak) = (dialog.downgrade(), Rc::downgrade(ui));
    form.save.connect_clicked(move |_| {
        let (Some(ui), Some(next)) = (weak.upgrade(), candidate.borrow_mut().take()) else {
            return;
        };
        ui.edit(|draft| *draft = next);
        if let Some(dialog) = dialog_weak.upgrade() {
            dialog.close();
        }
    });
    dialog.present(Some(&ui.window));
}

fn fill(form: &Form, rule: &DraftRule) {
    let at = |position: Option<usize>| position.and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
    form.verdict
        .set_selected(at(VERDICTS.iter().position(|v| *v == rule.verdict)));
    let service = form.services.iter().position(|s| s == &rule.service);
    form.service
        .set_selected(at(service.or(Some(form.services.len().saturating_sub(1)))));
    form.ports.set_text(&rule.ports.join(", "));
    let place = match &rule.place {
        Place::Any => PlaceChoice::Any,
        Place::Lan => PlaceChoice::Lan,
        Place::Addresses(addresses) => {
            form.addresses.set_text(&addresses.join(", "));
            PlaceChoice::Addresses
        }
        Place::List(name) => PlaceChoice::List(name.clone()),
    };
    form.place
        .set_selected(at(form.places.iter().position(|p| *p == place)));
    form.interface
        .set_text(rule.interface.as_deref().unwrap_or_default());
}

fn read(
    form: &Form,
    id: &str,
    direction: bigfirewall_core::config::Direction,
    enabled: bool,
) -> DraftRule {
    let pick = |dropdown: &gtk::DropDown| usize::try_from(dropdown.selected()).unwrap_or(0);
    let words = |entry: &gtk::Entry| -> Vec<String> {
        entry
            .text()
            .split([',', ' '])
            .filter(|word| !word.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let service = form.services.get(pick(&form.service)).cloned().flatten();
    let place = match form.places.get(pick(&form.place)) {
        Some(PlaceChoice::Lan) => Place::Lan,
        Some(PlaceChoice::Addresses) => Place::Addresses(words(&form.addresses)),
        Some(PlaceChoice::List(name)) => Place::List(name.clone()),
        Some(PlaceChoice::Any) | None => Place::Any,
    };
    let interface = form.interface.text().trim().to_owned();
    DraftRule {
        id: id.to_owned(),
        direction,
        verdict: VERDICTS
            .get(pick(&form.verdict))
            .copied()
            .unwrap_or(Verdict::Accept),
        ports: if service.is_none() {
            words(&form.ports)
        } else {
            Vec::new()
        },
        service,
        place,
        interface: (!interface.is_empty()).then_some(interface),
        enabled,
    }
}

/// The id stem of a new rule: its service and place, like `ssh-lan`.
fn stem(rule: &DraftRule) -> String {
    let what = rule.service.clone().unwrap_or_else(|| "ports".to_owned());
    let place = match &rule.place {
        Place::Any => "any".to_owned(),
        Place::Lan => "lan".to_owned(),
        Place::Addresses(_) => "addresses".to_owned(),
        Place::List(name) => name.clone(),
    };
    format!("{what}-{place}")
}

fn show(form: &Rc<Form>, ui: &Rc<Ui>, rule: &DraftRule, next: &Draft) {
    form.ports.set_visible(rule.service.is_none());
    form.addresses
        .set_visible(matches!(rule.place, Place::Addresses(_)));
    form.meaning.set_label(&meaning(rule));
    while let Some(child) = form.verdict_box.first_child() {
        form.verdict_box.remove(&child);
    }
    match next.validate(&ui.paths.config) {
        Err(error) => {
            form.save.set_sensitive(false);
            form.nft.set_label("");
            form.verdict_box.append(&alert(
                "bad",
                "dialog-error-symbolic",
                &tr!("This rule cannot be saved yet"),
                &error.to_string(),
                None,
            ));
        }
        Ok(config) => {
            form.save.set_sensitive(true);
            let marker = format!("comment \"bf:{}\"", rule.id);
            let lines: Vec<String> = ruleset::ruleset(&config)
                .lines()
                .filter(|line| line.contains(&marker))
                .map(|line| line.trim().to_owned())
                .collect();
            form.nft.set_label(&lines.join("\n"));
            if opens_remote_control(rule) {
                let fix = gtk::Button::with_label(&tr!("Use the local network only"));
                let lan = form
                    .places
                    .iter()
                    .position(|p| *p == PlaceChoice::Lan)
                    .and_then(|p| u32::try_from(p).ok())
                    .unwrap_or(1);
                let place = form.place.downgrade();
                fix.connect_clicked(move |_| {
                    if let Some(place) = place.upgrade() {
                        place.set_selected(lan);
                    }
                });
                form.verdict_box.append(&alert(
                    "warn",
                    "dialog-warning-symbolic",
                    &tr!("Remote control will be open to the internet"),
                    &tr!(
                        "Anyone can try to guess your password. Allow it from the local network only."
                    ),
                    Some(&fix),
                ));
            } else {
                form.verdict_box.append(&alert(
                    "good",
                    "emblem-ok-symbolic",
                    &tr!("The rule is valid"),
                    &tr!("It takes effect when you apply the changes."),
                    None,
                ));
            }
        }
    }
}

/// A message box tinted with its kind (`good`, `warn`, `bad`).
fn alert(
    kind: &str,
    icon: &str,
    title: &str,
    text: &str,
    action: Option<&gtk::Button>,
) -> gtk::Box {
    let words = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .hexpand(true)
        .build();
    words.append(&label(title, &["heading"]));
    let text = label(text, &[]);
    text.set_selectable(true);
    words.append(&text);
    let alert = gtk::Box::builder()
        .spacing(12)
        .hexpand(true)
        .css_classes(["alert", kind])
        .build();
    alert.append(
        &gtk::Image::builder()
            .icon_name(icon)
            .valign(gtk::Align::Start)
            .build(),
    );
    alert.append(&words);
    if let Some(action) = action {
        action.set_valign(gtk::Align::Center);
        alert.append(action);
    }
    alert
}
