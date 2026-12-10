//! Review before applying, in the order a person decides: what stops reaching
//! this computer, what starts reaching it, what else changes, the checks, and
//! the nftables difference behind an expander. The Apply button sits in the
//! header bar and waits for the kernel's check of the draft.

use std::rc::Rc;

use adw::prelude::*;
use adw::{gio, glib};
use bigfirewall_core::apply::{self, Paths};
use bigfirewall_core::config::{Source, parse_text};
use bigfirewall_core::system::LiveSystem;
use bigfirewall_core::{ntr, ruleset, tr};

use crate::overview::{label, page_box};
use crate::rules::code;
use crate::sentence::Change;
use crate::ui::{Page, Ui};

/// The command the guard runs, as installed by the package.
const INSTALLED_COMMAND: &str = "/usr/bin/bigfirewall";

/// The header of the review: back, the title, and Apply.
pub fn review_header(ui: &Rc<Ui>) -> adw::HeaderBar {
    let back = gtk::Button::builder()
        .icon_name("go-previous-symbolic")
        .tooltip_text(tr!("Back"))
        .build();
    let weak = Rc::downgrade(ui);
    back.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.show(Page::Rules);
        }
    });
    let header = adw::HeaderBar::builder()
        .title_widget(&adw::WindowTitle::new(&tr!("Review changes"), ""))
        .build();
    header.pack_start(&back);
    header.pack_end(&ui.apply_button);
    header
}

/// The review of the draft against what runs.
pub fn review_body(ui: &Rc<Ui>) -> gtk::Widget {
    let changes = ui.changes();
    let count = changes.count();
    ui.apply_button.set_label(&ntr!(
        "Apply {n} change",
        "Apply {n} changes",
        count,
        n = count
    ));
    ui.apply_button.set_sensitive(false);
    ui.apply_button.set_visible(count > 0);
    if count == 0 {
        return adw::StatusPage::builder()
            .icon_name("emblem-ok-symbolic")
            .title(tr!("Nothing to apply"))
            .description(tr!("The rules you see are the rules that run."))
            .vexpand(true)
            .build()
            .upcast();
    }
    let page = page_box();
    let clamp = adw::Clamp::builder().maximum_size(760).child(&page).build();
    let seconds = ui
        .draft
        .borrow()
        .validate(&ui.paths.config)
        .map_or(60, |config| config.guard_timeout);
    page.append(&label(
        &tr!(
            "After applying, you have {seconds} seconds to confirm that everything works. Without confirmation, the current rules come back on their own.",
            seconds = seconds
        ),
        &["dimmed"],
    ));
    for (title, icon, items) in [
        (
            tr!("Stops reaching this computer"),
            "changes-prevent-symbolic",
            &changes.closes,
        ),
        (
            tr!("Starts reaching this computer"),
            "list-add-symbolic",
            &changes.opens,
        ),
        (
            tr!("Other changes"),
            "document-edit-symbolic",
            &changes.other,
        ),
    ] {
        if !items.is_empty() {
            page.append(&change_group(&title, icon, items));
        }
    }
    page.append(&checks(ui));
    page.append(&script_difference(ui));
    clamp.upcast()
}

fn change_group(title: &str, icon: &str, items: &[Change]) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder().title(title).build();
    for change in items {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&change.title))
            .subtitle(glib::markup_escape_text(&change.detail))
            .build();
        row.add_prefix(&gtk::Image::from_icon_name(icon));
        group.add(&row);
    }
    group
}

/// The written check (now) and the kernel's (in the background); Apply turns
/// on when both pass for the draft still on screen.
fn checks(ui: &Rc<Ui>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title(tr!("Checks"))
        .build();
    let written = adw::ActionRow::builder()
        .title(tr!("The rules are written correctly"))
        .build();
    let kernel = adw::ActionRow::builder()
        .title(tr!("The system accepts them"))
        .subtitle(tr!("Checked by the kernel without applying"))
        .build();
    group.add(&written);
    group.add(&kernel);
    let text = ui.draft.borrow().text();
    let source = Source::with_config(&ui.paths.config, text.into_bytes());
    let source = match source.and_then(|s| s.parse(&ui.paths.config).map(|_| s)) {
        Ok(source) => source,
        Err(error) => {
            mark(&written, false, &error.to_string());
            mark(&kernel, false, &tr!("Not checked: fix the rules first"));
            return group;
        }
    };
    mark(&written, true, "");
    let spinner = adw::Spinner::new();
    kernel.add_suffix(&spinner);
    let (weak, kernel, revision, paths): (_, _, _, Paths) = (
        Rc::downgrade(ui),
        kernel.downgrade(),
        ui.revision.get(),
        ui.paths.clone(),
    );
    glib::spawn_future_local(async move {
        let checked = gio::spawn_blocking(move || {
            let system = LiveSystem {
                executable: INSTALLED_COMMAND.into(),
            };
            apply::prepare_source(&paths.config, source, &system).map(drop)
        })
        .await;
        let (Some(ui), Some(kernel)) = (weak.upgrade(), kernel.upgrade()) else {
            return;
        };
        if ui.revision.get() != revision {
            return;
        }
        kernel.remove(&spinner);
        match checked {
            Ok(Ok(())) => {
                mark(
                    &kernel,
                    true,
                    &tr!("Checked by the kernel without applying"),
                );
                ui.apply_button.set_sensitive(true);
            }
            Ok(Err(error)) => mark(&kernel, false, &error.to_string()),
            Err(_) => mark(&kernel, false, &tr!("The check stopped unexpectedly")),
        }
    });
    group
}

fn mark(row: &adw::ActionRow, ok: bool, detail: &str) {
    let (icon, class, word) = if ok {
        ("emblem-ok-symbolic", "check-ok", tr!("Passed"))
    } else {
        ("dialog-error-symbolic", "check-bad", tr!("Failed"))
    };
    row.add_prefix(
        &gtk::Image::builder()
            .icon_name(icon)
            .css_classes([class])
            .build(),
    );
    row.add_suffix(&label(&word, &["dimmed"]));
    if !detail.is_empty() {
        row.set_subtitle(&glib::markup_escape_text(detail));
        row.set_subtitle_selectable(true);
    }
}

/// The nftables lines the change removes and adds, rules of the table only.
fn script_difference(ui: &Rc<Ui>) -> gtk::Widget {
    let compile = |text: &str| -> Vec<String> {
        parse_text(text)
            .map(|config| {
                ruleset::ruleset(&config)
                    .lines()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let before = ui
        .running
        .borrow()
        .as_ref()
        .ok()
        .and_then(|r| r.config_text.clone())
        .map(|text| compile(&text))
        .unwrap_or_default();
    let after = compile(&ui.draft.borrow().text());
    let mut lines = Vec::new();
    let mut removed = 0_usize;
    let mut added = 0_usize;
    for line in &before {
        if line.trim().is_empty() || after.contains(line) {
            continue;
        }
        lines.push(format!("- {}", line.trim()));
        removed = removed.saturating_add(1);
    }
    for line in &after {
        if line.trim().is_empty() || before.contains(line) {
            continue;
        }
        lines.push(format!("+ {}", line.trim()));
        added = added.saturating_add(1);
    }
    let expander = adw::ExpanderRow::builder()
        .title(tr!("See the nftables script"))
        .subtitle(tr!(
            "Table inet bigfirewall · lines removed: {removed} · added: {added}",
            removed = removed,
            added = added
        ))
        .build();
    let block = code(&lines);
    block.set_margin_top(8);
    block.set_margin_bottom(8);
    block.set_margin_start(12);
    block.set_margin_end(12);
    block.update_property(&[gtk::accessible::Property::Label(&tr!(
        "Difference in the script"
    ))]);
    expander.add_row(
        &gtk::ListBoxRow::builder()
            .child(&block)
            .activatable(false)
            .build(),
    );
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    list.append(&expander);
    list.upcast()
}
