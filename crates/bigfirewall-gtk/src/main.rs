//! `bigfirewall-gtk`: the BigFirewall window. It edits `firewall.toml` as a
//! draft, shows what applying changes, and applies through `pkexec bigfirewall`,
//! so the window and the command line share one guarded pipeline.
//!
//! - `draft`: the edited `firewall.toml`, comments kept
//! - `running`: what runs now, read from the state directory
//! - `sentence`: rules and changes in the person's words
//! - `admin`: the privileged commands, through pkexec
//! - `ui`: the window, its pages and the apply flow
//! - `overview`, `rules`, `editor`, `review`: the pages and the rule editor

mod admin;
mod draft;
mod editor;
mod overview;
mod review;
mod rules;
mod running;
mod sentence;
mod ui;

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use adw::{gdk, gio, glib};
use bigfirewall_core::translation;

const APP_ID: &str = "org.communitybig.bigfirewall";
const STYLE: &str = include_str!("style.css");

fn main() -> glib::ExitCode {
    // SAFETY: the first statement of main; GTK starts its threads later.
    if let Err(error) = unsafe { translation::init_translation() } {
        eprintln!("bigfirewall-gtk: {error}");
    }
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::default())
        .build();
    app.connect_startup(|_| {
        let provider = gtk::CssProvider::new();
        provider.load_from_string(STYLE);
        if let Some(display) = gdk::Display::default() {
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }
    });
    // The application owns the window's state; every closure holds it weakly.
    let shown: Rc<RefCell<Option<Rc<ui::Ui>>>> = Rc::default();
    app.connect_activate(move |app| {
        if let Some(window) = app.active_window() {
            window.present();
            return;
        }
        let ui = ui::Ui::build(app);
        ui.window.present();
        *shown.borrow_mut() = Some(ui);
    });
    app.set_accels_for_action("win.lens", &["<Control>l"]);
    app.run()
}
