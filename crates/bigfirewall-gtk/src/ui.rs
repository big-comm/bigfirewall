//! The window: the sidebar, the pages, the banner for changes not yet applied,
//! and the apply flow (pkexec, the countdown, keep or go back).
//!
//! All state lives on the main loop in [`Ui`]; closures hold it weakly. After
//! every change of the draft or of what runs, [`Ui::refresh`] rebuilds the
//! pages from that state, so no widget keeps a copy that could go stale.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use adw::{gio, glib};
use bigfirewall_core::apply::Paths;
use bigfirewall_core::config::Direction;
use bigfirewall_core::store::PROTECTION_FILES;
use bigfirewall_core::{ntr, tr};

use crate::admin::{AdminError, PendingApply};
use crate::draft::Draft;
use crate::running::{Protection, Running};
use crate::sentence::{self, Changes};
use crate::{overview, review, rules};

/// A page of the content side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Overview,
    Rules,
    Review,
    /// The result of an apply: kept, or the previous rules came back.
    Outcome,
}

impl Page {
    fn name(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Rules => "rules",
            Self::Review => "review",
            Self::Outcome => "outcome",
        }
    }
}

/// How an apply ended, for the outcome page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Kept,
    /// The person chose the previous rules.
    WentBack,
    /// Nobody answered and the guard brought the previous rules back.
    TimedOut,
}

/// The window and everything it shows.
pub struct Ui {
    pub window: adw::ApplicationWindow,
    pub paths: Paths,
    /// The configuration being edited.
    pub draft: RefCell<Draft>,
    /// What runs, or why it could not be read.
    pub running: RefCell<Result<Running, String>>,
    /// The direction the rules page shows.
    pub direction: Cell<Direction>,
    /// Whether each rule shows the nftables it becomes.
    pub lens: Cell<bool>,
    pub outcome: Cell<Outcome>,
    stack: gtk::Stack,
    sidebar: adw::Sidebar,
    banners: Vec<adw::Banner>,
    /// Page bodies, refilled by [`Ui::refresh`].
    overview_body: adw::Bin,
    rules_body: adw::Bin,
    review_body: adw::Bin,
    outcome_body: adw::Bin,
    pub apply_button: gtk::Button,
    /// Bumped on every refresh; a background check started earlier drops its result.
    pub revision: Cell<u64>,
    /// Rereads what runs when the command line, the guard or boot changes it.
    state_monitor: Option<gio::FileMonitor>,
}

impl Ui {
    /// Builds the window for `app`.
    pub fn build(app: &adw::Application) -> Rc<Self> {
        let paths = Paths::installed();
        let (draft, load_error) = match Draft::load(&paths.config) {
            Ok(draft) => (draft, None),
            Err(error) => (
                Draft::parse(bigfirewall_core::config::DEFAULT_CONFIG)
                    .expect("the shipped default configuration parses"),
                Some(error.to_string()),
            ),
        };
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title(tr!("Firewall"))
            .default_width(1200)
            .default_height(680)
            .build();
        let stack = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .build();
        let apply_button = gtk::Button::builder()
            .css_classes(["suggested-action"])
            .build();
        let make_banner = || {
            let banner = adw::Banner::new("");
            banner.set_button_label(Some(&tr!("Review changes")));
            banner
        };
        let banners = vec![make_banner(), make_banner()];
        // GIO watches a state directory that does not exist yet from its parent.
        let state_monitor = match gio::File::for_path(&paths.state)
            .monitor_directory(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE)
        {
            Ok(monitor) => Some(monitor),
            Err(e) => {
                glib::g_warning!(
                    "bigfirewall",
                    "changes made outside the window show after it reopens: {e}"
                );
                None
            }
        };
        let ui = Rc::new(Self {
            window: window.clone(),
            running: RefCell::new(Running::read(&paths).map_err(|e| e.to_string())),
            paths,
            draft: RefCell::new(draft),
            direction: Cell::new(Direction::Input),
            lens: Cell::new(false),
            outcome: Cell::new(Outcome::Kept),
            stack: stack.clone(),
            sidebar: adw::Sidebar::new(),
            banners,
            overview_body: adw::Bin::new(),
            rules_body: adw::Bin::new(),
            review_body: adw::Bin::new(),
            outcome_body: adw::Bin::new(),
            apply_button,
            revision: Cell::new(0),
            state_monitor,
        });
        if let Some(monitor) = &ui.state_monitor {
            let weak = Rc::downgrade(&ui);
            monitor.connect_changed(move |_, file, _, _| {
                let name = file.basename();
                let protection_file = name
                    .as_deref()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| PROTECTION_FILES.contains(&name));
                if let Some(ui) = weak.upgrade()
                    && protection_file
                {
                    ui.reload_running();
                }
            });
        }
        for banner in &ui.banners {
            let weak = Rc::downgrade(&ui);
            banner.connect_button_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.show(Page::Review);
                }
            });
        }
        let weak = Rc::downgrade(&ui);
        ui.apply_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                glib::spawn_future_local(Ui::apply(ui));
            }
        });

        let split = adw::NavigationSplitView::builder()
            .sidebar(&ui.sidebar_page())
            .content(&adw::NavigationPage::new(&stack, &tr!("Firewall")))
            .min_sidebar_width(220.0)
            .build();
        stack.add_named(
            &ui.page_view(&ui.overview_body, None, Some(0)),
            Some(Page::Overview.name()),
        );
        stack.add_named(
            &ui.page_view(&ui.rules_body, Some(rules::rules_header(&ui)), Some(1)),
            Some(Page::Rules.name()),
        );
        stack.add_named(
            &ui.page_view(&ui.review_body, Some(review::review_header(&ui)), None),
            Some(Page::Review.name()),
        );
        stack.add_named(
            &ui.page_view(&ui.outcome_body, None, None),
            Some(Page::Outcome.name()),
        );
        window.set_content(Some(&split));
        ui.install_actions();
        ui.refresh();
        if let Some(message) = load_error {
            ui.report(&tr!("The configuration could not be read"), &message);
        }
        ui
    }

    fn sidebar_page(self: &Rc<Self>) -> adw::NavigationPage {
        let section = adw::SidebarSection::new();
        for (icon, title) in [
            ("security-high-symbolic", tr!("Overview")),
            ("view-list-symbolic", tr!("Rules")),
        ] {
            section.append(
                adw::SidebarItem::builder()
                    .icon_name(icon)
                    .title(title)
                    .build(),
            );
        }
        self.sidebar.append(section);
        let weak = Rc::downgrade(self);
        self.sidebar.connect_activated(move |_, index| {
            let Some(ui) = weak.upgrade() else { return };
            let page = if index == 0 {
                Page::Overview
            } else {
                Page::Rules
            };
            if ui.current() != page {
                ui.show(page);
            }
        });
        let menu = gio::Menu::new();
        menu.append(Some(&tr!("About BigFirewall")), Some("win.about"));
        let header = adw::HeaderBar::new();
        header.pack_end(
            &gtk::MenuButton::builder()
                .icon_name("open-menu-symbolic")
                .menu_model(&menu)
                .tooltip_text(tr!("Main menu"))
                .build(),
        );
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&self.sidebar));
        adw::NavigationPage::new(&view, &tr!("Firewall"))
    }

    /// A page: its header bar (with `title` in the middle), the banner when
    /// `banner` names one, and `body` scrolling below.
    fn page_view(
        &self,
        body: &adw::Bin,
        header: Option<adw::HeaderBar>,
        banner: Option<usize>,
    ) -> adw::ToolbarView {
        let view = adw::ToolbarView::new();
        view.add_top_bar(
            &header.unwrap_or_else(|| adw::HeaderBar::builder().show_title(false).build()),
        );
        if let Some(banner) = banner.and_then(|i| self.banners.get(i)) {
            view.add_top_bar(banner);
        }
        view.set_content(Some(
            &gtk::ScrolledWindow::builder()
                .hscrollbar_policy(gtk::PolicyType::Never)
                .child(body)
                .build(),
        ));
        view
    }

    fn install_actions(self: &Rc<Self>) {
        let lens = gio::SimpleAction::new_stateful("lens", None, &false.to_variant());
        let weak = Rc::downgrade(self);
        lens.connect_activate(move |action, _| {
            let Some(ui) = weak.upgrade() else { return };
            let on = !ui.lens.get();
            ui.lens.set(on);
            action.set_state(&on.to_variant());
            ui.refresh();
        });
        let about = gio::SimpleAction::new("about", None);
        let weak = Rc::downgrade(self);
        about.connect_activate(move |_, _| {
            let Some(ui) = weak.upgrade() else { return };
            adw::AboutDialog::builder()
                .application_name("BigFirewall")
                .application_icon(crate::APP_ID)
                .version(env!("CARGO_PKG_VERSION"))
                .license_type(gtk::License::MitX11)
                .website("https://github.com/big-comm/bigfirewall")
                .comments(tr!(
                    "Protect this computer with rules you can read, and never lose the connection over a bad change."
                ))
                .build()
                .present(Some(&ui.window));
        });
        self.window.add_action(&lens);
        self.window.add_action(&about);
    }

    /// The page on screen.
    pub fn current(&self) -> Page {
        match self.stack.visible_child_name().as_deref() {
            Some("rules") => Page::Rules,
            Some("review") => Page::Review,
            Some("outcome") => Page::Outcome,
            _ => Page::Overview,
        }
    }

    /// Shows `page`, built from the current state.
    pub fn show(self: &Rc<Self>, page: Page) {
        self.stack.set_visible_child_name(page.name());
        let item = match page {
            Page::Overview => 0,
            Page::Rules => 1,
            Page::Review | Page::Outcome => gtk::INVALID_LIST_POSITION,
        };
        self.sidebar.set_selected(item);
        self.refresh();
    }

    /// The draft as the running configuration, parsed, when one runs.
    pub fn running_draft(&self) -> Option<Draft> {
        let running = self.running.borrow();
        let text = running.as_ref().ok()?.config_text.as_ref()?;
        Draft::parse(text).ok()
    }

    /// What applying the draft changes.
    pub fn changes(&self) -> Changes {
        sentence::changes(self.running_draft().as_ref(), &self.draft.borrow())
    }

    /// Reads what runs again and rebuilds every page.
    pub fn reload_running(self: &Rc<Self>) {
        *self.running.borrow_mut() = Running::read(&self.paths).map_err(|e| e.to_string());
        self.refresh();
    }

    /// Rebuilds the pages from the draft and what runs.
    pub fn refresh(self: &Rc<Self>) {
        self.revision.set(self.revision.get().wrapping_add(1));
        let count = self.changes().count();
        let protection = self.running.borrow().as_ref().map(|r| r.protection).ok();
        // While a change waits for confirmation the overview offers keep or go
        // back; before the first apply its own button turns protection on.
        let pending = matches!(protection, Some(Protection::Pending(_)));
        let never = matches!(protection, Some(Protection::Never));
        for (index, banner) in self.banners.iter().enumerate() {
            banner.set_title(&ntr!(
                "{n} change not applied yet",
                "{n} changes not applied yet",
                count,
                n = count
            ));
            banner.set_revealed(count > 0 && !pending && !(never && index == 0));
        }
        match self.current() {
            Page::Overview => self
                .overview_body
                .set_child(Some(&overview::overview_body(self))),
            Page::Rules => self.rules_body.set_child(Some(&rules::rules_body(self))),
            Page::Review => self.review_body.set_child(Some(&review::review_body(self))),
            Page::Outcome => self.outcome_body.set_child(Some(&outcome_body(self))),
        }
    }

    /// Changes the draft with `edit`, then rebuilds the pages.
    pub fn edit(self: &Rc<Self>, edit: impl FnOnce(&mut Draft)) {
        edit(&mut self.draft.borrow_mut());
        self.refresh();
    }

    /// Tells the person something failed, with text they can copy.
    pub fn report(&self, heading: &str, detail: &str) {
        let dialog = adw::AlertDialog::new(Some(heading), None);
        let label = gtk::Label::builder()
            .label(detail)
            .selectable(true)
            .wrap(true)
            .xalign(0.0)
            .css_classes(["monospace"])
            .build();
        dialog.set_extra_child(Some(&label));
        dialog.add_response("close", &tr!("Close"));
        dialog.present(Some(&self.window));
    }

    /// Applies the draft through pkexec and asks to keep it. The same root
    /// process keeps or undoes the change, or undoes it on its own when the
    /// time runs out; what runs afterwards decides the outcome shown.
    pub async fn apply(self: Rc<Self>) {
        self.apply_button.set_sensitive(false);
        let text = self.draft.borrow().text();
        let started = PendingApply::start(&text).await;
        self.reload_running();
        let pending = match started {
            Ok(pending) => Rc::new(pending),
            Err(AdminError::Dismissed) => return,
            Err(AdminError::Failed(message)) => {
                self.report(&tr!("The rules were not applied"), &message);
                return;
            }
        };
        let generation = match self.running.borrow().as_ref().map(|r| r.protection) {
            Ok(Protection::Pending(generation)) => Some(generation),
            _ => None,
        };
        let seconds = self
            .draft
            .borrow()
            .validate(&self.paths.config)
            .map_or(60, |config| config.guard_timeout);
        let answer = self.ask_to_keep(&pending, seconds).await;
        let result = match answer {
            Some(keep) => pending.answer(keep).await,
            None => pending.finished().await,
        };
        self.reload_running();
        let kept = generation.is_some_and(|generation| {
            matches!(
                self.running.borrow().as_ref().map(|r| r.protection),
                Ok(Protection::Confirmed(confirmed)) if confirmed == generation
            )
        });
        match result {
            Ok(()) if kept => self.finish(Outcome::Kept),
            Ok(()) if answer == Some(false) => self.finish(Outcome::WentBack),
            Ok(()) => self.finish(Outcome::TimedOut),
            Err(AdminError::Failed(message)) if answer == Some(true) => {
                self.report(&tr!("The new rules were not kept"), &message);
            }
            Err(AdminError::Failed(message)) => {
                self.report(&tr!("The previous rules did not come back"), &message);
            }
            Err(AdminError::Dismissed) => self.show(Page::Overview),
        }
    }

    /// The countdown while the change waits: `Some(true)` keeps it,
    /// `Some(false)` goes back, `None` when the time ran out or the command
    /// ended first.
    async fn ask_to_keep(
        self: &Rc<Self>,
        pending: &Rc<PendingApply>,
        seconds: u32,
    ) -> Option<bool> {
        let dialog = adw::AlertDialog::new(
            Some(&tr!("Keep the new rules?")),
            Some(&tr!(
                "If you do not answer, the previous rules come back on their own."
            )),
        );
        let progress = gtk::ProgressBar::builder().fraction(1.0).build();
        let left = gtk::Label::builder()
            .css_classes(["numeric", "dimmed"])
            .build();
        let extra = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .build();
        extra.append(&progress);
        extra.append(&left);
        dialog.set_extra_child(Some(&extra));
        dialog.add_responses(&[
            ("back", &tr!("Go back to the previous rules")),
            ("keep", &tr!("Keep the new rules")),
        ]);
        dialog.set_response_appearance("keep", adw::ResponseAppearance::Suggested);
        // Only an answer, the countdown or the command's end closes it.
        dialog.set_can_close(false);
        let remaining = Rc::new(Cell::new(seconds));
        let show = {
            let (progress, left, remaining) = (progress.clone(), left.clone(), remaining.clone());
            move || {
                let n = remaining.get();
                left.set_label(&ntr!(
                    "The previous rules come back in {n} second",
                    "The previous rules come back in {n} seconds",
                    n,
                    n = n
                ));
                progress.set_fraction(f64::from(n) / f64::from(seconds.max(1)));
            }
        };
        show();
        let ticking = {
            let dialog = dialog.downgrade();
            let remaining = remaining.clone();
            glib::timeout_add_seconds_local(1, move || {
                let n = remaining.get().saturating_sub(1);
                remaining.set(n);
                show();
                if n == 0 {
                    if let Some(dialog) = dialog.upgrade() {
                        dialog.force_close();
                    }
                    return glib::ControlFlow::Break;
                }
                glib::ControlFlow::Continue
            })
        };
        let watching = {
            let (dialog, pending) = (dialog.downgrade(), pending.clone());
            glib::spawn_future_local(async move {
                pending.exited().await;
                if let Some(dialog) = dialog.upgrade() {
                    dialog.force_close();
                }
            })
        };
        let response = dialog.clone().choose_future(Some(&self.window)).await;
        watching.abort();
        if remaining.get() > 0 {
            ticking.remove();
        }
        let answer = match response.as_str() {
            "keep" => Some(true),
            "back" => Some(false),
            _ => None,
        };
        // A dialog that refuses to close stays open after an answer too.
        if answer.is_some() {
            dialog.force_close();
        }
        answer
    }

    fn finish(self: &Rc<Self>, outcome: Outcome) {
        self.outcome.set(outcome);
        self.reload_running();
        self.show(Page::Outcome);
    }
}

fn outcome_body(ui: &Rc<Ui>) -> gtk::Widget {
    let (icon, kind, title, description) = match ui.outcome.get() {
        Outcome::Kept => (
            "emblem-ok-symbolic",
            "good",
            tr!("New rules kept"),
            tr!("They stay in effect after a restart."),
        ),
        Outcome::WentBack => (
            "edit-undo-symbolic",
            "good",
            tr!("The previous rules are back"),
            // The undone change can come from the command line, with no edits here.
            if ui.changes().count() > 0 {
                tr!("Your edits are still here: review them and apply again when you are ready.")
            } else {
                tr!("They stay in effect after a restart.")
            },
        ),
        Outcome::TimedOut => (
            "dialog-warning-symbolic",
            "warn",
            tr!("The previous rules came back"),
            tr!(
                "Nobody confirmed the new rules in time, so nothing was kept. Your edits are still here."
            ),
        ),
    };
    let button = gtk::Button::builder()
        .label(tr!("See the overview"))
        .css_classes(["pill"])
        .halign(gtk::Align::Center)
        .build();
    let weak = Rc::downgrade(ui);
    button.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.show(Page::Overview);
        }
    });
    adw::StatusPage::builder()
        .icon_name(icon)
        .title(title)
        .description(description)
        .css_classes([kind])
        .child(&button)
        .vexpand(true)
        .build()
        .upcast()
}
