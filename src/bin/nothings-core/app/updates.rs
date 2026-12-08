//! New releases in the window: the question whether to look for them, the check in the
//! background, the banner when one is out, and the Updates section of Settings.

use super::{App, UpdateState};
use crate::kit::{self, Tone, mono, pal};
use crate::update::{self, Release};
use eframe::egui::{self, RichText};
use std::time::Instant;

impl App {
    /// Start a check when one is due: at start, then once a day, if the owner agreed.
    pub(super) fn watch_updates(&mut self, ctx: &egui::Context) {
        if self.cfg.check_updates != Some(true) {
            return;
        }
        let due = self.update_at.is_none_or(|t| t.elapsed() >= update::EVERY);
        if due {
            self.check_updates_now(ctx);
        }
    }

    pub(super) fn check_updates_now(&mut self, ctx: &egui::Context) {
        {
            let mut st = self.update.lock().unwrap();
            if matches!(*st, UpdateState::Checking) {
                return;
            }
            *st = UpdateState::Checking;
        }
        self.update_at = Some(Instant::now());
        let (slot, ctx) = (self.update.clone(), ctx.clone());
        std::thread::spawn(move || {
            let r = match update::check(update::current()) {
                Ok(Some(rel)) => UpdateState::Found(rel),
                Ok(None) => UpdateState::UpToDate(crate::engine::now()),
                Err(e) => UpdateState::Failed(e),
            };
            *slot.lock().unwrap() = r;
            ctx.request_repaint();
        });
    }

    pub(super) fn found_release(&self) -> Option<Release> {
        match &*self.update.lock().unwrap() {
            UpdateState::Found(r) => Some(r.clone()),
            _ => None,
        }
    }

    /// Asked once: may the app look for new versions on GitHub?
    pub(super) fn update_question(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let mut answer = None;
        egui::Frame::new().fill(p.raise).stroke(egui::Stroke::new(1.0, p.line)).corner_radius(8).inner_margin(egui::Margin::symmetric(16, 12)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(kit::sans_strong(self.t("Check for new versions?", "Проверять новые версии?"), 14.0));
                ui.label(
                    RichText::new(self.t(
                        "Once a day the app asks GitHub for the latest release and tells you when one is out. GitHub sees your IP address; nothing is installed by itself.",
                        "Раз в день приложение спрашивает у GitHub последний релиз и сообщает о новом. GitHub видит ваш IP-адрес; само ничего не устанавливается.",
                    ))
                    .color(p.muted)
                    .size(13.0),
                );
                if kit::btn(ui, self.t("Yes, check", "Да, проверять"), Tone::Green, true).clicked() {
                    answer = Some(true);
                }
                if kit::btn(ui, self.t("No", "Нет"), Tone::Plain, true).clicked() {
                    answer = Some(false);
                }
            });
        });
        ui.add_space(8.0);
        if let Some(a) = answer {
            self.cfg.check_updates = Some(a);
            self.cfg.save(&self.dir);
        }
    }

    /// A new release is out.
    pub(super) fn update_banner(&mut self, ui: &mut egui::Ui) {
        let Some(r) = self.found_release() else { return };
        let p = pal(ui);
        let (mut open, mut skip) = (false, false);
        egui::Frame::new().fill(p.green.gamma_multiply(0.10)).stroke(egui::Stroke::new(1.0, p.green.gamma_multiply(0.5))).corner_radius(8).inner_margin(egui::Margin::symmetric(16, 12)).show(
            ui,
            |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let title = if self.ru() { format!("Вышла версия {}", r.version) } else { format!("Version {} is out", r.version) };
                    ui.label(kit::sans_strong(title, 14.0));
                    ui.label(RichText::new(if self.ru() { format!("У вас {}.", update::current()) } else { format!("You have {}.", update::current()) }).color(p.muted).size(13.0));
                    open = kit::btn(ui, self.t("Open the release page", "Открыть страницу релиза"), Tone::Green, true).clicked();
                    skip = kit::btn(ui, self.t("Skip this version", "Пропустить версию"), Tone::Plain, true).clicked();
                });
            },
        );
        ui.add_space(8.0);
        if open {
            update::open_page(&r.url);
        }
        if skip {
            self.cfg.skip_version = r.version.clone();
            self.cfg.save(&self.dir);
        }
    }

    /// Settings → Updates.
    pub(super) fn updates_panel(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let ru = self.ru();
        let mut check = false;
        let mut on = self.cfg.check_updates.unwrap_or(false);
        let mut changed = false;
        let opts = [(false, self.t("Off", "Выкл."), true), (true, self.t("Once a day", "Раз в день"), true)];
        let state = match &*self.update.lock().unwrap() {
            UpdateState::Idle => (p.muted, self.t("Not checked yet.", "Ещё не проверялось.").to_string(), None),
            UpdateState::Checking => (p.muted, self.t("Checking…", "Проверка…").to_string(), None),
            UpdateState::UpToDate(t) => (
                p.green,
                if ru {
                    format!("Это последняя версия (проверено {} UTC).", crate::engine::time_text(*t))
                } else {
                    format!("This is the latest version (checked {} UTC).", crate::engine::time_text(*t))
                },
                None,
            ),
            UpdateState::Found(r) => (p.green, if ru { format!("Вышла версия {}.", r.version) } else { format!("Version {} is out.", r.version) }, Some(r.clone())),
            UpdateState::Failed(e) => (
                p.orange,
                if ru {
                    format!("Не удалось проверить: {e}. Проверьте подключение к интернету.")
                } else {
                    format!("Could not check: {e}. Check the internet connection.")
                },
                None,
            ),
        };
        kit::panel(
            ui,
            Some(self.t("Updates", "Обновления")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    Self::setting(
                        ui,
                        self.t("Look for new versions", "Искать новые версии"),
                        self.t(
                            "Asks GitHub for the latest release of Nothings. Nothing is downloaded or installed by itself.",
                            "Спрашивает у GitHub последний релиз Nothings. Само ничего не скачивается и не устанавливается.",
                        ),
                        |ui| changed = kit::seg(ui, &mut on, &opts),
                    );
                    kit::hline(ui);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(self.t("This version", "Эта версия")).color(p.muted).size(13.0));
                        ui.label(mono(update::current(), 13.0));
                    });
                    ui.label(RichText::new(&state.1).color(state.0).size(13.0));
                    if let Some(r) = &state.2 {
                        if !r.title.is_empty() {
                            ui.label(kit::sans_strong(&r.title, 14.0));
                        }
                        if !r.notes.is_empty() {
                            egui::ScrollArea::vertical().id_salt("release-notes").max_height(160.0).show(ui, |ui| {
                                ui.add(egui::Label::new(RichText::new(&r.notes).size(12.5).color(p.muted)).wrap());
                            });
                        }
                        if kit::btn(ui, self.t("Open the release page", "Открыть страницу релиза"), Tone::Green, true).clicked() {
                            update::open_page(&r.url);
                        }
                    }
                    check = kit::btn(ui, self.t("Check now", "Проверить сейчас"), Tone::Plain, true).clicked();
                })
            },
        );
        if changed {
            self.cfg.check_updates = Some(on);
            self.cfg.save(&self.dir);
        }
        if check {
            self.check_updates_now(ui.ctx());
        }
    }
}
