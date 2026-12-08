//! The wallet password in the window: the fields that set one, the lock screen, locking after
//! idle time, the Security section of Settings and showing the recovery words again.

use super::App;
use crate::engine::{self, LOCK_MINUTES};
use crate::kit::{self, Tone, mono, mono_strong, pal};
use eframe::egui::{self, RichText};
use nothings_chain::vault::MIN_PASSWORD_CHARS;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// How long the recovery words stay on screen once shown.
const PHRASE_ON_SCREEN: Duration = Duration::from_secs(90);

/// A new password typed twice.
#[derive(Default)]
pub(super) struct NewPassword {
    pub pw: Zeroizing<String>,
    pub again: Zeroizing<String>,
}

impl NewPassword {
    /// What the two fields add up to: no password, a good one, or why not yet.
    pub fn result(&self, ru: bool) -> Result<Option<&str>, String> {
        if self.pw.is_empty() && self.again.is_empty() {
            return Ok(None);
        }
        if self.pw.chars().count() < MIN_PASSWORD_CHARS {
            return Err(if ru {
                format!("Слишком короткий: нужно хотя бы {MIN_PASSWORD_CHARS} символов.")
            } else {
                format!("Too short: use at least {MIN_PASSWORD_CHARS} characters.")
            });
        }
        if *self.pw != *self.again {
            return Err((if ru { "Пароли не совпадают." } else { "The two passwords do not match." }).into());
        }
        Ok(Some(self.pw.as_str()))
    }

    pub fn clear(&mut self) {
        *self = NewPassword::default();
    }

    /// The two fields and what is wrong with them so far.
    pub fn fields(&mut self, ui: &mut egui::Ui, ru: bool, width: f32) {
        let p = pal(ui);
        let t = |en: &'static str, r: &'static str| if ru { r } else { en };
        secret_field(ui, &mut self.pw, width, t("Password", "Пароль"));
        secret_field(ui, &mut self.again, width, t("The same password again", "Тот же пароль ещё раз"));
        if let Err(e) = self.result(ru)
            && !self.again.is_empty()
        {
            ui.label(RichText::new(e).color(p.orange).size(12.5));
        }
    }
}

/// A password field: dots, not letters.
pub(super) fn secret_field(ui: &mut egui::Ui, text: &mut Zeroizing<String>, width: f32, hint: &str) -> egui::Response {
    let h = kit::touch_height(ui);
    ui.add(
        egui::TextEdit::singleline(&mut **text).password(true).desired_width(width).margin(egui::Margin::symmetric(10, ((h - 15.0) / 2.0) as i8)).font(egui::FontId::monospace(13.0)).hint_text(hint),
    )
}

/// Everything about the password the window keeps between frames.
pub(super) struct State {
    /// On the lock screen.
    pub unlock: Zeroizing<String>,
    pub unlock_err: Option<String>,
    /// On the create and restore screens.
    pub setup: NewPassword,
    /// In Settings: the current password, and a new one.
    pub current: Zeroizing<String>,
    pub change: NewPassword,
    pub note: Option<(bool, String)>,
    /// Asked before the words are shown again.
    pub phrase_pw: Zeroizing<String>,
    pub phrase: Option<(Zeroizing<String>, Instant)>,
    pub phrase_err: Option<String>,
    /// The last time the owner touched the window.
    pub active: Instant,
    /// The no-password reminder was dismissed for this session.
    pub banner_hidden: bool,
}

impl Default for State {
    fn default() -> State {
        State {
            unlock: Default::default(),
            unlock_err: None,
            setup: Default::default(),
            current: Default::default(),
            change: Default::default(),
            note: None,
            phrase_pw: Default::default(),
            phrase: None,
            phrase_err: None,
            active: Instant::now(),
            banner_hidden: false,
        }
    }
}

impl State {
    /// Forget everything secret the window holds: typed passwords and shown words.
    pub fn forget(&mut self) {
        let keep = (self.active, self.banner_hidden);
        *self = State::default();
        (self.active, self.banner_hidden) = keep;
    }
}

impl App {
    /// Lock after the idle time, and take shown words off the screen after a while.
    pub(super) fn watch_idle(&mut self, ctx: &egui::Context) {
        let touched = ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving());
        if touched {
            self.sec.active = Instant::now();
        }
        if let Some((_, at)) = &self.sec.phrase
            && at.elapsed() > PHRASE_ON_SCREEN
        {
            self.sec.phrase = None;
        }
        let minutes = self.cfg.lock_minutes;
        if minutes > 0 && self.core.is_some() && engine::wallet_sealed(&self.dir) && engine::is_unlocked(&self.dir) {
            let limit = Duration::from_secs(u64::from(minutes) * 60);
            if self.sec.active.elapsed() >= limit {
                self.lock_now();
            } else {
                ctx.request_repaint_after(limit - self.sec.active.elapsed());
            }
        }
    }

    pub(super) fn lock_now(&mut self) {
        engine::lock_wallet(&self.dir);
        self.sec.forget();
        self.send.forget();
        self.notes.push(super::notify::Kind::Info, self.t("The wallet is locked.", "Кошелёк заблокирован."), String::new());
    }

    /// The screen of a locked wallet: the node keeps running behind it.
    pub(super) fn lock_screen(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let mut go = false;
        ui.add_space((ui.available_height() * 0.18).max(24.0));
        ui.vertical_centered(|ui| {
            ui.set_max_width(400.0);
            kit::icon(ui, crate::icons::LOCK, 40.0, p.muted);
            ui.add_space(20.0);
            ui.label(kit::sans_strong(self.t("The wallet is locked", "Кошелёк заблокирован"), 24.0));
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    self.t(
                        "Type the password to see your coins and send. The node keeps working meanwhile.",
                        "Введите пароль, чтобы видеть монеты и отправлять. Узел тем временем продолжает работать.",
                    ),
                )
                .color(p.muted)
                .size(14.0),
            );
            ui.add_space(20.0);
            let hint = self.t("Password", "Пароль");
            let r = secret_field(ui, &mut self.sec.unlock, 320.0, hint);
            if !r.has_focus() && self.sec.unlock.is_empty() {
                r.request_focus();
            }
            go = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if let Some(e) = &self.sec.unlock_err {
                ui.add_space(4.0);
                ui.label(RichText::new(e).color(p.pink).size(13.0));
            }
            ui.add_space(12.0);
            go |= kit::btn_sized(ui, self.t("Unlock", "Разблокировать"), Tone::Green, !self.sec.unlock.is_empty(), 320.0).clicked();
            ui.add_space(20.0);
            ui.label(
                RichText::new(self.t(
                    "Forgot it? The 24 words restore the wallet: choose another data folder on the first screen and restore there.",
                    "Забыли пароль? Кошелёк восстанавливается по 24 словам: выберите другую папку данных на первом экране и восстановите там.",
                ))
                .color(p.muted)
                .size(12.5),
            );
        });
        if go && !self.sec.unlock.is_empty() {
            match engine::unlock(&self.dir, &self.sec.unlock) {
                Ok(()) => {
                    self.sec.unlock = Default::default();
                    self.sec.unlock_err = None;
                    self.sec.active = Instant::now();
                }
                Err(e) => {
                    self.sec.unlock = Default::default();
                    self.sec.unlock_err = Some(e.text(self.cfg.lang));
                }
            }
        }
    }

    /// A reminder on top of the window while the wallet file has no password. True when the
    /// owner clicked to set one. Hidden for the session once dismissed.
    pub(super) fn password_banner(&mut self, ui: &mut egui::Ui) -> bool {
        if self.sec.banner_hidden || engine::wallet_sealed(&self.dir) || self.net.is_test() {
            return false;
        }
        let p = pal(ui);
        let mut go = false;
        egui::Frame::new().fill(p.orange.gamma_multiply(0.10)).stroke(egui::Stroke::new(1.0, p.orange.gamma_multiply(0.5))).corner_radius(8).inner_margin(egui::Margin::symmetric(16, 12)).show(
            ui,
            |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(kit::sans_strong(self.t("The wallet file has no password.", "У файла кошелька нет пароля."), 14.0));
                    ui.label(RichText::new(self.t("Anyone who opens the data folder can read the 24 words.", "Любой, кто откроет папку данных, прочитает 24 слова.")).color(p.muted).size(13.0));
                    go = kit::btn(ui, self.t("Set a password", "Установить пароль"), Tone::Orange, true).clicked();
                    if kit::btn(ui, self.t("Not now", "Не сейчас"), Tone::Plain, true).clicked() {
                        self.sec.banner_hidden = true;
                    }
                });
            },
        );
        ui.add_space(8.0);
        go
    }

    /// Settings → Security: the password, locking, and the recovery words.
    pub(super) fn security_panel(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let ru = self.ru();
        let lang = self.cfg.lang;
        let sealed = engine::wallet_sealed(&self.dir);
        let width = ui.available_width().min(360.0);
        kit::panel(
            ui,
            Some(self.t("Security", "Безопасность")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 10.0;
                    // The password.
                    ui.label(kit::sans_strong(self.t("Wallet password", "Пароль кошелька"), 15.0));
                    let state = if sealed {
                        (
                            p.green,
                            self.t(
                                "On. The wallet file is encrypted (Argon2id + XChaCha20-Poly1305); a copy of it is no use without the password.",
                                "Включён. Файл кошелька зашифрован (Argon2id + XChaCha20-Poly1305): копия файла бесполезна без пароля.",
                            ),
                        )
                    } else {
                        (
                            p.orange,
                            self.t(
                                "Off. Anyone who can open the data folder can read the 24 words. Set a password.",
                                "Выключен. Любой, кто откроет папку данных, прочитает 24 слова. Установите пароль.",
                            ),
                        )
                    };
                    ui.horizontal_top(|ui| {
                        kit::dot(ui, state.0);
                        ui.add(egui::Label::new(RichText::new(state.1).size(13.0).color(p.muted)).wrap());
                    });
                    if sealed {
                        let hint = self.t("Current password", "Текущий пароль");
                        secret_field(ui, &mut self.sec.current, width, hint);
                    }
                    self.sec.change.fields(ui, ru, width);
                    let wanted = self.sec.change.result(ru);
                    let (set, remove) = ui
                        .horizontal_wrapped(|ui| {
                            let label = if sealed { self.t("Change password", "Сменить пароль") } else { self.t("Set password", "Установить пароль") };
                            let ok = matches!(wanted, Ok(Some(_))) && (!sealed || !self.sec.current.is_empty());
                            let set = kit::btn(ui, label, Tone::Green, ok).clicked();
                            let remove = sealed && kit::btn(ui, self.t("Remove password", "Снять пароль"), Tone::Pink, !self.sec.current.is_empty()).clicked();
                            (set, remove)
                        })
                        .inner;
                    if set || remove {
                        let new = if remove { None } else { wanted.ok().flatten().map(str::to_string) };
                        let r = engine::set_password(&self.dir, &self.sec.current, new.as_deref());
                        self.sec.note = Some(match r {
                            Ok(()) if remove => (false, self.t("The password is removed. The wallet file is plain text again.", "Пароль снят. Файл кошелька снова не зашифрован.").into()),
                            Ok(()) if sealed => (false, self.t("The password is changed.", "Пароль изменён.").into()),
                            Ok(()) => (
                                false,
                                self.t(
                                    "The password is set. Keep it safe: without it only the 24 words open the wallet.",
                                    "Пароль установлен. Храните его надёжно: без него кошелёк откроют только 24 слова.",
                                )
                                .into(),
                            ),
                            Err(e) => (true, e.text(lang)),
                        });
                        if matches!(self.sec.note, Some((false, _))) {
                            self.sec.current = Default::default();
                            self.sec.change.clear();
                        }
                    }
                    if let Some((err, text)) = &self.sec.note {
                        ui.label(RichText::new(text).color(if *err { p.pink } else { p.green }).size(12.5));
                    }
                    kit::hline(ui);
                    // Locking.
                    ui.label(kit::sans_strong(self.t("Lock after idle time", "Блокировать при простое"), 15.0));
                    let names: Vec<(u32, String)> = LOCK_MINUTES.iter().map(|m| (*m, if *m == 0 { self.t("never", "никогда").to_string() } else { format!("{m} {}", self.t("min", "мин")) })).collect();
                    let opts: Vec<(u32, &str, bool)> = names.iter().map(|(m, n)| (*m, n.as_str(), sealed)).collect();
                    ui.horizontal_wrapped(|ui| {
                        if kit::seg(ui, &mut self.cfg.lock_minutes, &opts) {
                            self.cfg.save(&self.dir);
                        }
                        if sealed && kit::btn(ui, self.t("Lock now", "Заблокировать сейчас"), Tone::Plain, true).clicked() {
                            self.lock_now();
                        }
                    });
                    if !sealed {
                        ui.label(RichText::new(self.t("Works once the wallet has a password.", "Работает, когда у кошелька есть пароль.")).color(p.muted).size(12.5));
                    }
                    kit::hline(ui);
                    // The words.
                    ui.label(kit::sans_strong(self.t("Recovery phrase", "Фраза восстановления"), 15.0));
                    ui.label(
                        RichText::new(self.t(
                            "The 24 words restore this wallet anywhere. Show them only where nobody can see the screen.",
                            "24 слова восстанавливают кошелёк где угодно. Показывайте их, только когда экран никто не видит.",
                        ))
                        .color(p.muted)
                        .size(13.0),
                    );
                    if let Some((words, at)) = &self.sec.phrase {
                        let left = PHRASE_ON_SCREEN.saturating_sub(at.elapsed()).as_secs();
                        phrase_grid(ui, words);
                        ui.horizontal(|ui| {
                            if kit::btn(ui, self.t("Hide", "Скрыть"), Tone::Plain, true).clicked() {
                                self.sec.phrase = None;
                            }
                            ui.label(RichText::new(if ru { format!("Скроется сама через {left} с") } else { format!("Hides itself in {left} s") }).color(p.muted).size(12.0));
                        });
                    } else {
                        let mut show = false;
                        ui.horizontal_wrapped(|ui| {
                            if sealed {
                                let hint = self.t("Password", "Пароль");
                                let r = secret_field(ui, &mut self.sec.phrase_pw, width.min(240.0), hint);
                                show = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            }
                            show |= kit::btn(ui, self.t("Show the 24 words", "Показать 24 слова"), Tone::Orange, !sealed || !self.sec.phrase_pw.is_empty()).clicked();
                        });
                        if show {
                            match engine::show_phrase(&self.dir, &self.sec.phrase_pw) {
                                Ok(words) => {
                                    self.sec.phrase = Some((words, Instant::now()));
                                    self.sec.phrase_err = None;
                                }
                                Err(e) => self.sec.phrase_err = Some(e.text(lang)),
                            }
                            self.sec.phrase_pw = Default::default();
                        }
                        if let Some(e) = &self.sec.phrase_err {
                            ui.label(RichText::new(e).color(p.pink).size(12.5));
                        }
                    }
                })
            },
        );
    }
}

/// The 24 words in numbered columns.
pub(super) fn phrase_grid(ui: &mut egui::Ui, phrase: &str) {
    let cols = if ui.available_width() < 420.0 { 2 } else { 4 };
    egui::Grid::new(ui.next_auto_id()).num_columns(cols * 2).spacing([16.0, 10.0]).show(ui, |ui| {
        for (i, w) in phrase.split_whitespace().enumerate() {
            ui.label(mono(format!("{:>2}", i + 1), 11.5).color(pal(ui).muted));
            ui.label(mono_strong(w, 14.0));
            if i % cols == cols - 1 {
                ui.end_row();
            }
        }
    });
}
