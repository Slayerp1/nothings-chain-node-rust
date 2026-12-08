//! The Contracts section of the Wallet tab: shared (multisig) addresses, time-locked savings
//! and hash-time-locked swaps, and the payments their owners pass around to sign.

use super::{App, NARROW, WIDE, short};
use crate::contracts::{self, Kind, Payee, PstView, SavingsLock};
use crate::engine::{self, Core, coins};
use crate::kit::{self, Tone, caps, col, mono, mono_strong, pal};
use eframe::egui::{self, RichText};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum View {
    #[default]
    List,
    New,
    Sign,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Until {
    #[default]
    Blocks,
    Height,
    Date,
}

/// A payment from one contract being filled in.
#[derive(Default)]
pub(super) struct Spend {
    address: String,
    branch: usize,
    to: String,
    amount: String,
    secret: String,
    memo: String,
}

pub(super) struct State {
    view: View,
    kind: Kind,
    name: String,
    need: String,
    keys: String,
    with_me: bool,
    until: Until,
    until_value: String,
    paying: bool,
    partner: String,
    hash: String,
    blocks: String,
    import_name: String,
    import_text: String,
    spend: Option<Spend>,
    pst: Option<PstView>,
    pst_in: String,
    merge_in: String,
    confirm_send: bool,
    confirm_remove: Option<String>,
    renaming: Option<(String, String)>,
    my_key: Option<String>,
    copied: Option<String>,
    /// When a swap secret was put in the clipboard: it is cleared again after
    /// `SECRET_IN_CLIPBOARD`, so that it is not pasted somewhere else by mistake later.
    secret_copied: Option<std::time::Instant>,
    /// Outcome of the last action: (is_error, text).
    note: Option<(bool, String)>,
}

impl Default for State {
    fn default() -> Self {
        State {
            view: View::List,
            kind: Kind::Shared,
            name: String::new(),
            need: "2".into(),
            keys: String::new(),
            with_me: true,
            until: Until::Blocks,
            until_value: String::new(),
            paying: true,
            partner: String::new(),
            hash: String::new(),
            blocks: "144".into(),
            import_name: String::new(),
            import_text: String::new(),
            spend: None,
            pst: None,
            pst_in: String::new(),
            merge_in: String::new(),
            confirm_send: false,
            confirm_remove: None,
            renaming: None,
            my_key: None,
            copied: None,
            secret_copied: None,
            note: None,
        }
    }
}

/// How long a copied swap secret stays in the clipboard.
pub(super) const SECRET_IN_CLIPBOARD: std::time::Duration = std::time::Duration::from_secs(60);

impl State {
    /// Clear the clipboard once a copied swap secret has been there long enough. Called on
    /// every frame, whatever tab is open.
    pub(super) fn forget_secret(&mut self, ctx: &egui::Context) {
        if let Some(t) = self.secret_copied {
            match SECRET_IN_CLIPBOARD.checked_sub(t.elapsed()) {
                Some(left) if !left.is_zero() => ctx.request_repaint_after(left),
                _ => {
                    ctx.copy_text(String::new());
                    self.secret_copied = None;
                    self.copied = None;
                }
            }
        }
    }
}

/// A pasting field of `rows` lines that scrolls rather than growing: keys and payments are
/// thousands of characters long.
fn multiline(ui: &mut egui::Ui, id: &str, text: &mut String, rows: usize, hint: &str) -> egui::Response {
    let h = rows as f32 * 15.0 + 18.0;
    egui::ScrollArea::vertical()
        .id_salt(id)
        .max_height(h)
        .show(ui, |ui| ui.add(egui::TextEdit::multiline(text).desired_rows(rows).desired_width(f32::INFINITY).font(egui::FontId::monospace(11.0)).margin(egui::Margin::same(8)).hint_text(hint)))
        .inner
}

fn note_line(ui: &mut egui::Ui, note: &Option<(bool, String)>) {
    let p = pal(ui);
    if let Some((is_err, text)) = note {
        ui.label(RichText::new(text).color(if *is_err { p.pink } else { p.green }));
    }
}

impl App {
    pub(super) fn contracts_tab(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let ru = self.ru();
        let items = [
            (View::List, if ru { "Мои контракты" } else { "My contracts" }, true),
            (View::New, if ru { "Создать" } else { "Create" }, true),
            (View::Sign, if ru { "Подписать и отправить" } else { "Sign and send" }, true),
        ];
        ui.horizontal_wrapped(|ui| {
            if kit::seg(ui, &mut self.con.view, &items) {
                self.con.note = None;
                self.con.confirm_send = false;
            }
            if let Some(v) = &self.con.pst
                && self.con.view != View::Sign
            {
                ui.add_space(8.0);
                let text = if ru { format!("платёж ждёт подписей: {}", v.missing) } else { format!("a payment waits for {} signature(s)", v.missing) };
                ui.label(mono(text, 12.0).color(pal(ui).orange));
            }
        });
        let wide = ui.available_width() >= WIDE;
        match self.con.view {
            View::List => {
                if wide {
                    ui.columns(2, |c| {
                        self.contract_list(&mut c[0], core, s);
                        self.my_key_panel(&mut c[1], core);
                        self.import_panel(&mut c[1], core);
                    });
                } else {
                    self.contract_list(ui, core, s);
                    self.my_key_panel(ui, core);
                    self.import_panel(ui, core);
                }
            }
            View::New => {
                if wide {
                    ui.columns(2, |c| {
                        self.create_panel(&mut c[0], core, s);
                        self.my_key_panel(&mut c[1], core);
                        self.safety_panel(&mut c[1]);
                    });
                } else {
                    self.create_panel(ui, core, s);
                    self.my_key_panel(ui, core);
                    self.safety_panel(ui);
                }
            }
            View::Sign => self.sign_panel(ui, core),
        }
    }

    // ── the list ──

    fn contract_list(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        let ru = self.ru();
        if s.contracts.is_empty() {
            kit::panel(
                ui,
                Some(if ru { "Контракты" } else { "Contracts" }),
                |_| {},
                |ui| {
                    kit::pad(ui, |ui| {
                        ui.label(kit::muted(
                            ui,
                            if ru {
                                "Пока нет ни одного. Создайте общий адрес с партнёрами, накопления с замком по времени или обмен с хеш-замком, либо добавьте контракт, который прислал партнёр."
                            } else {
                                "None yet. Create a shared address with partners, savings locked until a date, or a hash-locked swap, or add one a partner sent you."
                            },
                        ));
                        if kit::btn(ui, if ru { "Создать" } else { "Create" }, Tone::Green, true).clicked() {
                            self.con.view = View::New;
                        }
                    });
                },
            );
            return;
        }
        note_line(ui, &self.con.note);
        let mut act: Option<(u8, String)> = None; // 0 copy address, 1 copy text, 2 spend, 3 remove ask, 4 remove, 5 copy secret, 6 rename
        for c in &s.contracts {
            let kind = match (c.kind, ru) {
                (Kind::Shared, false) => "shared",
                (Kind::Shared, true) => "общий",
                (Kind::Savings, false) => "savings",
                (Kind::Savings, true) => "накопления",
                (Kind::Htlc, false) => "swap",
                (Kind::Htlc, true) => "обмен",
            };
            let balance = coins(c.balance);
            kit::panel(
                ui,
                Some(&c.name),
                |ui| {
                    ui.label(mono_strong(format!("{balance} NTH"), 12.5).color(if c.balance > 0 { p.green } else { p.muted }));
                    kit::tag(ui, kind, if c.kind == Kind::Htlc { p.yellow } else { p.orange });
                },
                |ui| {
                    kit::pad(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.add(egui::Label::new(mono(&c.address, 12.5)).wrap());
                        for (i, b) in c.branches.iter().enumerate() {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(mono(if c.branches.len() > 1 { format!("{}.", i + 1) } else { "·".into() }, 12.0).color(p.muted));
                                ui.label(RichText::new(if ru { &b.ru } else { &b.en }).size(12.0));
                                let ready = if ru { format!("доступно {}", coins(b.ready)) } else { format!("ready {}", coins(b.ready)) };
                                ui.label(mono(ready, 12.0).color(if b.ready > 0 && b.mine > 0 { p.green } else { p.muted }));
                            });
                        }
                        if c.pending > 0 {
                            ui.label(mono(format!("{} {} NTH", if ru { "уже тратится:" } else { "being spent:" }, coins(c.pending)), 12.0).color(p.orange));
                        }
                        if let Some(h) = &c.hash {
                            ui.label(mono(format!("{} {}", if ru { "хеш:" } else { "hash:" }, short(h, 12)), 12.0).color(p.muted)).on_hover_text(h);
                            match &c.secret {
                                Some(_) => {
                                    ui.label(RichText::new(if ru { "Секрет известен этому кошельку." } else { "This wallet knows the secret." }).color(p.green).size(12.5));
                                }
                                None => {
                                    ui.label(
                                        RichText::new(if ru {
                                            "Секрет пока неизвестен: он появится в цепочке, когда партнёр заберёт свои монеты. Кошелёк подхватит его и, если монеты здесь ваши, сам заберёт их, пока Nothings Core запущен."
                                        } else {
                                            "The secret is not known yet: it appears on the chain when the partner claims theirs. The wallet picks it up and, if the coins here are yours to claim, claims them by itself while Nothings Core is running."
                                        })
                                        .color(p.muted)
                                        .size(12.5),
                                    );
                                }
                            }
                        }
                        if let Some((addr, name)) = &mut self.con.renaming
                            && *addr == c.address
                        {
                            ui.horizontal(|ui| {
                                kit::field(ui, name, 220.0, "");
                                if kit::btn(ui, if ru { "Сохранить" } else { "Save" }, Tone::Green, true).clicked() {
                                    act = Some((6, c.address.clone()));
                                }
                            });
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let can_spend = c.branches.iter().any(|b| b.mine > 0) && c.balance > 0;
                            if kit::btn(ui, if ru { "Потратить" } else { "Spend" }, Tone::Green, can_spend).clicked() {
                                act = Some((2, c.address.clone()));
                            }
                            let copied = self.con.copied.as_deref() == Some(c.address.as_str());
                            if kit::btn(
                                ui,
                                if copied {
                                    "✓"
                                } else if ru {
                                    "Копировать адрес"
                                } else {
                                    "Copy address"
                                },
                                Tone::Plain,
                                true,
                            )
                            .clicked()
                            {
                                act = Some((0, c.address.clone()));
                            }
                            let copied_text = self.con.copied.as_deref() == Some(c.text.as_str());
                            if kit::btn(
                                ui,
                                if copied_text {
                                    "✓"
                                } else if ru {
                                    "Текст для партнёров"
                                } else {
                                    "Text for partners"
                                },
                                Tone::Orange,
                                true,
                            )
                            .on_hover_text(if ru {
                                "Партнёры добавляют этот текст у себя, чтобы видеть баланс и подписывать"
                            } else {
                                "Partners add this text to watch the balance and sign"
                            })
                            .clicked()
                            {
                                act = Some((1, c.text.clone()));
                            }
                            if let Some(sec) = &c.secret
                                && kit::btn(
                                    ui,
                                    if self.con.copied.as_deref() == Some(sec.as_str()) {
                                        "✓"
                                    } else if ru {
                                        "Копировать секрет"
                                    } else {
                                        "Copy secret"
                                    },
                                    Tone::Plain,
                                    true,
                                )
                                .clicked()
                            {
                                act = Some((5, sec.clone()));
                            }
                            if kit::btn(ui, if ru { "Имя" } else { "Rename" }, Tone::Plain, true).clicked() {
                                self.con.renaming = Some((c.address.clone(), c.name.clone()));
                            }
                            if self.con.confirm_remove.as_deref() == Some(c.address.as_str()) {
                                if kit::btn(ui, if ru { "Точно убрать" } else { "Really remove" }, Tone::Pink, true).clicked() {
                                    act = Some((4, c.address.clone()));
                                }
                            } else if kit::btn(ui, if ru { "Убрать" } else { "Remove" }, Tone::Plain, true)
                                .on_hover_text(if ru {
                                    "Только из списка: монеты остаются по адресу, контракт можно добавить снова по его тексту"
                                } else {
                                    "From the list only: the coins stay at the address, and its text adds it back"
                                })
                                .clicked()
                            {
                                act = Some((3, c.address.clone()));
                            }
                        });
                    });
                    if self.con.spend.as_ref().is_some_and(|sp| sp.address == c.address) {
                        kit::hline(ui);
                        self.spend_form(ui, core, c);
                    }
                },
            );
            ui.add_space(4.0);
        }
        match act {
            Some((5, text)) => {
                ui.ctx().copy_text(text.clone());
                self.con.copied = Some(text);
                self.con.secret_copied = Some(std::time::Instant::now());
                let secs = SECRET_IN_CLIPBOARD.as_secs();
                self.con.note = Some((
                    false,
                    if ru {
                        format!("Секрет скопирован. Вставьте его только туда, где он нужен для обмена: через {secs} секунд буфер обмена будет очищен.")
                    } else {
                        format!("The secret is copied. Paste it only where the swap needs it: the clipboard is cleared in {secs} seconds.")
                    },
                ));
            }
            Some((0 | 1, text)) => {
                ui.ctx().copy_text(text.clone());
                self.con.copied = Some(text);
            }
            Some((2, a)) => {
                let branch = s
                    .contracts
                    .iter()
                    .find(|c| c.address == a)
                    .and_then(|c| c.branches.iter().position(|b| b.mine > 0 && b.ready > 0).or_else(|| c.branches.iter().position(|b| b.mine > 0)))
                    .unwrap_or(0);
                self.con.spend = Some(Spend { address: a, branch, ..Spend::default() });
            }
            Some((3, a)) => self.con.confirm_remove = Some(a),
            Some((4, a)) => {
                self.con.confirm_remove = None;
                self.con.note = Some(match core.remove_contract(&a) {
                    Ok(()) => (false, if ru { "Контракт убран из списка.".into() } else { "Removed from the list.".into() }),
                    Err(e) => (true, e.text(self.cfg.lang)),
                });
            }
            Some((6, a)) => {
                let name = self.con.renaming.take().map(|r| r.1).unwrap_or_default();
                if let Err(e) = core.rename_contract(&a, &name) {
                    self.con.note = Some((true, e.text(self.cfg.lang)));
                }
            }
            _ => {}
        }
    }

    fn spend_form(&mut self, ui: &mut egui::Ui, core: &Core, c: &contracts::ContractRow) {
        let p = pal(ui);
        let ru = self.ru();
        let hint = super::address_hint(self.net);
        let Some(sp) = self.con.spend.as_mut() else { return };
        let mut go = None;
        kit::pad(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            let w = ui.available_width();
            if c.branches.len() > 1 {
                ui.label(caps(ui, if ru { "Способ" } else { "Way to spend" }));
                for (i, b) in c.branches.iter().enumerate() {
                    let text = format!("{}. {}", i + 1, if ru { &b.ru } else { &b.en });
                    ui.radio_value(&mut sp.branch, i, RichText::new(text).size(12.0));
                }
                ui.add_space(4.0);
            }
            let branch = c.branches.get(sp.branch);
            ui.label(caps(ui, if ru { "Кому" } else { "To" }));
            kit::field(ui, &mut sp.to, w, hint);
            ui.label(caps(ui, if ru { "Сумма, NTH" } else { "Amount, NTH" }));
            kit::field(ui, &mut sp.amount, 200.0_f32.min(w), "0.0");
            if branch.is_some_and(|b| b.hashlock) && c.secret.is_none() {
                ui.label(caps(ui, if ru { "Секрет (64 hex)" } else { "Secret (64 hex)" }));
                kit::field(ui, &mut sp.secret, w, "");
            }
            ui.label(caps(ui, if ru { "Заметка (необязательно, публична)" } else { "Note (optional, public)" }));
            kit::field(ui, &mut sp.memo, w, "");
            ui.add_space(6.0);
            if let Some(b) = branch
                && b.need as usize > b.mine
            {
                let text = if ru {
                    format!("Нужно подписей: {}, ваших: {}. Кошелёк подпишет своей частью, а текст платежа вы передадите остальным.", b.need, b.mine)
                } else {
                    format!("Needs {} signature(s), {} of them yours. The wallet signs its part; you pass the payment text on to the others.", b.need, b.mine)
                };
                ui.label(RichText::new(text).color(p.muted).size(12.5));
            }
            ui.horizontal(|ui| {
                if kit::btn(ui, if ru { "Подготовить и подписать" } else { "Prepare and sign" }, Tone::Green, branch.is_some()).clicked() {
                    go = Some(true);
                }
                if kit::btn(ui, if ru { "Отмена" } else { "Cancel" }, Tone::Plain, true).clicked() {
                    go = Some(false);
                }
            });
        });
        match go {
            Some(true) => {
                let sp = self.con.spend.as_ref().expect("form");
                match core.contract_send(&sp.address, sp.branch, &sp.to, &sp.amount, &sp.secret, &sp.memo) {
                    Ok(v) => {
                        self.con.pst = Some(v);
                        self.con.spend = None;
                        self.con.view = View::Sign;
                        self.con.confirm_send = false;
                        self.con.note = None;
                    }
                    Err(e) => self.con.note = Some((true, e.text(self.cfg.lang))),
                }
            }
            Some(false) => self.con.spend = None,
            None => {}
        }
    }

    // ── keys and import ──

    fn my_key_panel(&mut self, ui: &mut egui::Ui, core: &Core) {
        let p = pal(ui);
        let ru = self.ru();
        if self.con.my_key.is_none() {
            match core.my_key_text() {
                Ok(k) => self.con.my_key = Some(k),
                Err(e) => self.con.note = Some((true, e.text(self.cfg.lang))),
            }
        }
        let Some(key) = self.con.my_key.clone() else { return };
        let copied = self.con.copied.as_deref() == Some(key.as_str());
        let mut copy = false;
        kit::panel(
            ui,
            Some(if ru { "Ваш ключ для контрактов" } else { "Your key for contracts" }),
            |ui| {
                copy = kit::btn(
                    ui,
                    if copied {
                        "✓"
                    } else if ru {
                        "Копировать"
                    } else {
                        "Copy"
                    },
                    if copied { Tone::Green } else { Tone::Orange },
                    true,
                )
                .clicked();
            },
            |ui| {
                kit::pad(ui, |ui| {
                    ui.label(mono(format!("{}…{}", &key[..32], &key[key.len() - 12..]), 12.5)).on_hover_text(format!("{} {}", key.len(), if ru { "символов" } else { "characters" }));
                    ui.label(RichText::new(if ru {
                    "Отправьте его партнёрам, чтобы они включили вас в общий адрес или обмен. Это открытый ключ: потратить им ничего нельзя. В нём две половины, обе устойчивы к квантовому компьютеру: ML-DSA-87 (решётки) и SLH-DSA (только хеш-функция). Подпись нужна от обеих, поэтому взлом одной из них сам по себе ничего не открывает."
                } else {
                    "Send it to partners so they can put you in a shared address or a swap. It is a public key: nothing can be spent with it. It has two halves, both safe against quantum computers: ML-DSA-87 (lattices) and SLH-DSA (nothing but a hash function). Both must sign, so breaking one of them opens nothing on its own."
                })
                .color(p.muted)
                .size(12.5));
                });
            },
        );
        if copy {
            ui.ctx().copy_text(key.clone());
            self.con.copied = Some(key);
        }
        ui.add_space(4.0);
    }

    fn import_panel(&mut self, ui: &mut egui::Ui, core: &Core) {
        let p = pal(ui);
        let ru = self.ru();
        let mut add = false;
        kit::panel(
            ui,
            Some(if ru { "Добавить контракт партнёра" } else { "Add a partner's contract" }),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    let w = ui.available_width();
                    ui.label(caps(ui, if ru { "Название" } else { "Name" }));
                    kit::field(ui, &mut self.con.import_name, w, "");
                    ui.label(caps(ui, if ru { "Текст контракта" } else { "Contract text" }));
                    multiline(ui, "import", &mut self.con.import_text, 3, "nothings-policy1:…");
                    ui.add_space(4.0);
                    add = kit::btn(ui, if ru { "Добавить" } else { "Add" }, Tone::Green, !self.con.import_text.trim().is_empty()).clicked();
                    ui.label(
                        RichText::new(if ru {
                            "Кошелёк будет следить за балансом контракта и сможет подписывать его платежи вашим ключом."
                        } else {
                            "The wallet watches its balance and can sign its payments with your key."
                        })
                        .color(p.muted)
                        .size(12.5),
                    );
                });
            },
        );
        if add {
            self.con.note = Some(match core.import_contract(&self.con.import_name, &self.con.import_text) {
                Ok(a) => {
                    self.con.import_text.clear();
                    self.con.import_name.clear();
                    (false, format!("{} {}", if ru { "Добавлен:" } else { "Added:" }, short(&a, 10)))
                }
                Err(e) => (true, e.text(self.cfg.lang)),
            });
        }
    }

    // ── creating ──

    fn create_panel(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        let ru = self.ru();
        let kinds = [
            (Kind::Shared, if ru { "Общий адрес" } else { "Shared address" }, true),
            (Kind::Savings, if ru { "Накопления" } else { "Savings" }, true),
            (Kind::Htlc, if ru { "Обмен (HTLC)" } else { "Swap (HTLC)" }, true),
        ];
        let mut create = false;
        kit::panel(
            ui,
            Some(if ru { "Новый контракт" } else { "New contract" }),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    let w = ui.available_width();
                    kit::seg(ui, &mut self.con.kind, &kinds);
                    ui.add_space(6.0);
                    let about = match (self.con.kind, ru) {
                        (Kind::Shared, false) => "Coins at this address move only when enough of its owners sign: 2 of 3 keeps them safe if one key is lost or stolen.",
                        (Kind::Shared, true) => "Монеты по этому адресу двигаются, только когда подпишут достаточно владельцев: 2 из 3 защищают, даже если один ключ потерян или украден.",
                        (Kind::Savings, false) => "Only your key spends them, and only after the date or delay you choose. Nobody, you included, can move them earlier.",
                        (Kind::Savings, true) => "Тратит только ваш ключ, и только после выбранной даты или задержки. Раньше их не сдвинет никто, включая вас.",
                        (Kind::Htlc, false) => {
                            "The receiver takes the coins with a secret; if they do not before the timeout, the payer takes them back. Two of these with one secret make a swap no side can cheat."
                        }
                        (Kind::Htlc, true) => {
                            "Получатель забирает монеты, раскрыв секрет; если не успеет до срока, плательщик забирает их обратно. Два таких контракта с одним секретом — обмен, в котором никто не обманет."
                        }
                    };
                    ui.label(RichText::new(about).color(p.muted).size(12.5));
                    ui.add_space(4.0);
                    ui.label(caps(ui, if ru { "Название" } else { "Name" }));
                    kit::field(ui, &mut self.con.name, w, "");
                    match self.con.kind {
                        Kind::Shared => {
                            ui.label(caps(ui, if ru { "Ключи партнёров (nothings-key1:…)" } else { "Partners' keys (nothings-key1:…)" }));
                            multiline(ui, "keys", &mut self.con.keys, 4, "nothings-key1:…");
                            ui.checkbox(&mut self.con.with_me, if ru { "Включить мой ключ" } else { "Include my key" });
                            let n = contracts::parse_keys(&self.con.keys).map(|k| k.len());
                            let total = n.as_ref().map(|n| n + usize::from(self.con.with_me));
                            ui.horizontal(|ui| {
                                ui.label(caps(ui, if ru { "Нужно подписей" } else { "Signatures needed" }));
                                kit::field(ui, &mut self.con.need, 50.0, "2");
                                let text = match (total, ru) {
                                    (Ok(t), false) => format!("of {t} keys"),
                                    (Ok(t), true) => format!("из {t} ключей"),
                                    (Err(_), false) => "a key is damaged".into(),
                                    (Err(_), true) => "ключ повреждён".into(),
                                };
                                ui.label(mono(text, 12.5).color(if total.is_ok() { p.muted } else { p.pink }));
                            });
                        }
                        Kind::Savings => {
                            let modes = [
                                (Until::Blocks, if ru { "Блоков после прихода" } else { "Blocks after arrival" }, true),
                                (Until::Height, if ru { "До высоты" } else { "Until height" }, true),
                                (Until::Date, if ru { "До даты" } else { "Until date" }, true),
                            ];
                            kit::seg(ui, &mut self.con.until, &modes);
                            let (label, hint) = match (self.con.until, ru) {
                                (Until::Blocks, false) => ("Blocks", "4320"),
                                (Until::Blocks, true) => ("Блоков", "4320"),
                                (Until::Height, false) => ("Block height", ""),
                                (Until::Height, true) => ("Высота блока", ""),
                                (Until::Date, false) => ("Date (UTC), YYYY-MM-DD", "2027-01-01"),
                                (Until::Date, true) => ("Дата (UTC), ГГГГ-ММ-ДД", "2027-01-01"),
                            };
                            ui.label(caps(ui, label));
                            kit::field(ui, &mut self.con.until_value, 200.0_f32.min(w), hint);
                            let spacing = core.net.params.target_spacing_secs;
                            let est = match self.con.until {
                                Until::Blocks => self.con.until_value.trim().parse::<u64>().ok().map(|n| n * spacing),
                                Until::Height => self.con.until_value.trim().parse::<u64>().ok().filter(|h| *h > s.height).map(|h| (h - s.height) * spacing),
                                Until::Date => contracts::parse_date(&self.con.until_value).map(|t| u64::from(t).saturating_sub(engine::now())),
                            };
                            if let Some(secs) = est {
                                let t = contracts::approx(secs, ru);
                                ui.label(mono(if ru { format!("{t} от сейчас") } else { format!("{t} from now") }, 12.5).color(p.muted));
                            }
                            let note = if ru {
                                "«Блоков после прихода» отсчитывается для каждой монеты отдельно; дата сверяется с медианным временем последних 11 блоков, поэтому открывается примерно через час после неё."
                            } else {
                                "«Blocks after arrival» counts for each coin on its own; a date is checked against the median time of the last 11 blocks, so it opens about an hour after it."
                            };
                            ui.label(RichText::new(note).color(p.muted).size(12.5));
                        }
                        Kind::Htlc => {
                            let roles = [(true, if ru { "Я плачу" } else { "I pay" }, true), (false, if ru { "Я получаю" } else { "I receive" }, true)];
                            kit::seg(ui, &mut self.con.paying, &roles);
                            ui.label(caps(ui, if ru { "Ключ партнёра" } else { "Partner's key" }));
                            multiline(ui, "partner", &mut self.con.partner, 2, "nothings-key1:…");
                            ui.label(caps(ui, if ru { "Хеш секрета (пусто — создать новый секрет)" } else { "Hash of the secret (empty: make a new secret)" }));
                            kit::field(ui, &mut self.con.hash, w, "");
                            ui.label(caps(ui, if ru { "Срок, блоков" } else { "Timeout, blocks" }));
                            kit::field(ui, &mut self.con.blocks, 120.0, "144");
                            let note = if ru {
                                "В обмене тот, кто создаёт секрет, ставит срок вдвое длиннее, чем у ответного контракта: так у второй стороны остаётся время забрать свои монеты. Если секрет создал партнёр, ваш срок должен наступать хотя бы на 36 блоков раньше его срока, иначе Nothings Core откажет. Свой секрет кошелёк сам не раскрывает: проверьте, что партнёр заплатил сколько договорились, и заберите монеты вручную. Монеты, которые вы заплатили, возвращаются сами после срока, пока Nothings Core запущен. Обмен с другим блокчейном возможен, только если там контракт запирается так же: SHA-256 от секрета длиной 32 байта."
                            } else {
                                "In a swap, whoever makes the secret sets a timeout twice that of the other contract, so the other side has time to claim theirs. If the partner made the secret, your timeout must come at least 36 blocks before theirs, or Nothings Core refuses. The wallet never reveals a secret it made by itself: check that the partner paid what was agreed, then claim by hand. Coins you paid in come back by themselves after the timeout while Nothings Core is running. A swap with another blockchain works only if its contract locks the same way: SHA-256 of a 32-byte secret."
                            };
                            ui.label(RichText::new(note).color(p.muted).size(12.5));
                        }
                    }
                    ui.add_space(6.0);
                    create = kit::btn(ui, if ru { "Создать" } else { "Create" }, Tone::Green, true).clicked();
                    note_line(ui, &self.con.note);
                });
            },
        );
        if create {
            let c = &self.con;
            let r = match c.kind {
                Kind::Shared => core.create_shared(&c.name, &c.need, &c.keys, c.with_me),
                Kind::Savings => {
                    let v = c.until_value.trim();
                    let lock = match c.until {
                        Until::Blocks => v.parse().ok().map(SavingsLock::Blocks),
                        Until::Height => v.parse().ok().map(SavingsLock::Height),
                        Until::Date => contracts::parse_date(v).map(SavingsLock::Time),
                    };
                    match lock {
                        Some(l) => core.create_savings(&c.name, l),
                        None => Err(engine::CoreError::Contract("write a number, or a date as 2027-01-01", "введите число или дату вида 2027-01-01")),
                    }
                }
                Kind::Htlc => core.create_htlc(&c.name, c.paying, &c.partner, &c.hash, &c.blocks),
            };
            match r {
                Ok(a) => {
                    let kind = self.con.kind;
                    let keep_key = self.con.my_key.take();
                    self.con = State { my_key: keep_key, view: View::List, ..Default::default() };
                    let a = short(&a, 10);
                    self.con.note = Some((
                        false,
                        match (kind, ru) {
                            (Kind::Savings, false) => format!("Created {a}. Send coins to its address; they open when the lock says."),
                            (Kind::Savings, true) => format!("Создан {a}. Отправляйте монеты на его адрес; они откроются, когда истечёт замок."),
                            (_, false) => format!("Created {a}. Send partners its «Text for partners» so they can watch and sign."),
                            (_, true) => format!("Создан {a}. Отправьте партнёрам «Текст для партнёров», чтобы они видели его и могли подписывать."),
                        },
                    ));
                }
                Err(e) => self.con.note = Some((true, e.text(self.cfg.lang))),
            }
        }
    }

    fn safety_panel(&self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let ru = self.ru();
        kit::panel(
            ui,
            Some(if ru { "Как это защищено" } else { "How it is protected" }),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    let lines: [&str; 4] = if ru {
                        [
                            "Каждый ключ гибридный: ML-DSA-87 и SLH-DSA (стандарты NIST FIPS 204 и 205). Подпись верна, только если верны обе половины.",
                            "Адрес контракта — хеш дерева его способов траты. Платёж раскрывает только тот способ, которым пользуется; остальные ключи и условия не видны никому.",
                            "Подпись покрывает суммы и адреса всех тратимых монет, поэтому подписанта нельзя обмануть ложной комиссией.",
                            "Сроки и замки проверяет каждый узел сети, а не кошелёк: раньше времени монеты не сдвинутся.",
                        ]
                    } else {
                        [
                            "Every key is hybrid: ML-DSA-87 and SLH-DSA (NIST FIPS 204 and 205). A signature counts only if both halves verify.",
                            "A contract address is the hash of a tree of its spending ways. A payment reveals only the way it uses; the other keys and conditions stay unseen.",
                            "A signature covers the amounts and addresses of every coin spent, so no signer can be tricked about the fee.",
                            "Every node of the network enforces the time locks, not the wallet: the coins cannot move early.",
                        ]
                    };
                    for l in lines {
                        ui.label(RichText::new(l).color(p.muted).size(12.5));
                    }
                });
            },
        );
    }

    // ── signing and sending ──

    fn sign_panel(&mut self, ui: &mut egui::Ui, core: &Core) {
        let p = pal(ui);
        let ru = self.ru();
        let narrow = ui.available_width() < NARROW;
        let Some(v) = self.con.pst.clone() else {
            let mut open = false;
            let mut from_file = false;
            kit::panel(
                ui,
                Some(if ru { "Платёж для подписи" } else { "Payment to sign" }),
                |_| {},
                |ui| {
                    kit::pad(ui, |ui| {
                        ui.label(kit::muted(
                            ui,
                            if ru {
                                "Вставьте текст платежа (nothings-pst1:…), который прислал совладелец контракта."
                            } else {
                                "Paste the payment text (nothings-pst1:…) a co-owner sent you."
                            },
                        ));
                        multiline(ui, "pst-in", &mut self.con.pst_in, 4, "nothings-pst1:…");
                        ui.horizontal(|ui| {
                            open = kit::btn(ui, if ru { "Открыть" } else { "Open" }, Tone::Green, !self.con.pst_in.trim().is_empty()).clicked();
                            from_file = kit::btn(ui, if ru { "Из файла…" } else { "From a file…" }, Tone::Plain, true).clicked();
                        });
                        note_line(ui, &self.con.note);
                    });
                },
            );
            if from_file && let Some(f) = rfd::FileDialog::new().add_filter("payment", &["txt"]).pick_file() {
                match std::fs::metadata(&f).map(|m| m.len()) {
                    Ok(n) if n <= 1_000_000 => self.con.pst_in = std::fs::read_to_string(&f).unwrap_or_default(),
                    _ => self.con.note = Some((true, if ru { "Файл слишком большой или не читается.".into() } else { "The file is too large or unreadable.".into() })),
                }
                open = !self.con.pst_in.trim().is_empty();
            }
            if open {
                match core.open_pst(&self.con.pst_in) {
                    Ok(v) => {
                        self.con.pst = Some(v);
                        self.con.pst_in.clear();
                        self.con.note = None;
                    }
                    Err(e) => self.con.note = Some((true, e.text(self.cfg.lang))),
                }
            }
            return;
        };

        let mut act: Option<u8> = None; // 0 sign, 1 copy, 2 save, 3 merge, 4 send ask, 5 send, 6 close
        let title = match &v.from {
            Some(n) => format!("{} «{n}»", if ru { "Платёж из" } else { "Payment from" }),
            None => (if ru { "Платёж" } else { "Payment" }).to_string(),
        };
        kit::panel(
            ui,
            Some(&title),
            |ui| {
                let (text, color) = if v.missing == 0 {
                    (if ru { "все подписи есть".to_string() } else { "fully signed".to_string() }, p.green)
                } else if ru {
                    (format!("не хватает подписей: {}", v.missing), p.orange)
                } else {
                    (format!("{} signature(s) missing", v.missing), p.orange)
                };
                ui.label(mono_strong(text, 12.0).color(color));
            },
            |ui| {
                // Every coin it spends, whose it is: coins slipped in from this wallet's own
                // addresses or other contracts must be visible, not only the recipients.
                let from_rows = v
                    .inputs
                    .iter()
                    .map(|(addr, value, who)| {
                        let color = if matches!(who, Payee::Mine | Payee::Contract(_)) { p.orange } else { p.muted };
                        vec![
                            mono(if narrow { short(addr, 8) } else { addr.clone() }, 12.0).color(color),
                            RichText::new(contracts::source_text(who, ru)).color(color).size(12.5),
                            mono(coins(*value), 12.5).color(p.muted),
                        ]
                    })
                    .collect();
                kit::table(ui, &[col(if ru { "Откуда" } else { "From" }, 3.2, false), col("", 1.6, false), col(if ru { "Сумма" } else { "Amount" }, 1.2, true)], from_rows);
                let rows = v
                    .outputs
                    .iter()
                    .map(|(addr, value, who)| {
                        let color = if *who == Payee::Other { p.text } else { p.muted };
                        let mut cells = vec![mono(if narrow { short(addr, 8) } else { addr.clone() }, 12.0).color(color)];
                        cells.push(RichText::new(contracts::payee_text(who, ru)).color(p.muted).size(12.5));
                        cells.push(mono(coins(*value), 12.5).color(if *who == Payee::Change { p.muted } else { p.text }));
                        cells
                    })
                    .collect();
                kit::table(ui, &[col(if ru { "Получатель" } else { "To" }, 3.2, false), col("", 1.6, false), col(if ru { "Сумма" } else { "Amount" }, 1.2, true)], rows);
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    kit::stats(
                        ui,
                        &[(if ru { "уходит из контракта" } else { "leaves the contract" }, coins(contracts::leaving(&v)), p.text), (if ru { "комиссия" } else { "fee" }, coins(v.fee), p.text)],
                    );
                    if !v.memo.is_empty() {
                        ui.label(RichText::new(format!("{} {}", if ru { "Заметка:" } else { "Note:" }, v.memo)).color(p.muted).size(12.5));
                    }
                    if let Some((en, ru_text)) = v.refusal {
                        ui.label(RichText::new(format!("{} {}", if ru { "Подписать нельзя:" } else { "Cannot sign:" }, if ru { ru_text } else { en })).color(p.pink).size(12.5));
                    }
                    if !v.on_chain {
                        ui.label(
                            RichText::new(if ru {
                                "Не все монеты этого платежа найдены в цепочке этого узла: они ещё не подтверждены, уже потрачены, или узел не синхронизирован. Проверьте суммы сами."
                            } else {
                                "Not every coin it spends is on this node's chain: unconfirmed, already spent, or the node is not synced. Check the amounts yourself."
                            })
                            .color(p.orange)
                            .size(12.5),
                        );
                    }
                    ui.label(
                        RichText::new(if ru {
                            "Подписывайте, только если получатели и суммы те, о которых вы договорились. Подпись покрывает и комиссию."
                        } else {
                            "Sign only if the recipients and amounts are the ones you agreed to. Your signature covers the fee too."
                        })
                        .color(p.muted)
                        .size(12.5),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        if v.missing > 0 && v.refusal.is_none() && kit::btn(ui, if ru { "Подписать моим ключом" } else { "Sign with my key" }, Tone::Green, true).clicked() {
                            act = Some(0);
                        }
                        if v.missing == 0 {
                            if self.con.confirm_send {
                                if kit::btn(ui, if ru { "Подтвердить отправку" } else { "Confirm and send" }, Tone::Green, true).clicked() {
                                    act = Some(5);
                                }
                            } else if kit::btn(ui, if ru { "Отправить в сеть" } else { "Send to the network" }, Tone::Green, true).clicked() {
                                act = Some(4);
                            }
                        }
                        let copied = self.con.copied.as_deref() == Some(v.text.as_str());
                        if kit::btn(
                            ui,
                            if copied {
                                "✓"
                            } else if ru {
                                "Копировать текст"
                            } else {
                                "Copy text"
                            },
                            Tone::Orange,
                            true,
                        )
                        .clicked()
                        {
                            act = Some(1);
                        }
                        if kit::btn(ui, if ru { "В файл…" } else { "Save…" }, Tone::Plain, true).clicked() {
                            act = Some(2);
                        }
                        if kit::btn(ui, if ru { "Закрыть" } else { "Close" }, Tone::Plain, true).clicked() {
                            act = Some(6);
                        }
                    });
                    if v.missing > 0 {
                        ui.add_space(4.0);
                        ui.label(caps(ui, if ru { "Копия, подписанная другим владельцем" } else { "A copy signed by another owner" }));
                        multiline(ui, "merge-in", &mut self.con.merge_in, 2, "nothings-pst1:…");
                        if kit::btn(ui, if ru { "Объединить подписи" } else { "Combine signatures" }, Tone::Plain, !self.con.merge_in.trim().is_empty()).clicked() {
                            act = Some(3);
                        }
                    }
                    note_line(ui, &self.con.note);
                });
            },
        );
        match act {
            Some(0) => {
                self.con.note = Some(match core.sign(&v) {
                    Ok((nv, 0)) => {
                        self.con.pst = Some(nv);
                        (true, if ru { "Вашему ключу здесь нечего подписывать.".into() } else { "Nothing here for your key to sign.".into() })
                    }
                    Ok((nv, n)) => {
                        let left = nv.missing;
                        self.con.pst = Some(nv);
                        (
                            false,
                            match (left, ru) {
                                (0, false) => format!("Signed ({n}). Every signature is in: send it."),
                                (0, true) => format!("Подписано ({n}). Все подписи собраны: можно отправлять."),
                                (_, false) => format!("Signed ({n}). Copy the text and pass it to the next owner: {left} more needed."),
                                (_, true) => format!("Подписано ({n}). Скопируйте текст и передайте следующему владельцу: нужно ещё {left}."),
                            },
                        )
                    }
                    Err(e) => (true, e.text(self.cfg.lang)),
                });
            }
            Some(1) => {
                ui.ctx().copy_text(v.text.clone());
                self.con.copied = Some(v.text.clone());
            }
            Some(2) => {
                if let Some(f) = rfd::FileDialog::new().set_file_name("payment.txt").save_file() {
                    self.con.note = Some(match std::fs::write(&f, format!("{}\n", v.text)) {
                        Ok(()) => (false, format!("{} {}", if ru { "Сохранено:" } else { "Saved:" }, f.display())),
                        Err(e) => (true, e.to_string()),
                    });
                }
            }
            Some(3) => match core.merge(&v, &self.con.merge_in) {
                Ok(nv) => {
                    self.con.merge_in.clear();
                    self.con.note = Some((
                        false,
                        match (nv.missing, ru) {
                            (0, false) => "Combined: every signature is in, it can be sent.".to_string(),
                            (0, true) => "Подписи объединены: все собраны, можно отправлять.".to_string(),
                            (n, false) => format!("Combined: {n} still missing."),
                            (n, true) => format!("Подписи объединены, не хватает ещё {n}."),
                        },
                    ));
                    self.con.pst = Some(nv);
                }
                Err(e) => self.con.note = Some((true, e.text(self.cfg.lang))),
            },
            Some(4) => self.con.confirm_send = true,
            Some(5) => {
                self.con.confirm_send = false;
                match core.broadcast(&v) {
                    Ok(id) => {
                        self.con.pst = None;
                        self.con.note = Some((false, format!("{} {}…", if ru { "Отправлено. Транзакция" } else { "Sent. Transaction" }, &id[..16])));
                    }
                    Err(e) => self.con.note = Some((true, e.text(self.cfg.lang))),
                }
            }
            Some(6) => {
                self.con.pst = None;
                self.con.confirm_send = false;
                self.con.note = None;
            }
            _ => {}
        }
    }
}
