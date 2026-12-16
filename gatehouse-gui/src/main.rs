use arboard::Clipboard;
use eframe::egui;
use gatehouse_core::{
    generator::{generate, GeneratorOptions},
    Entry, KdfParams, Vault, VaultError,
};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

const AUTOLOCK: Duration = Duration::from_secs(5 * 60);
const CLIPBOARD_TTL: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Ru,
    En,
}

impl Lang {
    /// Picks the Russian or English text.
    fn t(self, ru: &'static str, en: &'static str) -> &'static str {
        match self {
            Lang::Ru => ru,
            Lang::En => en,
        }
    }

    fn err(self, e: &VaultError) -> String {
        match e {
            VaultError::BadMagic => self.t("Это не файл хранилища Gatehouse", "Not a Gatehouse vault file").into(),
            VaultError::UnsupportedVersion(v) => format!("{} {v}", self.t("Неподдерживаемая версия формата", "Unsupported vault version")),
            VaultError::KeyFileRequired => self.t("Для этого хранилища нужен ключевой файл", "This vault needs a key file").into(),
            VaultError::BadKeyFile => self.t("Ключевой файл пуст или не читается", "Key file is empty or unreadable").into(),
            VaultError::Truncated => self.t("Файл обрезан или повреждён", "File is truncated or corrupted").into(),
            VaultError::BadParams => self.t("Недопустимые параметры шифрования", "Invalid key derivation parameters").into(),
            VaultError::Decrypt => self.t("Неверный пароль или файл изменён", "Wrong password or the file has been tampered with").into(),
            VaultError::Io(err) => format!("{}: {err}", self.t("Ошибка ввода-вывода", "I/O error")),
            other => other.to_string(),
        }
    }
}

fn default_path() -> String {
    std::env::var("HOME")
        .map(|h| format!("{h}/vault.gate"))
        .unwrap_or_else(|_| "vault.gate".into())
}

fn settings_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("gatehouse").join("settings"))
}

/// Plain `key=value` lines: lang (ru|en), theme (light|dark|system), path.
fn load_settings() -> (Lang, ThemeChoice, String, String) {
    let (mut lang, mut theme, mut path) = (Lang::Ru, ThemeChoice::System, default_path());
    let mut keyfile = String::new();
    if let Some(text) = settings_file().and_then(|f| std::fs::read_to_string(f).ok()) {
        for line in text.lines() {
            match line.split_once('=') {
                Some(("lang", "en")) => lang = Lang::En,
                Some(("lang", "ru")) => lang = Lang::Ru,
                Some(("theme", "light")) => theme = ThemeChoice::Light,
                Some(("theme", "dark")) => theme = ThemeChoice::Dark,
                Some(("theme", "system")) => theme = ThemeChoice::System,
                Some(("path", p)) if !p.is_empty() => path = p.to_owned(),
                Some(("keyfile", p)) => keyfile = p.to_owned(),
                _ => {}
            }
        }
    }
    (lang, theme, path, keyfile)
}

fn save_settings(lang: Lang, theme: ThemeChoice, path: &str, keyfile: &str) {
    let Some(file) = settings_file() else { return };
    if let Some(dir) = file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let text = format!(
        "lang={}\ntheme={}\npath={path}\nkeyfile={keyfile}\n",
        if lang == Lang::Ru { "ru" } else { "en" },
        match theme {
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
            ThemeChoice::System => "system",
        },
    );
    let _ = std::fs::write(file, text);
}

fn parse_tags(s: &str) -> Vec<String> {
    s.split(',')
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect()
}

#[derive(Default)]
struct PwDialog {
    old: String,
    new: String,
    confirm: String,
    error: String,
}

impl PwDialog {
    fn wipe(&mut self) {
        self.old.zeroize();
        self.new.zeroize();
        self.confirm.zeroize();
    }
}

/// "Settings" drop-down menu: language, theme and (when a vault is open) the
/// master password change. Returns true if "change password" was chosen.
fn settings_menu(ui: &mut egui::Ui, lang: &mut Lang, theme: &mut ThemeChoice, can_change_pw: bool) -> MenuAction {
    let l = *lang;
    let mut action = MenuAction::None;
    ui.menu_button(l.t("⚙ Настройки", "⚙ Settings"), |ui| {
        ui.label(egui::RichText::new(l.t("Язык", "Language")).strong());
        ui.selectable_value(lang, Lang::Ru, "Русский");
        ui.selectable_value(lang, Lang::En, "English");
        ui.separator();
        ui.label(egui::RichText::new(l.t("Тема", "Theme")).strong());
        ui.selectable_value(theme, ThemeChoice::Light, l.t("Светлая", "Light"));
        ui.selectable_value(theme, ThemeChoice::Dark, l.t("Тёмная", "Dark"));
        ui.selectable_value(theme, ThemeChoice::System, l.t("Системная", "System"));
        if can_change_pw {
            ui.separator();
            if ui.button(l.t("Сменить мастер-пароль…", "Change master password…")).clicked() {
                action = MenuAction::ChangePw;
                ui.close();
            }
            if ui.button(l.t("Импорт из CSV…", "Import from CSV…")).clicked() {
                action = MenuAction::Import;
                ui.close();
            }
        }
    });
    action
}

#[derive(PartialEq, Eq)]
enum MenuAction {
    None,
    ChangePw,
    Import,
}

#[derive(Default)]
struct ImportDialog {
    path: String,
    message: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ThemeChoice {
    Light,
    Dark,
    System,
}

/// Asks the desktop for its colour scheme. egui's own detection returns
/// nothing on some Linux setups, so fall back to GNOME's gsettings, then light.
fn detect_system_theme(ctx: &egui::Context) -> egui::Theme {
    if let Some(t) = ctx.system_theme() {
        return t;
    }
    let gs = |key: &str| {
        std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", key])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase())
            .unwrap_or_default()
    };
    if gs("color-scheme").contains("dark") || gs("gtk-theme").contains("dark") {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    }
}

struct Unlocked {
    vault: Vault,
    path: PathBuf,
    selected: Option<usize>,
    draft: Option<Entry>,
    search: String,
    show_password: bool,
    gen: GeneratorOptions,
    last_activity: Instant,
    status: String,
    /// Some(text) while the "new group" name field is shown.
    new_group: Option<String>,
    tags_text: String,
    pw_dialog: Option<PwDialog>,
    import_dialog: Option<ImportDialog>,
}

impl Unlocked {
    fn select(&mut self, i: usize) {
        let e = self.vault.db.entries[i].clone();
        self.tags_text = e.tags.join(", ");
        self.selected = Some(i);
        self.draft = Some(e);
        self.show_password = false;
    }
}

struct App {
    last_saved: (Lang, ThemeChoice, String, String),
    opened_path: String,
    opened_keyfile: String,
    keyfile: String,
    lang: Lang,
    theme: ThemeChoice,
    applied_theme: Option<ThemeChoice>,
    system_theme: egui::Theme,
    path: String,
    password: String,
    confirm: String,
    error: String,
    session: Option<Unlocked>,
    clipboard: Option<Clipboard>,
    clear_clipboard_at: Option<Instant>,
}

impl App {
    fn new(ctx: &egui::Context) -> Self {
        let (lang, theme, path, keyfile) = load_settings();
        App {
            last_saved: (lang, theme, path.clone(), keyfile.clone()),
            opened_path: path.clone(),
            opened_keyfile: keyfile.clone(),
            keyfile,
            lang,
            theme,
            applied_theme: None,
            system_theme: detect_system_theme(ctx),
            path,
            password: String::new(),
            confirm: String::new(),
            error: String::new(),
            session: None,
            clipboard: Clipboard::new().ok(),
            clear_clipboard_at: None,
        }
    }

    fn lock(&mut self) {
        self.session = None; // drops Vault; key and entries are zeroized
        self.password.zeroize();
        self.confirm.zeroize();
    }

    fn copy_secret(&mut self, text: &str) {
        if let Some(cb) = self.clipboard.as_mut() {
            if cb.set_text(text.to_owned()).is_ok() {
                self.clear_clipboard_at = Some(Instant::now() + CLIPBOARD_TTL);
            }
        }
    }

    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        // Light grey-blue backdrop (a darker shade of it in the dark theme,
        // so the light text stays readable).
        let fill = if ui.visuals().dark_mode {
            egui::Color32::from_rgb(0x2A, 0x33, 0x3D)
        } else {
            egui::Color32::from_rgb(0xDD, 0xE6, 0xEF)
        };
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(fill))
            .show(ui, |ui| self.unlock_contents(ui));
    }

    fn unlock_contents(&mut self, ui: &mut egui::Ui) {
        let l = self.lang;
        let exists = PathBuf::from(&self.path).exists();
        ui.vertical_centered(|ui| {
            ui.add_space(40.0);
            settings_menu(ui, &mut self.lang, &mut self.theme, false);
            ui.heading("Gatehouse");
            ui.add_space(20.0);
            ui.label(l.t("Файл хранилища", "Vault file"));
            ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(360.0));
            ui.label(l.t("Мастер-пароль", "Master password"));
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.password)
                    .password(true)
                    .desired_width(360.0),
            );
            if !exists {
                ui.label(l.t("Повторите пароль", "Repeat password"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.confirm)
                        .password(true)
                        .desired_width(360.0),
                );
            }
            ui.label(l.t("Ключевой файл (необязательно)", "Key file (optional)"));
            ui.add(egui::TextEdit::singleline(&mut self.keyfile).desired_width(360.0));
            if !exists
                && !self.keyfile.trim().is_empty()
                && !PathBuf::from(self.keyfile.trim()).exists()
                && ui.button(l.t("Создать ключевой файл по этому пути", "Generate a key file at this path")).clicked()
            {
                self.error = match gatehouse_core::generate_key_file(&PathBuf::from(self.keyfile.trim())) {
                    Ok(()) => String::new(),
                    Err(e) => l.err(&e),
                };
            }
            ui.add_space(10.0);
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let label = if exists {
                l.t("Открыть", "Unlock")
            } else {
                l.t("Создать хранилище", "Create vault")
            };
            if ui.button(label).clicked() || (enter && exists) {
                self.try_open(exists);
            }
            if !self.error.is_empty() {
                ui.colored_label(egui::Color32::LIGHT_RED, &self.error);
            }
        });
    }

    fn try_open(&mut self, exists: bool) {
        let l = self.lang;
        let path = PathBuf::from(&self.path);
        let kf_path = self.keyfile.trim().to_owned();
        let keyfile: Option<zeroize::Zeroizing<Vec<u8>>> = if kf_path.is_empty() {
            None
        } else {
            match std::fs::read(&kf_path) {
                Ok(b) => Some(zeroize::Zeroizing::new(b)),
                Err(e) => {
                    self.error = l.err(&VaultError::Io(e));
                    return;
                }
            }
        };
        let kf = keyfile.as_deref().map(|k| k.as_slice());
        let result = if exists {
            Vault::load_with(&path, &self.password, kf)
        } else if self.password.chars().count() < 8 {
            self.error = l.t("Пароль должен быть не короче 8 символов", "Password must be at least 8 characters").into();
            return;
        } else if self.password != self.confirm {
            self.error = l.t("Пароли не совпадают", "Passwords do not match").into();
            return;
        } else {
            Vault::create_with(&self.password, kf, KdfParams::default()).and_then(|v| {
                v.save(&path)?;
                Ok(v)
            })
        };
        match result {
            Ok(vault) => {
                self.error.clear();
                self.opened_path = self.path.clone();
                self.opened_keyfile = self.keyfile.clone();
                self.password.zeroize();
                self.confirm.zeroize();
                self.session = Some(Unlocked {
                    vault,
                    path,
                    selected: None,
                    draft: None,
                    search: String::new(),
                    show_password: false,
                    gen: GeneratorOptions::default(),
                    last_activity: Instant::now(),
                    status: String::new(),
                    new_group: None,
                    tags_text: String::new(),
                    pw_dialog: None,
                    import_dialog: None,
                });
            }
            Err(e) => self.error = l.err(&e),
        }
    }
}

fn main_screen(
    s: &mut Unlocked,
    l: &mut Lang,
    theme: &mut ThemeChoice,
    ui: &mut egui::Ui,
    copy: &mut Option<String>,
    lock: &mut bool,
) {
    let lang = *l;
    egui::Panel::left("list").default_size(320.0).size_range(220.0..=600.0).resizable(true).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut s.search)
                    .hint_text(lang.t("Поиск", "Search"))
                    .desired_width(150.0),
            );
            if ui.button(lang.t("Закрыть", "Lock")).clicked() {
                *lock = true;
            }
        });
        ui.horizontal(|ui| {
            if ui.button(lang.t("+ Запись", "+ Entry")).clicked() {
                let mut e = Entry::new(lang.t("Новая запись", "New entry"));
                // New entries go into the group of the currently selected one.
                if let Some(cur) = s.selected.and_then(|i| s.vault.db.entries.get(i)) {
                    e.group = cur.group.clone();
                }
                s.vault.db.entries.push(e);
                s.select(s.vault.db.entries.len() - 1);
            }
            if ui.button(lang.t("+ Группа", "+ Group")).clicked() {
                s.new_group = Some(String::new());
            }
            match settings_menu(ui, l, theme, true) {
                MenuAction::ChangePw => s.pw_dialog = Some(PwDialog::default()),
                MenuAction::Import => s.import_dialog = Some(ImportDialog::default()),
                MenuAction::None => {}
            }
        });
        if let Some(name) = s.new_group.as_mut() {
            let mut done = false;
            let mut cancel = false;
            ui.horizontal(|ui| {
                let r = ui.add(
                    egui::TextEdit::singleline(name)
                        .hint_text(lang.t("Название группы", "Group name"))
                        .desired_width(150.0),
                );
                r.request_focus();
                if ui.button("OK").clicked()
                    || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    done = true;
                }
                if ui.button("✕").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    cancel = true;
                }
            });
            if done {
                let name = std::mem::take(name);
                s.new_group = None;
                if s.vault.db.add_group(&name) {
                    s.status = match s.vault.save(&s.path) {
                        Ok(()) => lang.t("Группа создана", "Group created").into(),
                        Err(err) => format!("{}: {}", lang.t("Ошибка сохранения", "Save failed"), lang.err(&err)),
                    };
                }
            } else if cancel {
                s.new_group = None;
            }
        }
        ui.separator();
        // group name -> [(entry index, title)]; BTreeMap keeps groups sorted,
        // the empty group (no group) is listed first without a header.
        let mut tree: std::collections::BTreeMap<String, Vec<(usize, String)>> = Default::default();
        if s.search.is_empty() {
            for g in s.vault.db.groups() {
                tree.entry(g).or_default();
            }
        }
        {
            let q = s.search.to_lowercase();
            for (i, h) in s.vault.db.entries.iter().enumerate() {
                let hit = q.is_empty()
                    || [&h.title, &h.username, &h.url, &h.group]
                        .iter()
                        .any(|f| f.to_lowercase().contains(&q))
                    || h.tags.iter().any(|t| t.to_lowercase().contains(&q));
                if hit {
                    tree.entry(h.group.clone()).or_default().push((i, h.title.clone()));
                }
            }
        }
        let searching = !s.search.is_empty();
        let mut clicked = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (group, items) in &tree {
                let mut show_items = |ui: &mut egui::Ui| {
                    for (i, title) in items {
                        if ui.selectable_label(s.selected == Some(*i), title).clicked() {
                            clicked = Some(*i);
                        }
                    }
                };
                if group.is_empty() {
                    show_items(ui);
                } else {
                    let mut h = egui::CollapsingHeader::new(format!("{group} ({})", items.len()))
                        .id_salt(("group", group));
                    if searching {
                        h = h.open(Some(true));
                    }
                    h.show(ui, show_items);
                }
            }
        });
        if let Some(i) = clicked {
            s.select(i);
        }
    });

    password_dialog(s, lang, ui.ctx());
    import_dialog(s, lang, ui.ctx());

    egui::CentralPanel::default().show(ui, |ui| {
        let Some(i) = s.selected else {
            ui.label(lang.t("Выберите или создайте запись.", "Select or create an entry."));
            return;
        };
        let groups = s.vault.db.groups();
        let Some(d) = s.draft.as_mut() else { return };
        egui::Grid::new("edit").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
            ui.label(lang.t("Название", "Title"));
            ui.text_edit_singleline(&mut d.title);
            ui.end_row();
            ui.label(lang.t("Группа", "Group"));
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut d.group)
                        .hint_text(lang.t("выберите или введите новую", "pick or type a new one"))
                        .desired_width(180.0),
                );
                egui::ComboBox::from_id_salt("group_pick")
                    .selected_text("")
                    .width(24.0)
                    .show_ui(ui, |ui| {
                        if ui.selectable_label(d.group.is_empty(), lang.t("(без группы)", "(no group)")).clicked() {
                            d.group.clear();
                        }
                        for g in &groups {
                            if ui.selectable_label(d.group == *g, g).clicked() {
                                d.group = g.clone();
                            }
                        }
                    });
            });
            ui.end_row();
            ui.label(lang.t("Логин", "Username"));
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut d.username);
                if ui.button(lang.t("Копировать", "Copy")).clicked() {
                    *copy = Some(d.username.clone());
                }
            });
            ui.end_row();
            ui.label(lang.t("Пароль", "Password"));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut d.password).password(!s.show_password));
                ui.checkbox(&mut s.show_password, lang.t("показать", "show"));
                if ui.button(lang.t("Копировать", "Copy")).clicked() {
                    *copy = Some(d.password.clone());
                }
            });
            ui.end_row();
            ui.label(lang.t("Генератор", "Generator"));
            ui.horizontal(|ui| {
                ui.add(egui::Slider::new(&mut s.gen.length, 8..=64));
                ui.checkbox(&mut s.gen.symbols, lang.t("символы", "symbols"));
                ui.checkbox(&mut s.gen.exclude_ambiguous, lang.t("без похожих", "no ambiguous"));
                if ui.button(lang.t("Сгенерировать", "Generate")).clicked() {
                    if let Some(p) = generate(&s.gen) {
                        d.password = p;
                    }
                }
            });
            ui.end_row();
            ui.label("URL");
            ui.text_edit_singleline(&mut d.url);
            ui.end_row();
            ui.label(lang.t("Теги", "Tags"));
            ui.add(
                egui::TextEdit::singleline(&mut s.tags_text)
                    .hint_text(lang.t("через запятую", "comma separated")),
            );
            ui.end_row();
            ui.label("TOTP");
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut d.totp)
                            .password(!s.show_password)
                            .hint_text(lang.t("секрет (base32)", "secret (base32)")),
                    );
                });
                if !d.totp.trim().is_empty() {
                    match gatehouse_core::totp::current(&d.totp) {
                        Some((code, left)) => {
                            ui.horizontal(|ui| {
                                ui.monospace(egui::RichText::new(format!("{} {}", &code[..3], &code[3..])).size(20.0));
                                ui.label(format!("({left} {})", lang.t("с", "s")));
                                if ui.button(lang.t("Копировать", "Copy")).clicked() {
                                    *copy = Some(code);
                                }
                            });
                        }
                        None => {
                            ui.colored_label(
                                egui::Color32::LIGHT_RED,
                                lang.t("Неверный секрет", "Invalid secret"),
                            );
                        }
                    }
                }
            });
            ui.end_row();
            ui.label(lang.t("Заметки", "Notes"));
            ui.add(egui::TextEdit::multiline(&mut d.notes).desired_rows(5));
            ui.end_row();
        });
        ui.add_space(10.0);
        let (mut save, mut delete) = (false, false);
        let status = s.status.clone();
        ui.horizontal(|ui| {
            save = ui.button(lang.t("Сохранить", "Save")).clicked();
            delete = ui.button(lang.t("Удалить", "Delete")).clicked();
            ui.label(&status);
        });
        if save {
            let mut e = d.clone();
            e.tags = parse_tags(&s.tags_text);
            e.totp = e.totp.trim().to_owned();
            e.touch();
            s.vault.db.entries[i] = e;
            s.status = match s.vault.save(&s.path) {
                Ok(()) => lang.t("Сохранено", "Saved").into(),
                Err(err) => format!("{}: {}", lang.t("Ошибка сохранения", "Save failed"), lang.err(&err)),
            };
        } else if delete {
            s.vault.db.entries.remove(i);
            s.selected = None;
            s.draft = None;
            s.status = match s.vault.save(&s.path) {
                Ok(()) => lang.t("Удалено", "Deleted").into(),
                Err(err) => format!("{}: {}", lang.t("Ошибка сохранения", "Save failed"), lang.err(&err)),
            };
        }
    });
}

fn import_dialog(s: &mut Unlocked, lang: Lang, ctx: &egui::Context) {
    let Some(dlg) = s.import_dialog.as_mut() else { return };
    let (mut apply, mut close) = (false, false);
    egui::Window::new(lang.t("Импорт из CSV", "Import from CSV"))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.label(lang.t(
                "Поддерживаются экспорты KeePass, Chrome/Edge, Firefox и Bitwarden.",
                "KeePass, Chrome/Edge, Firefox and Bitwarden exports are supported.",
            ));
            ui.label(lang.t("Путь к CSV-файлу", "CSV file path"));
            ui.add(egui::TextEdit::singleline(&mut dlg.path).desired_width(360.0));
            if !dlg.message.is_empty() {
                ui.label(&dlg.message);
            }
            ui.label(lang.t(
                "Совет: после импорта удалите CSV-файл, в нём пароли открытым текстом.",
                "Tip: delete the CSV afterwards, it holds passwords in plain text.",
            ));
            ui.horizontal(|ui| {
                apply = ui.button(lang.t("Импортировать", "Import")).clicked();
                close = ui.button(lang.t("Закрыть", "Close")).clicked();
            });
        });
    if apply {
        dlg.message = match std::fs::read_to_string(dlg.path.trim()) {
            Err(e) => format!("{}: {e}", lang.t("Не удалось прочитать файл", "Cannot read file")),
            Ok(text) => match gatehouse_core::csv::import(&mut s.vault.db, &text) {
                Err(gatehouse_core::csv::ImportError::Empty) => lang.t("Файл пуст", "File is empty").into(),
                Err(gatehouse_core::csv::ImportError::UnknownColumns) => lang
                    .t("Не найдены столбцы title/username/password", "No title/username/password columns found")
                    .into(),
                Ok(n) => match s.vault.save(&s.path) {
                    Ok(()) => format!("{} {n}", lang.t("Импортировано записей:", "Entries imported:")),
                    Err(e) => format!("{}: {}", lang.t("Ошибка сохранения", "Save failed"), lang.err(&e)),
                },
            },
        };
    }
    if close {
        s.import_dialog = None;
    }
}

fn password_dialog(s: &mut Unlocked, lang: Lang, ctx: &egui::Context) {
    let Some(dlg) = s.pw_dialog.as_mut() else { return };
    let (mut apply, mut close) = (false, false);
    egui::Window::new(lang.t("Смена мастер-пароля", "Change master password"))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            let field = |ui: &mut egui::Ui, label: &str, v: &mut String| {
                ui.label(label);
                ui.add(egui::TextEdit::singleline(v).password(true).desired_width(280.0));
            };
            field(ui, lang.t("Текущий пароль", "Current password"), &mut dlg.old);
            field(ui, lang.t("Новый пароль", "New password"), &mut dlg.new);
            field(ui, lang.t("Повторите новый пароль", "Repeat new password"), &mut dlg.confirm);
            if !dlg.error.is_empty() {
                ui.colored_label(egui::Color32::LIGHT_RED, &dlg.error);
            }
            ui.horizontal(|ui| {
                apply = ui.button(lang.t("Сменить", "Change")).clicked();
                close = ui.button(lang.t("Отмена", "Cancel")).clicked();
            });
        });
    if apply {
        if dlg.new.chars().count() < 8 {
            dlg.error = lang.t("Пароль должен быть не короче 8 символов", "Password must be at least 8 characters").into();
        } else if dlg.new != dlg.confirm {
            dlg.error = lang.t("Пароли не совпадают", "Passwords do not match").into();
        } else if !s.vault.verify_password(&dlg.old) {
            dlg.error = lang.err(&VaultError::Decrypt);
        } else {
            let res = s
                .vault
                .change_password(&dlg.new, KdfParams::default())
                .and_then(|()| s.vault.save(&s.path));
            match res {
                Ok(()) => {
                    s.status = lang.t("Пароль изменён", "Password changed").into();
                    close = true;
                }
                Err(e) => dlg.error = lang.err(&e),
            }
        }
    }
    if close {
        dlg.wipe();
        s.pw_dialog = None;
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let now = Instant::now();

        if self.applied_theme != Some(self.theme) {
            if self.theme == ThemeChoice::System {
                self.system_theme = detect_system_theme(ui.ctx());
            }
            let t = match self.theme {
                ThemeChoice::Light => egui::Theme::Light,
                ThemeChoice::Dark => egui::Theme::Dark,
                ThemeChoice::System => self.system_theme,
            };
            ui.ctx().set_theme(t);
            self.applied_theme = Some(self.theme);
        }

        if let Some(at) = self.clear_clipboard_at {
            if now >= at {
                if let Some(cb) = self.clipboard.as_mut() {
                    let _ = cb.clear();
                }
                self.clear_clipboard_at = None;
            }
        }

        let mut copy = None;
        let mut lock = false;
        if let Some(s) = self.session.as_mut() {
            let active = ui.input(|i| !i.events.is_empty() || i.pointer.is_moving());
            if active {
                s.last_activity = now;
            } else if now.duration_since(s.last_activity) >= AUTOLOCK {
                lock = true;
            }
            main_screen(s, &mut self.lang, &mut self.theme, ui, &mut copy, &mut lock);
        } else {
            self.unlock_screen(ui);
        }
        if let Some(mut t) = copy {
            self.copy_secret(&t);
            t.zeroize();
        }
        if lock {
            self.lock();
        }

        let snapshot = (self.lang, self.theme, self.opened_path.clone(), self.opened_keyfile.clone());
        if snapshot != self.last_saved {
            save_settings(snapshot.0, snapshot.1, &snapshot.2, &snapshot.3);
            self.last_saved = snapshot;
        }
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }
}

fn main() -> eframe::Result {
    eframe::run_native(
        "Gatehouse",
        eframe::NativeOptions::default(),
        Box::new(|cc| {
            Ok(Box::new(App::new(&cc.egui_ctx)))
        }),
    )
}
