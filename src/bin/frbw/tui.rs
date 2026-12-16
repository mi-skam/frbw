//! Terminal vault browser, adapted from rylos/rbw's MIT-licensed TUI
//! <https://github.com/rylos/rbw/commit/ae376cae63827d06a971e3b978cffc3c46eaf0c8>.

mod vault;

use std::io::{IsTerminal as _, Stdout};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use ratatui::crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
};
use ratatui::crossterm::{execute, terminal};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize as _};
use ratatui::widgets::{Block, Clear, List, ListState, Paragraph, Wrap};
use zeroize::Zeroizing;

use crate::{actions, commands};
use vault::{Shortcut, Vault};

const ACCENT: Color = Color::Cyan;
const LOCK_POLL: Duration = Duration::from_millis(250);
const CODE_DISPLAY: Duration = Duration::from_secs(5);

type Term = ratatui::Terminal<ratatui::backend::CrosstermBackend<Stdout>>;

// Own the terminal mode separately from its buffers: cleanup runs on a
// draw/input error, editor failure, and unwinding, not just normal quit.
struct Screen(Term);

impl Screen {
    fn enter() -> anyhow::Result<Self> {
        let term = Term::new(ratatui::backend::CrosstermBackend::new(
            std::io::stdout(),
        ))?;
        terminal::enable_raw_mode()?;
        let mut screen = Self(term);
        execute!(screen.0.backend_mut(), terminal::EnterAlternateScreen)?;
        screen.0.clear()?;
        Ok(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            self.0.backend_mut(),
            terminal::Clear(terminal::ClearType::All)
        );
        let _ =
            execute!(self.0.backend_mut(), terminal::LeaveAlternateScreen);
        let _ = self.0.show_cursor();
        let _ = terminal::disable_raw_mode();
    }
}

#[derive(Clone, PartialEq, Eq)]
enum View {
    All,
    Favorites,
    Kind(usize),
    Folder(Option<String>),
}

impl View {
    fn label(&self) -> &str {
        match self {
            Self::All => "All items",
            Self::Favorites => "★ Favorites",
            Self::Kind(kind) => vault::KINDS[*kind],
            Self::Folder(Some(name)) => name,
            Self::Folder(None) => "No folder",
        }
    }

    fn includes(&self, vault: &Vault, i: usize) -> bool {
        let entry = &vault.db.entries[i];
        match self {
            Self::All => true,
            Self::Favorites => entry.favorite,
            Self::Kind(kind) => *kind == vault::kind(entry),
            Self::Folder(Some(name)) => {
                vault.items[i].folder.as_ref() == Some(name)
            }
            Self::Folder(None) => entry.folder.is_none(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Sidebar,
    Entries,
    Fields,
}

#[derive(Default)]
enum Mode {
    #[default]
    Browse,
    Help,
    Add(AddForm),
}

#[derive(Default)]
struct AddForm {
    inputs: [String; 3],
    current: usize,
}

#[derive(Clone, Copy)]
enum Target {
    Selected,
    Shortcut(Shortcut),
}

enum Action {
    Quit,
    Lock,
    Unlock,
    Sync,
    Edit(String),
    Add(AddForm),
    Read { target: Target, copy: bool },
    None,
}

struct Revealed {
    value: Zeroizing<String>,
    deadline: Option<Instant>,
    offset: u16,
}

struct App {
    vault: Vault,
    session: Option<String>,
    matcher: nucleo_matcher::Matcher,
    query: String,
    views: Vec<View>,
    visible: Vec<usize>,
    sidebar: ListState,
    entries: ListState,
    fields: ListState,
    field_labels: Vec<String>,
    focus: Focus,
    mode: Mode,
    message: Option<(String, bool, Instant)>,
    revealed: Option<Revealed>,
}

pub fn run() -> anyhow::Result<()> {
    anyhow::ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "frbw tui needs an interactive terminal on stdin and stdout"
    );
    commands::unlock()?;
    let (vault, session) = load_unlocked()?;
    let mut app = App::new(vault, session);
    let mut screen = Some(Screen::enter()?);
    loop {
        app.check_session();
        if app
            .revealed
            .as_ref()
            .and_then(|r| r.deadline)
            .is_some_and(|t| Instant::now() >= t)
        {
            app.revealed = None;
        }
        if let Some(screen) = &mut screen {
            screen.0.draw(|f| app.draw(f))?;
        }
        if !event::poll(LOCK_POLL)? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        app.check_session();
        let action = app.key(key);
        if matches!(action, Action::Quit) {
            return Ok(());
        }
        if matches!(action, Action::Lock) {
            actions::lock()?;
            return Ok(());
        }
        let result = app.perform(action, &mut screen);
        if screen.is_none() {
            screen = Some(Screen::enter()?);
        }
        if let Err(e) = result {
            app.notice(format!("{e:#}"), true);
        }
    }
}

fn load_unlocked() -> anyhow::Result<(Vault, String)> {
    let session = actions::vault_session()?.context("vault locked")?;
    let vault = Vault::load()?;
    anyhow::ensure!(
        actions::vault_session()?.as_ref() == Some(&session),
        "vault session changed while loading"
    );
    Ok((vault, session))
}

impl App {
    fn new(vault: Vault, session: String) -> Self {
        let mut app = Self {
            vault,
            session: Some(session),
            matcher: nucleo_matcher::Matcher::new(
                nucleo_matcher::Config::DEFAULT,
            ),
            query: String::new(),
            views: Vec::new(),
            visible: Vec::new(),
            sidebar: ListState::default(),
            entries: ListState::default(),
            fields: ListState::default(),
            field_labels: Vec::new(),
            focus: Focus::Entries,
            mode: Mode::Browse,
            message: None,
            revealed: None,
        };
        app.rebuild_views(&View::All);
        app.filter(None);
        app
    }

    fn check_session(&mut self) {
        if self.session.is_some()
            && actions::vault_session().ok().flatten() != self.session
        {
            self.session = None;
            self.revealed = None;
            self.field_labels.clear();
            self.mode = Mode::Browse;
            self.focus = Focus::Entries;
        }
    }

    fn index(&self) -> Option<usize> {
        self.entries
            .selected()
            .and_then(|pos| self.visible.get(pos))
            .copied()
    }

    fn view(&self) -> &View {
        &self.views[self.sidebar.selected().unwrap_or(0)]
    }

    fn rebuild_views(&mut self, selected: &View) {
        let mut views = vec![View::All, View::Favorites];
        views.extend((0..vault::KINDS.len()).map(View::Kind));
        let mut folders: Vec<_> = self
            .vault
            .items
            .iter()
            .filter_map(|i| i.folder.clone())
            .collect();
        folders
            .sort_unstable_by_key(|name| (name.to_lowercase(), name.clone()));
        folders.dedup();
        views
            .extend(folders.into_iter().map(|name| View::Folder(Some(name))));
        views.push(View::Folder(None));
        self.sidebar.select(Some(
            views.iter().position(|view| view == selected).unwrap_or(0),
        ));
        self.views = views;
    }

    fn filter(&mut self, keep_id: Option<&str>) {
        use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
        let pattern = Pattern::parse(
            &self.query,
            // nucleo 0.3.1 compares the whole ASCII haystack for a
            // case-sensitive prefix or suffix. Use consistent folding.
            CaseMatching::Ignore,
            Normalization::Smart,
        );
        let view = self.view().clone();
        let mut buf = Vec::new();
        let mut ranked: Vec<_> = self
            .vault
            .items
            .iter()
            .enumerate()
            .filter(|(index, _)| view.includes(&self.vault, *index))
            .filter_map(|(index, item)| {
                let hay =
                    nucleo_matcher::Utf32Str::new(&item.search, &mut buf);
                pattern
                    .score(hay, &mut self.matcher)
                    .map(|score| (score, index))
            })
            .collect();
        ranked.sort_by_cached_key(|&(score, i)| {
            (
                std::cmp::Reverse(score),
                self.vault.items[i].name.to_lowercase(),
                i,
            )
        });
        self.visible = ranked.into_iter().map(|(_, i)| i).collect();
        let pos = keep_id.and_then(|id| {
            self.visible
                .iter()
                .position(|&i| self.vault.db.entries[i].id == id)
        });
        self.entries
            .select(pos.or_else(|| (!self.visible.is_empty()).then_some(0)));
        self.selection_changed();
    }

    fn selection_changed(&mut self) {
        self.revealed = None;
        self.field_labels.clear();
        let len = self
            .index()
            .map_or(0, |i| vault::fields(&self.vault.db.entries[i]).len());
        self.fields =
            ListState::default().with_selected((len > 0).then_some(0));
    }

    fn focus_fields(&mut self) {
        if let Some(i) = self.index() {
            let entry = &self.vault.db.entries[i];
            self.field_labels = vault::fields(entry)
                .iter()
                .map(|field| {
                    field
                        .encrypted_label
                        .and_then(|label| {
                            vault::decrypt(entry, label, true).ok()
                        })
                        .filter(|label| !label.is_empty())
                        .unwrap_or_else(|| field.label.to_owned())
                })
                .collect();
            self.focus = Focus::Fields;
        }
    }

    fn move_by(&mut self, delta: isize) {
        self.revealed = None;
        match self.focus {
            Focus::Sidebar => {
                move_list(&mut self.sidebar, self.views.len(), delta);
                self.filter(None);
            }
            Focus::Entries => {
                let old = self.entries.selected();
                move_list(&mut self.entries, self.visible.len(), delta);
                if self.entries.selected() != old {
                    self.selection_changed();
                }
            }
            Focus::Fields => {
                move_list(&mut self.fields, self.field_labels.len(), delta);
            }
        }
    }

    fn notice(&mut self, text: impl Into<String>, error: bool) {
        self.message = Some((text.into(), error, Instant::now()));
    }

    fn key(&mut self, key: KeyEvent) -> Action {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        if ctrl && matches!(key.code, KeyCode::Char('c' | 'q')) {
            return Action::Quit;
        }
        if ctrl && key.code == KeyCode::Char('l') {
            return Action::Lock;
        }
        if self.session.is_none() {
            return match key.code {
                KeyCode::Enter => Action::Unlock,
                KeyCode::Esc => Action::Quit,
                _ => Action::None,
            };
        }
        match &mut self.mode {
            Mode::Help => {
                self.mode = Mode::Browse;
                return Action::None;
            }
            Mode::Add(form) => {
                match key.code {
                    KeyCode::Esc => self.mode = Mode::Browse,
                    KeyCode::Tab | KeyCode::Down => {
                        form.current = (form.current + 1) % form.inputs.len();
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        form.current = (form.current + 2) % form.inputs.len();
                    }
                    KeyCode::Backspace => {
                        form.inputs[form.current].pop();
                    }
                    KeyCode::Char(c) if !ctrl && !alt && !c.is_control() => {
                        form.inputs[form.current].push(c);
                    }
                    KeyCode::Enter if !form.inputs[0].trim().is_empty() => {
                        let Mode::Add(form) = std::mem::take(&mut self.mode)
                        else {
                            unreachable!()
                        };
                        return Action::Add(form);
                    }
                    KeyCode::Enter => self.notice("Name is required", true),
                    _ => {}
                }
                return Action::None;
            }
            Mode::Browse => {}
        }
        match key.code {
            KeyCode::Esc
                if self.focus != Focus::Entries
                    || self.revealed.is_some() =>
            {
                self.revealed = None;
                self.focus = Focus::Entries;
            }
            KeyCode::Esc if self.query.is_empty() => return Action::Quit,
            KeyCode::Esc => {
                self.query.clear();
                self.filter(None);
            }
            KeyCode::Up => self.move_by(-1),
            KeyCode::Down => self.move_by(1),
            KeyCode::PageUp if self.revealed.is_some() => {
                self.scroll_reveal(-5);
            }
            KeyCode::PageDown if self.revealed.is_some() => {
                self.scroll_reveal(5);
            }
            KeyCode::PageUp => self.move_by(-10),
            KeyCode::PageDown => self.move_by(10),
            KeyCode::Home => self.move_by(isize::MIN),
            KeyCode::End => self.move_by(isize::MAX),
            KeyCode::Left | KeyCode::BackTab => {
                self.revealed = None;
                self.focus = if self.focus == Focus::Fields {
                    Focus::Entries
                } else {
                    Focus::Sidebar
                };
            }
            KeyCode::Tab | KeyCode::Right => {
                self.revealed = None;
                match self.focus {
                    Focus::Sidebar | Focus::Fields => {
                        self.focus = Focus::Entries;
                    }
                    Focus::Entries => self.focus_fields(),
                }
            }
            KeyCode::Enter if self.focus == Focus::Sidebar => {
                self.focus = Focus::Entries;
            }
            KeyCode::Enter if self.focus == Focus::Fields => {
                return Action::Read {
                    target: Target::Selected,
                    copy: true,
                }
            }
            KeyCode::Enter => self.focus_fields(),
            KeyCode::Char('p' | 'u' | 't') if ctrl => {
                let shortcut = match key.code {
                    KeyCode::Char('p') => Shortcut::Primary,
                    KeyCode::Char('u') => Shortcut::Username,
                    _ => Shortcut::Totp,
                };
                return Action::Read {
                    target: Target::Shortcut(shortcut),
                    copy: true,
                };
            }
            KeyCode::Char('r') if ctrl => {
                if self.revealed.take().is_none() {
                    if self.focus != Focus::Fields {
                        self.focus_fields();
                    }
                    return Action::Read {
                        target: Target::Selected,
                        copy: false,
                    };
                }
            }
            KeyCode::Char('s') if ctrl => return Action::Sync,
            KeyCode::Char('e') if ctrl => {
                if let Some(i) = self.index() {
                    return Action::Edit(self.vault.db.entries[i].id.clone());
                }
            }
            KeyCode::Char('n') if ctrl => {
                self.revealed = None;
                self.mode = Mode::Add(AddForm {
                    inputs: [
                        self.query.trim().to_owned(),
                        String::new(),
                        String::new(),
                    ],
                    current: 0,
                });
            }
            KeyCode::F(1) => {
                self.revealed = None;
                self.mode = Mode::Help;
            }
            KeyCode::Backspace => {
                self.query.pop();
                self.focus = Focus::Entries;
                self.filter(None);
            }
            KeyCode::Char(c) if !ctrl && !alt && !c.is_control() => {
                self.query.push(c);
                self.focus = Focus::Entries;
                self.filter(None);
            }
            _ => {}
        }
        Action::None
    }

    fn scroll_reveal(&mut self, delta: i16) {
        if let Some(reveal) = &mut self.revealed {
            reveal.offset = reveal.offset.saturating_add_signed(delta);
        }
    }

    fn perform(
        &mut self,
        action: Action,
        screen: &mut Option<Screen>,
    ) -> anyhow::Result<()> {
        let success = match action {
            Action::None | Action::Quit | Action::Lock => return Ok(()),
            Action::Read { target, copy } => {
                return self.read_field(target, copy, screen)
            }
            Action::Unlock => {
                *screen = None;
                commands::unlock()?;
                "Unlocked"
            }
            Action::Sync => {
                self.revealed = None;
                *screen = None;
                commands::sync()?;
                "Synced"
            }
            Action::Edit(id) => {
                self.revealed = None;
                *screen = None;
                commands::edit(
                    commands::Needle::ExactId(id),
                    None,
                    None,
                    false,
                )?;
                "Editor closed"
            }
            Action::Add(form) => {
                let [name, username, uri] =
                    form.inputs.each_ref().map(|s| s.trim());
                let folder = match self.view() {
                    View::Folder(Some(folder)) => Some(folder.as_str()),
                    _ => None,
                };
                let uris = if uri.is_empty() {
                    Vec::new()
                } else {
                    vec![(uri.to_string(), None)]
                };
                *screen = None;
                commands::add(
                    name,
                    (!username.is_empty()).then_some(username),
                    &uris,
                    folder,
                )?;
                "Login added"
            }
        };
        self.revealed = None;
        let id = self.index().map(|i| self.vault.db.entries[i].id.clone());
        let view = self.view().clone();
        let (vault, session) = load_unlocked()?;
        self.vault = vault;
        self.session = Some(session);
        self.focus = Focus::Entries;
        self.rebuild_views(&view);
        self.filter(id.as_deref());
        self.notice(success, false);
        Ok(())
    }

    fn read_field(
        &mut self,
        target: Target,
        copy: bool,
        screen: &mut Option<Screen>,
    ) -> anyhow::Result<()> {
        if copy && !cfg!(feature = "clipboard") {
            anyhow::bail!("clipboard support is not built in; use Ctrl+R to reveal the field");
        }
        let i = self.index().context("no item selected")?;
        let entry = &self.vault.db.entries[i];
        let fields = vault::fields(entry);
        let field = match target {
            Target::Selected => {
                self.fields.selected().and_then(|i| fields.get(i))
            }
            Target::Shortcut(shortcut) => {
                fields.iter().find(|f| f.shortcut == shortcut)
            }
        }
        .context("item does not have that field")?;
        let protected = entry.master_password_reprompt();
        if protected {
            *screen = None;
        }
        let value =
            Zeroizing::new(vault::decrypt(entry, field.cipher, !protected)?);
        let is_code = field.shortcut == Shortcut::Totp;
        let value = if is_code {
            Zeroizing::new(commands::generate_totp(&value)?)
        } else {
            value
        };
        self.check_session();
        let session = self.session.as_deref().context("vault locked")?;
        if copy {
            #[cfg(feature = "clipboard")]
            {
                actions::clipboard_store_timed(&value, session)?;
                self.notice(
                    format!(
                        "Copied · expires after {}s if unchanged",
                        frbw::protocol::TUI_CLIPBOARD_SECONDS
                    ),
                    false,
                );
            }
            #[cfg(not(feature = "clipboard"))]
            let _ = session;
        } else {
            self.revealed = Some(Revealed {
                value,
                deadline: is_code.then(|| Instant::now() + CODE_DISPLAY),
                offset: 0,
            });
        }
        Ok(())
    }

    fn draw(&mut self, f: &mut ratatui::Frame) {
        let area = f.area();
        let [header, body, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(area);
        if self.session.is_none() {
            f.render_widget(
                Paragraph::new(
                    "Vault locked · Enter to unlock · Esc to quit",
                )
                .block(pane("frbw tui", true)),
                body,
            );
        } else {
            let heading = format!(
                " Search: {}   ·   {}/{}   ·   {}",
                safe_line(&self.query),
                self.visible.len(),
                self.vault.items.len(),
                safe_line(self.view().label())
            );
            f.render_widget(Paragraph::new(heading).fg(ACCENT), header);
            let main = if area.width >= 90 {
                let [sidebar, main] = Layout::horizontal([
                    Constraint::Length(22),
                    Constraint::Min(0),
                ])
                .areas(body);
                self.draw_sidebar(f, sidebar);
                Some(main)
            } else if self.focus == Focus::Sidebar {
                self.draw_sidebar(f, body);
                None
            } else {
                Some(body)
            };
            if let Some(main) = main {
                if main.width >= 58 {
                    let [entries, fields] = Layout::horizontal([
                        Constraint::Percentage(45),
                        Constraint::Percentage(55),
                    ])
                    .areas(main);
                    self.draw_entries(f, entries);
                    self.draw_fields(f, fields);
                } else if self.focus == Focus::Fields {
                    self.draw_fields(f, main);
                } else {
                    self.draw_entries(f, main);
                }
            }
        }
        if let Some((message, error, _)) = self
            .message
            .as_ref()
            .filter(|(_, _, t)| t.elapsed() < Duration::from_secs(5))
        {
            f.render_widget(
                Paragraph::new(safe_line(message)).fg(if *error {
                    Color::Red
                } else {
                    Color::Green
                }),
                footer,
            );
        } else if self.session.is_some() {
            let text = match self.focus {
                Focus::Sidebar => "↑↓ filter · → items · F1 help",
                Focus::Entries => "← filters · ↵ fields · ^P password · ^U user · ^T TOTP · F1 help",
                Focus::Fields if cfg!(feature = "clipboard") => "↑↓ field · ↵ copy · ^R reveal/hide · Esc back · F1 help",
                Focus::Fields => "↑↓ field · ^R reveal/hide · Esc back · F1 help",
            };
            f.render_widget(Paragraph::new(text), footer);
        }
        match &self.mode {
            Mode::Browse => {}
            Mode::Help => draw_popup(
                f,
                area,
                "frbw tui · help",
                concat!(
                "Type to search  ('exact, ^prefix, suffix$, !not)\n",
                "↑↓ PgUp PgDn Home End   Move\n",
                "← / Shift+Tab           Sidebar / back\n",
                "→ / Tab / Enter         Fields\n",
                "Enter                   Copy selected field\n",
                "Ctrl+P / U / T           Copy primary value / user / TOTP\n",
                "Ctrl+R                  Reveal or hide selected field\n",
                "PgUp / PgDn             Scroll a revealed value\n",
                "Ctrl+N / E               New login / edit in your editor\n",
                "Ctrl+S / L               Sync / lock and quit\n",
                "Esc / Ctrl+Q            Back or quit / quit\n",
                "Any key closes help",
            ),
            ),
            Mode::Add(form) => {
                let labels = ["Name", "Username", "URI"];
                let mut text = String::new();
                for (i, label) in labels.iter().enumerate() {
                    use std::fmt::Write as _;
                    let marker = if i == form.current { "❯" } else { " " };
                    let _ = writeln!(
                        text,
                        "{marker} {label:<8} {}",
                        safe_line(&form.inputs[i])
                    );
                }
                text.push_str(
                    "\nTab: next input · Enter: open editor · Esc: cancel",
                );
                draw_popup(f, area, "New login", &text);
            }
        }
    }

    fn draw_sidebar(&mut self, f: &mut ratatui::Frame, area: Rect) {
        let rows = self.views.iter().map(|view| safe_line(view.label()));
        f.render_stateful_widget(
            list(rows, "Filters", self.focus == Focus::Sidebar),
            area,
            &mut self.sidebar,
        );
    }

    fn draw_entries(&mut self, f: &mut ratatui::Frame, area: Rect) {
        let rows = self.visible.iter().map(|&i| {
            let item = &self.vault.items[i];
            let star = if self.vault.db.entries[i].favorite {
                "★ "
            } else {
                ""
            };
            let mut row = format!("{star}{}", safe_line(&item.name));
            for extra in item
                .username
                .iter()
                .chain(item.folder.iter())
                .filter(|s| !s.is_empty())
            {
                row.push_str(" · ");
                row.push_str(&safe_line(extra));
            }
            row
        });
        if self.visible.is_empty() {
            f.render_widget(
                Paragraph::new("No matching items")
                    .block(pane("Items", self.focus == Focus::Entries)),
                area,
            );
        } else {
            f.render_stateful_widget(
                list(rows, "Items", self.focus == Focus::Entries),
                area,
                &mut self.entries,
            );
        }
    }

    fn draw_fields(&mut self, f: &mut ratatui::Frame, area: Rect) {
        let Some(i) = self.index() else { return };
        let entry = &self.vault.db.entries[i];
        let title = format!(
            "{} · {}{}",
            vault::KINDS[vault::kind(entry)],
            safe_line(&self.vault.items[i].name),
            if entry.master_password_reprompt() {
                " · protected"
            } else {
                ""
            }
        );
        let field_area = self.revealed.as_ref().map_or(area, |reveal| {
            let [fields, detail] = Layout::vertical([
                Constraint::Percentage(50),
                Constraint::Percentage(50),
            ])
            .areas(area);
            f.render_widget(
                Paragraph::new(safe_text(&reveal.value, true))
                    .wrap(Wrap { trim: false })
                    .scroll((reveal.offset, 0))
                    .block(pane("Revealed · Ctrl+R to hide", true)),
                detail,
            );
            fields
        });
        let mut rows = vault::fields(entry)
            .into_iter()
            .enumerate()
            .map(|(i, field)| {
                let label = self
                    .field_labels
                    .get(i)
                    .map_or(field.label, String::as_str);
                format!("{}  ••••••••", safe_line(label))
            })
            .peekable();
        if rows.peek().is_none() {
            f.render_widget(
                Paragraph::new("No fields")
                    .block(pane(&title, self.focus == Focus::Fields)),
                field_area,
            );
        } else {
            f.render_stateful_widget(
                list(rows, &title, self.focus == Focus::Fields),
                field_area,
                &mut self.fields,
            );
        }
    }
}

fn pane(title: &str, focus: bool) -> Block<'_> {
    Block::bordered()
        .title(title)
        .border_style(Style::new().fg(if focus {
            ACCENT
        } else {
            Color::DarkGray
        }))
}

fn list(
    rows: impl IntoIterator<Item = String>,
    title: &str,
    focus: bool,
) -> List<'_> {
    List::new(rows)
        .block(pane(title, focus))
        .highlight_style(Style::new().add_modifier(Modifier::REVERSED))
        .highlight_symbol("› ")
}

fn draw_popup(f: &mut ratatui::Frame, area: Rect, title: &str, text: &str) {
    let h = u16::try_from(text.lines().count() + 2)
        .unwrap_or(u16::MAX)
        .min(area.height);
    let w = 66.min(area.width);
    let popup = Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    );
    f.render_widget(Clear, popup);
    f.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .block(pane(title, true)),
        popup,
    );
}

fn move_list(state: &mut ListState, len: usize, delta: isize) {
    state.select(len.checked_sub(1).map(|last| {
        state
            .selected()
            .unwrap_or(0)
            .saturating_add_signed(delta)
            .min(last)
    }));
}

fn safe_line(text: &str) -> String {
    safe_text(text, false)
}

// Vault text is untrusted. Never give raw control characters to the terminal;
// preserve line breaks only in the explicit multiline reveal pane.
fn safe_text(text: &str, multiline: bool) -> String {
    text.chars()
        .map(|c| match c {
            '\n' if multiline => '\n',
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() => '�',
            c => c,
        })
        .collect()
}
