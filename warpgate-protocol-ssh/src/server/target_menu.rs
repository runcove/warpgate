use std::io::{self, Cursor};
use std::ops::Deref;
use std::sync::Arc;

use bytes::Bytes;
use ratatui::backend::{Backend, ClearType, CrosstermBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::layout::{Constraint, Layout, Position, Rect, Size};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{
    Block, BorderType, Borders, HighlightSpacing, List, ListItem, ListState, Paragraph,
};
use ratatui::{Terminal, TerminalOptions, Viewport};
use termwiz::input::{InputEvent, InputParser, KeyCode, Modifiers};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::task::AbortOnDropHandle;
use tui_input::{Input, InputRequest};
use warpgate_common::eventhub::{EventSender, EventSubscription};
use warpgate_common::fuzzy::fuzzy_rank;
use warpgate_common::{Target, TargetId, TargetSSHOptions, UserSessionId, WarpgateError};

use crate::connection_memory::MenuPlace;
use crate::server::session::Event;

const HEADER_HEIGHT: u16 = 6;

type MenuTerminal = Terminal<VirtualTerminalBackend>;

/// A virtual backend that renders to a buffer and fakes a terminal size
/// need this because `CrosstermBackend` checks PTY size by querying the actual local PTY
struct VirtualTerminalBackend {
    inner: CrosstermBackend<Cursor<Vec<u8>>>,
    size: Size,
    cursor_position: Position,
}

impl VirtualTerminalBackend {
    const fn new(size: Size) -> Self {
        Self {
            inner: CrosstermBackend::new(Cursor::new(Vec::new())),
            size,
            cursor_position: Position::ORIGIN,
        }
    }

    const fn set_size(&mut self, size: Size) {
        self.size = size;
    }

    /// Returns all output produced since the last call and resets the buffer.
    fn take_output(&mut self) -> Vec<u8> {
        let writer = self.inner.writer_mut();
        writer.set_position(0);
        std::mem::take(writer.get_mut())
    }
}

impl Backend for VirtualTerminalBackend {
    type Error = io::Error;

    fn draw<'a, I>(&mut self, content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        let mut last_cell: Option<(u16, u16)> = None;
        self.inner
            .draw(content.inspect(|(x, y, _)| last_cell = Some((*x, *y))))?;

        // Cursor is now behind the last drawn cell
        if let Some((x, y)) = last_cell {
            self.cursor_position = Position {
                x: x.saturating_add(1).min(self.size.width.saturating_sub(1)),
                y,
            };
        }
        Ok(())
    }

    fn hide_cursor(&mut self) -> io::Result<()> {
        self.inner.hide_cursor()
    }

    fn show_cursor(&mut self) -> io::Result<()> {
        self.inner.show_cursor()
    }

    fn get_cursor_position(&mut self) -> io::Result<Position> {
        Ok(self.cursor_position)
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        let position = position.into();
        self.cursor_position = position;
        self.inner.set_cursor_position(position)
    }

    fn clear(&mut self) -> io::Result<()> {
        self.inner.clear()
    }

    fn clear_region(&mut self, clear_type: ClearType) -> io::Result<()> {
        self.inner.clear_region(clear_type)
    }

    fn size(&self) -> io::Result<Size> {
        Ok(self.size)
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        Ok(WindowSize {
            columns_rows: self.size,
            pixels: Size::new(0, 0),
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct DrawState {
    list_state: ListState,
    username_display: String,
    filter_value: String,
    filter_cursor: usize,
    list_items: Option<Vec<ListItem<'static>>>,
    no_entry_msg: &'static str,
}

#[derive(Debug)]
pub enum MenuEvent {
    /// Holds its place among the [`FRAMES_UNREAD`] until all copies of it are
    /// gone: the client was sent it, on every terminal
    Render(Bytes),
    Selected(TargetId),
    Abort,
}

pub struct TargetMenu<T: Clone> {
    entries: Vec<MenuEntry<T>>,
    filter_input: Input,
    list_state: ListState,
    input_parser: InputParser,
    /// Bytes given to the parser since it last made out a key
    unfinished_input: usize,
    username: String,
    terminal: MenuTerminal,
    /// The terminal's, for which the last frame was drawn
    last_size: Size,
    terminal_width: u16,
    terminal_height: u16,
}

pub struct MenuEntry<T: Clone> {
    pub label: String,
    pub description: String,
    pub value: T,
}

pub enum MenuInputResult<T: Clone> {
    Redraw,
    Selected(T),
    Abort,
}

/// The menu keeps two copies of the screen it draws, so it draws no more than
/// this of a larger one.
pub const MAX_MENU_COLS: u16 = 240;
pub const MAX_MENU_ROWS: u16 = 80;

/// Longer than any target's name.
const MAX_FILTER_LENGTH: usize = 256;

/// The most input that is kept of one message for the menu, or for another
/// question on the screen: a person's keys come one or a few at a time.
pub const MAX_MENU_INPUT: usize = 256;

/// The most the input parser may hold for a key it has not made out yet.
const MAX_UNFINISHED_INPUT: usize = 4 * MAX_MENU_INPUT;

/// Frames that wait for a client to read them, until russh has sent them,
/// whichever of the session's menus drew them.
const FRAMES_UNREAD: usize = 2;

pub fn places_for_frames() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(FRAMES_UNREAD))
}

const CTRL_C: &[u8] = b"\x03";
const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

/// The menu on the client's terminals. It ends when this is dropped, not by
/// itself: it can send events, so the ones it waits for never run out.
pub struct ShownMenu {
    _task: AbortOnDropHandle<()>,
    keys: Keys,
    /// Shared with the menu that takes the place of this one
    place: Arc<MenuPlace>,
}

impl ShownMenu {
    /// The keys for the menu in one message of the client's input.
    pub fn keys(&mut self, input: &[u8]) -> Bytes {
        self.keys.of(input)
    }

    pub fn place(&self) -> Arc<MenuPlace> {
        self.place.clone()
    }

    #[cfg(test)]
    pub fn task(&self) -> tokio::task::AbortHandle {
        self._task.abort_handle()
    }
}

/// Takes out of the input what is no key of the menu: other than ASCII, and
/// pastes, which the input parser would collect without a limit and which must
/// not choose a target with the line ends in them.
#[derive(Default)]
struct Keys {
    in_paste: bool,
    /// Bytes of the paste's start, or of its end, that have come so far
    matched: usize,
}

impl Keys {
    fn of(&mut self, input: &[u8]) -> Bytes {
        if input == CTRL_C {
            *self = Self::default();
            return Bytes::from_static(CTRL_C);
        }
        let mut keys = vec![];
        for &byte in input {
            let mark = if self.in_paste {
                PASTE_END
            } else {
                PASTE_START
            };
            if mark.get(self.matched) == Some(&byte) {
                self.matched += 1;
                if self.matched == mark.len() {
                    *self = Self {
                        in_paste: !self.in_paste,
                        matched: 0,
                    };
                }
                continue;
            }
            // It was another key. Only the first byte of a mark is an ESC, so
            // that is the only place where one can begin anew.
            if !self.in_paste {
                keys.extend(mark.iter().take(self.matched));
            }
            self.matched = usize::from(mark.first() == Some(&byte));
            if self.matched == 0 && !self.in_paste && byte.is_ascii() {
                keys.push(byte);
            }
        }
        keys.truncate(MAX_MENU_INPUT);
        Bytes::from(keys)
    }
}

impl<T: Clone> TargetMenu<T> {
    pub fn new(
        mut entries: Vec<MenuEntry<T>>,
        username: String,
        terminal_width: u16,
        terminal_height: u16,
    ) -> Result<Self, WarpgateError> {
        entries.sort_by(|a, b| natord::compare_ignore_case(&a.label, &b.label));
        let terminal = Terminal::with_options(
            VirtualTerminalBackend::new(Size::new(terminal_width, terminal_height)),
            TerminalOptions {
                viewport: Viewport::Fixed(Rect::default()),
            },
        )?;
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        Ok(Self {
            entries,
            filter_input: Input::default(),
            list_state,
            input_parser: InputParser::new(),
            unfinished_input: 0,
            username,
            terminal,
            last_size: Size::default(),
            terminal_width,
            terminal_height,
        })
    }

    pub fn render(&mut self) -> Result<String, WarpgateError> {
        let visible_indices = self.visible_indices();
        self.render_frame(&visible_indices)
    }

    pub fn handle_input(&mut self, data: &[u8]) -> Option<MenuInputResult<T>> {
        let mut redraw = false;
        let mut events = vec![];
        self.input_parser
            .parse(data, |event| events.push(event), true);
        self.unfinished_input = if events.is_empty() {
            self.unfinished_input.saturating_add(data.len())
        } else {
            0
        };
        if self.unfinished_input > MAX_UNFINISHED_INPUT {
            self.input_parser = InputParser::new();
            self.unfinished_input = 0;
        }
        for event in events {
            let InputEvent::Key(key_event) = event else {
                continue;
            };
            match (key_event.key, key_event.modifiers) {
                (KeyCode::Char('k' | 'K'), Modifiers::NONE)
                | (KeyCode::UpArrow | KeyCode::ApplicationUpArrow, _) => {
                    self.move_up();
                    redraw = true;
                }
                (KeyCode::Char('j' | 'J'), Modifiers::NONE)
                | (KeyCode::DownArrow | KeyCode::ApplicationDownArrow, _) => {
                    self.move_down();
                    redraw = true;
                }
                (KeyCode::PageUp, _) => {
                    self.move_page_up();
                    redraw = true;
                }
                (KeyCode::PageDown, _) => {
                    self.move_page_down();
                    redraw = true;
                }
                (KeyCode::Enter, _) => {
                    let visible_indices = self.visible_indices();
                    let sel = self.list_state.selected().unwrap_or(0);
                    if let Some(&entry_idx) = visible_indices.get(sel) {
                        let selected = self.entries.get(entry_idx).map(|e| e.value.clone());
                        return selected.map(MenuInputResult::Selected);
                    }
                }
                (KeyCode::Backspace, _) => {
                    if !self.filter_input.value().is_empty() {
                        self.filter_input.handle(InputRequest::DeletePrevChar);
                        self.list_state.select(Some(0));
                        redraw = true;
                    }
                }
                (KeyCode::Delete, _) => {
                    if !self.filter_input.value().is_empty() {
                        self.filter_input.handle(InputRequest::DeleteNextChar);
                        self.list_state.select(Some(0));
                        redraw = true;
                    }
                }
                (KeyCode::Char('c'), modifiers) if modifiers.contains(Modifiers::CTRL) => {
                    return Some(MenuInputResult::Abort);
                }
                (KeyCode::Char(ch), Modifiers::NONE)
                    if (ch.is_ascii_graphic() || ch == ' ')
                        && self.filter_input.value().len() < MAX_FILTER_LENGTH =>
                {
                    self.filter_input.handle(InputRequest::InsertChar(ch));
                    self.list_state.select(Some(0));
                    redraw = true;
                }
                _ => {}
            }
        }

        if redraw {
            Some(MenuInputResult::Redraw)
        } else {
            None
        }
    }

    fn build_draw_state(&mut self, visible_indices: &[usize]) -> DrawState {
        let username_display = format!(" {} ", self.username);

        let no_entry_msg: &'static str = if self.entries.is_empty() {
            "No authorized SSH targets are available for this account."
        } else {
            "No targets match the current filter."
        };

        let list_items = if visible_indices.is_empty() {
            None
        } else {
            Some(
                visible_indices
                    .iter()
                    .filter_map(|&i| self.entries.get(i))
                    .map(|e| ListItem::new(e.label.clone()))
                    .collect(),
            )
        };

        DrawState {
            list_state: std::mem::take(&mut self.list_state),
            username_display,
            filter_value: self.filter_input.value().to_string(),
            filter_cursor: self.filter_input.visual_cursor(),
            list_items,
            no_entry_msg,
        }
    }

    fn render_frame(&mut self, visible_indices: &[usize]) -> Result<String, WarpgateError> {
        let mut draw_state = self.build_draw_state(visible_indices);

        let area = Rect::new(0, 0, self.terminal_width.min(MAX_MENU_COLS), self.rows());
        let terminal_size = Size::new(self.terminal_width, self.terminal_height);

        if terminal_size != self.last_size {
            self.terminal.backend_mut().set_size(area.as_size());
            // All of it, also where a larger terminal has no menu
            self.terminal.backend_mut().clear()?;
            self.terminal.resize(area)?;
            self.last_size = terminal_size;
        }

        self.terminal.draw(|frame| {
            let [header_area, body_area]: [Rect; 2] = {
                let areas =
                    Layout::vertical([Constraint::Length(HEADER_HEIGHT), Constraint::Min(1)])
                        .split(frame.area());
                #[allow(clippy::unwrap_used, reason = "hardcoded size")]
                areas.deref().try_into().unwrap()
            };

            let header_block = Block::default()
                .border_style(Style::default().fg(Color::DarkGray))
                .border_type(BorderType::Plain)
                .borders(Borders::BOTTOM);
            let header_block_area = header_block.inner(header_area);

            let [
                header_block_area_subdiv_0,
                _,
                header_block_area_subdiv_2,
                _,
                header_block_area_subdiv_4,
            ]: [Rect; 5] = {
                let header_block_area_subdivs =
                    Layout::vertical([Constraint::Length(1); 5].as_slice())
                        .split(header_block_area);
                #[allow(clippy::unwrap_used, reason = "hardcoded size")]
                header_block_area_subdivs.deref().try_into().unwrap()
            };
            frame.render_widget(header_block, header_area);

            frame.render_widget(
                Paragraph::new(
                    Line::from("↑ / ↓ / Enter to connect. Type to filter. Ctrl-C to exit.").gray(),
                ),
                header_block_area_subdiv_2,
            );

            let [title_col_0, title_col_1]: [Rect; 2] = {
                let title_cols = Layout::horizontal([
                    Constraint::Min(0),
                    Constraint::Length(draw_state.username_display.chars().count() as u16),
                ])
                .split(header_block_area_subdiv_0);

                #[allow(clippy::unwrap_used, reason = "hardcoded size")]
                title_cols.deref().try_into().unwrap()
            };

            frame.render_widget(Paragraph::new("Welcome to Warpgate"), title_col_0);
            frame.render_widget(
                Paragraph::new(Line::from(draw_state.username_display.clone().gray())),
                title_col_1,
            );

            let [filter_col_0, filter_col_1]: [Rect; 2] = {
                let filter_cols = Layout::horizontal([Constraint::Length(8), Constraint::Min(0)])
                    .split(header_block_area_subdiv_4);

                #[allow(clippy::unwrap_used, reason = "hardcoded size")]
                filter_cols.deref().try_into().unwrap()
            };

            frame.render_widget(Paragraph::new("Filter: "), filter_col_0);
            frame.render_widget(
                Paragraph::new(draw_state.filter_value.as_str()),
                filter_col_1,
            );
            frame.set_cursor_position((
                filter_col_1.x + draw_state.filter_cursor as u16,
                filter_col_1.y,
            ));

            if let Some(items) = draw_state.list_items.take() {
                let list = List::new(items)
                    .highlight_symbol(" → ")
                    .highlight_spacing(HighlightSpacing::Always)
                    .highlight_style(
                        Style::default()
                            .fg(Color::White)
                            .bg(Color::Blue)
                            .add_modifier(Modifier::BOLD),
                    );
                frame.render_stateful_widget(list, body_area, &mut draw_state.list_state);
            } else {
                frame.render_widget(Paragraph::new(draw_state.no_entry_msg), body_area);
            }
        })?;

        self.list_state = draw_state.list_state;

        let bytes = self.terminal.backend_mut().take_output();
        Ok(String::from_utf8(bytes)?)
    }

    fn page_size(&self) -> usize {
        self.rows().saturating_sub(HEADER_HEIGHT).max(1) as usize
    }

    fn rows(&self) -> u16 {
        self.terminal_height.min(MAX_MENU_ROWS)
    }

    fn move_up(&mut self) {
        let visible_len = self.visible_indices().len();
        if visible_len == 0 {
            return;
        }
        let current = self.list_state.selected().unwrap_or(0);
        self.list_state.select(Some(if current == 0 {
            visible_len - 1
        } else {
            current - 1
        }));
    }

    fn move_down(&mut self) {
        let visible_len = self.visible_indices().len();
        if visible_len == 0 {
            return;
        }
        let current = self.list_state.selected().unwrap_or(0);
        self.list_state.select(Some((current + 1) % visible_len));
    }

    fn move_page_up(&mut self) {
        let visible_len = self.visible_indices().len();
        if visible_len == 0 {
            return;
        }
        let current = self.list_state.selected().unwrap_or(0);
        self.list_state
            .select(Some(current.saturating_sub(self.page_size())));
    }

    fn move_page_down(&mut self) {
        let visible_len = self.visible_indices().len();
        if visible_len == 0 {
            return;
        }
        let current = self.list_state.selected().unwrap_or(0);
        self.list_state
            .select(Some((current + self.page_size()).min(visible_len - 1)));
    }

    fn visible_indices(&self) -> Vec<usize> {
        if self.filter_input.value().is_empty() {
            return (0..self.entries.len()).collect();
        }

        let indexed: Vec<_> = self.entries.iter().enumerate().collect();
        fuzzy_rank(&indexed, self.filter_input.value(), |(_, e)| {
            vec![e.label.as_str(), e.description.as_str()]
        })
        .into_iter()
        .map(|(idx, _)| *idx)
        .collect()
    }

    /// restore terminal state
    pub fn cleanup(&mut self) -> Result<String, WarpgateError> {
        let _ = self.terminal.backend_mut().take_output();
        self.terminal.show_cursor()?;
        let bytes = self.terminal.backend_mut().take_output();
        Ok(String::from_utf8(bytes)?)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_target_menu_loop(
    id: UserSessionId,
    username: String,
    entries: Vec<(Target, TargetSSHOptions)>,
    mut subscription: EventSubscription<Event>,
    sender: EventSender<Event>,
    screen: (u16, u16),
    unread: Arc<Semaphore>,
    place: Arc<MenuPlace>,
) -> anyhow::Result<ShownMenu> {
    let name = format!("SSH {id} target menu loop");
    let task = tokio::task::Builder::new().name(&name).spawn(async move {
        if let Err(error) = run_target_menu_loop(
            entries,
            username,
            &mut subscription,
            &sender,
            screen,
            &unread,
        )
        .await
        {
            tracing::error!(?error, "Target menu error");
            let _ = sender.send_once(Event::Menu(MenuEvent::Abort)).await;
        }
    })?;

    Ok(ShownMenu {
        _task: AbortOnDropHandle::new(task),
        keys: Keys::default(),
        place,
    })
}

/// The bytes of a frame, with its place among those the client has not read.
struct Frame {
    output: String,
    _place: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Frame {
    fn as_ref(&self) -> &[u8] {
        self.output.as_bytes()
    }
}

/// A frame to send, once the client has taken the ones before.
async fn frame(output: String, unread: &Arc<Semaphore>) -> Result<MenuEvent, WarpgateError> {
    let place = unread
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| WarpgateError::InconsistentState("The menu has ended".into()))?;
    Ok(MenuEvent::Render(Bytes::from_owner(Frame {
        output,
        _place: place,
    })))
}

async fn run_target_menu_loop(
    entries: Vec<(Target, TargetSSHOptions)>,
    username: String,
    subscription: &mut EventSubscription<Event>,
    sender: &EventSender<Event>,
    (terminal_width, terminal_height): (u16, u16),
    unread: &Arc<Semaphore>,
) -> Result<(), WarpgateError> {
    let mut menu = TargetMenu::new(
        entries
            .into_iter()
            .map(|(target, options)| MenuEntry {
                label: target.name.clone(),
                description: target.description.clone(),
                value: (target, options),
            })
            .collect(),
        username,
        terminal_width,
        terminal_height,
    )?;

    if sender
        .send_once(Event::Menu(frame(menu.render()?, unread).await?))
        .await
        .is_err()
    {
        return Ok(());
    }

    while let Some(event) = subscription.recv().await {
        match event {
            Event::MenuRedraw(new_width, new_height) => {
                menu.terminal_width = new_width;
                menu.terminal_height = new_height;
                if sender
                    .send_once(Event::Menu(frame(menu.render()?, unread).await?))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Event::ConsoleInput(data) => {
                let action = match menu.handle_input(&data) {
                    None => None,
                    Some(MenuInputResult::Redraw) => Some(frame(menu.render()?, unread).await?),
                    Some(MenuInputResult::Abort) => Some(MenuEvent::Abort),
                    Some(MenuInputResult::Selected((target, _options))) => {
                        Some(MenuEvent::Selected(target.id))
                    }
                };

                let terminal = matches!(action, Some(MenuEvent::Selected(..) | MenuEvent::Abort));

                if terminal {
                    // restore terminal state
                    if sender
                        .send_once(Event::Menu(frame(menu.cleanup()?, unread).await?))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }

                if let Some(action) = action
                    && sender.send_once(Event::Menu(action)).await.is_err()
                {
                    break;
                }

                if terminal {
                    break;
                }
            }
            Event::Command(_)
            | Event::ServerHandler(_)
            | Event::ServiceOutput(_)
            | Event::Client(_)
            | Event::Menu(_)
            | Event::AdminApprovalPending
            | Event::AdminApprovalResolved { .. }
            | Event::ClientChannelOpenResult(_, _)
            | Event::ServerChannelOpenResult(_, _) => {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;
    use warpgate_common::eventhub::EventHub;

    use super::*;
    use crate::connection_memory::ConnectionMemory;

    fn make_menu() -> TargetMenu<u32> {
        // Must work without a local TTY (Warpgate normally runs without one) -
        // this is what regressed in #2050.
        TargetMenu::new(
            vec![
                MenuEntry {
                    description: String::new(),
                    label: "alpha".into(),
                    value: 1,
                },
                MenuEntry {
                    description: String::new(),
                    label: "bravo".into(),
                    value: 2,
                },
            ],
            "user".into(),
            120,
            40,
        )
        .expect("menu creation should not require a local TTY")
    }

    #[test]
    fn renders_without_a_local_tty() {
        let mut menu = make_menu();
        let out = menu
            .render()
            .expect("rendering should not require a local TTY");
        assert!(out.contains("alpha"));
        assert!(out.contains("bravo"));
        assert!(out.contains("Warpgate"));
    }

    #[test]
    fn handles_input_and_selection() {
        let mut menu = make_menu();
        menu.render().expect("initial render failed");

        // Down arrow
        let result = menu.handle_input(b"\x1b[B");
        assert!(matches!(result, Some(MenuInputResult::Redraw)));
        menu.render().expect("redraw failed");

        // Enter selects the second entry
        let result = menu.handle_input(b"\r");
        assert!(matches!(result, Some(MenuInputResult::Selected(2))));
    }

    /// The screen's size and the filter's length are the client's to choose, and
    /// neither grows the menu.
    #[test]
    fn the_client_does_not_choose_what_the_menu_holds() {
        let mut menu = make_menu();
        menu.terminal_width = 1024;
        menu.terminal_height = 512;
        let out = menu.render().unwrap();
        assert!(out.contains("alpha"), "a large screen still has the menu");
        let drawn = menu.terminal.get_frame().area().area();
        assert!(drawn <= u32::from(MAX_MENU_COLS) * u32::from(MAX_MENU_ROWS));
        menu.terminal_height = 500;
        let out = menu.render().unwrap();
        assert!(
            out.contains("alpha"),
            "a terminal of a new size gets it all"
        );

        for _ in 0..100 {
            menu.handle_input(&[b'a'; MAX_MENU_INPUT]);
        }
        assert_eq!(menu.filter_input.value().len(), MAX_FILTER_LENGTH);
        menu.render().unwrap();
        menu.handle_input(&[0x7f; MAX_FILTER_LENGTH]);
        assert_eq!(menu.filter_input.value(), "", "it can be taken back");
    }

    /// A paste is no key, however it is cut into messages, and one that never
    /// ends leaves Ctrl-C.
    #[test]
    fn pastes_are_not_keys() {
        let input = b"a\x1b[200~x\r\xff\x1b[Ay\x1b\x1b[201~b\x1b[B\xc3\xa9c";
        for size in 1..=input.len() {
            let mut keys = Keys::default();
            let got: Vec<u8> = input.chunks(size).flat_map(|part| keys.of(part)).collect();
            assert_eq!(got, b"ab\x1b[Bc", "in parts of {size}");
        }
        let mut keys = Keys::default();
        assert_eq!(keys.of(&[b'a'; 10_000]).len(), MAX_MENU_INPUT);
        assert!(keys.of(b"\x1b[200~\r\r").is_empty());
        assert_eq!(keys.of(CTRL_C), CTRL_C);
        assert_eq!(keys.of(b"a"), &b"a"[..]);
    }

    /// A client that reads nothing does not make frames pile up for it.
    #[tokio::test]
    async fn frames_wait_for_the_client() {
        let (hub, sender) = EventHub::setup(64);
        let mut frames = hub.subscribe(|e| matches!(e, Event::Menu(_))).await;
        let input = hub.subscribe(|e| matches!(e, Event::MenuRedraw(..))).await;
        let id = UserSessionId(uuid::Uuid::new_v4());
        let places = places_for_frames();
        let memory = Arc::new(ConnectionMemory::default());
        let _menu = spawn_target_menu_loop(
            id,
            "user".into(),
            vec![],
            input,
            sender.clone(),
            (80, 24),
            places,
            Arc::new(memory.menu_place().unwrap()),
        )
        .unwrap();
        for width in 100..110 {
            let redraw = Event::MenuRedraw(width, 24);
            assert!(sender.try_send_once(redraw).await.is_ok());
        }
        let mut unread = vec![];
        // Only the bytes are kept, as russh does: they hold the place.
        while let Ok(frame) = timeout(Duration::from_millis(300), frames.recv()).await {
            let Some(Event::Menu(MenuEvent::Render(bytes))) = frame else {
                panic!("not a frame");
            };
            unread.push(bytes.slice(1..));
        }
        assert_eq!(unread.len(), FRAMES_UNREAD);
        unread.clear();
        let next = timeout(Duration::from_secs(10), frames.recv()).await;
        assert!(next.is_ok(), "it goes on once they are read");
    }

    #[test]
    fn resize_renders_full_frame() {
        let mut menu = make_menu();
        menu.render().expect("initial render failed");

        menu.terminal_width = 80;
        menu.terminal_height = 24;
        let out = menu.render().expect("render after resize failed");
        assert!(out.contains("alpha"));
    }

    // Lexicographic sort places "210-db" directly under "20-web" (issue #2433).
    // Natural/human sort puts numeric prefixes in numeric order: 20, 22, 210.
    #[test]
    fn sorts_targets_in_natural_numeric_order() {
        let mut menu = TargetMenu::new(
            vec![
                MenuEntry {
                    description: String::new(),
                    label: "210-db".into(),
                    value: 210,
                },
                MenuEntry {
                    description: String::new(),
                    label: "20-web".into(),
                    value: 20,
                },
                MenuEntry {
                    description: String::new(),
                    label: "22-app".into(),
                    value: 22,
                },
            ],
            "user".into(),
            120,
            40,
        )
        .expect("menu creation should succeed");

        menu.render().expect("initial render failed");

        // First item is 20-web under both sorts; the second item is the
        // regression: lexicographic would select 210-db, natural selects 22-app.
        let result = menu.handle_input(b"\x1b[B");
        assert!(matches!(result, Some(MenuInputResult::Redraw)));
        menu.render().expect("redraw failed");

        let result = menu.handle_input(b"\r");
        assert!(
            matches!(result, Some(MenuInputResult::Selected(22))),
            "expected 22-app as second item in natural order"
        );
    }

    #[test]
    fn filter_matches_description() {
        let mut menu = TargetMenu::new(
            vec![
                MenuEntry {
                    label: "alpha".into(),
                    description: String::new(),
                    value: 1,
                },
                MenuEntry {
                    label: "srv-01".into(),
                    description: "Production server - prod-lyon site".into(),
                    value: 2,
                },
            ],
            "user".into(),
            120,
            40,
        )
        .expect("menu creation should succeed");

        menu.handle_input(b"lyon prod");
        let result = menu.handle_input(b"\r");
        assert!(matches!(result, Some(MenuInputResult::Selected(2))));
    }
}
