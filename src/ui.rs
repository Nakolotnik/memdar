use crate::analysis::{LeakInfo, LeakParams, detect_leaks};
use crate::db;
use crate::procfs::{self, ProcessSample};
use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Sparkline, Table, TableState,
        Tabs, Wrap,
    },
};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::io::stdout;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const REFRESH_EVERY: Duration = Duration::from_secs(3);
const LEAK_SCAN_EVERY: Duration = Duration::from_secs(30);
const HISTORY_WINDOW_SECS: f64 = 86400.0;
const RECORDER_LIVE_SECS: f64 = 120.0;
const PAGE_SIZE: usize = 10;

struct Palette;
impl Palette {
    const PANEL_BG: Color = Color::Rgb(18, 28, 31);
    const MINT: Color = Color::Rgb(160, 224, 208);
    const MINT_DIM: Color = Color::Rgb(90, 140, 130);
    const SLATE: Color = Color::Rgb(120, 150, 155);
    const DITHER: Color = Color::Rgb(40, 65, 68);
    const CORAL: Color = Color::Rgb(240, 128, 128);
    const AMBER: Color = Color::Rgb(235, 190, 120);
    const CYAN_ACCENT: Color = Color::Rgb(100, 200, 240);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TabIndex {
    Processes = 0,
    Leaks = 1,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SortKey {
    TreePss,
    SelfPss,
    Swap,
    Oom,
    Pid,
    Name,
}

impl SortKey {
    fn next(self) -> Self {
        match self {
            SortKey::TreePss => SortKey::SelfPss,
            SortKey::SelfPss => SortKey::Swap,
            SortKey::Swap => SortKey::Oom,
            SortKey::Oom => SortKey::Pid,
            SortKey::Pid => SortKey::Name,
            SortKey::Name => SortKey::TreePss,
        }
    }

    fn label(self) -> &'static str {
        match self {
            SortKey::TreePss => "Tree PSS ▼",
            SortKey::SelfPss => "Self PSS ▼",
            SortKey::Swap => "Swap ▼",
            SortKey::Oom => "OOM score ▼",
            SortKey::Pid => "PID ▲",
            SortKey::Name => "Name ▲",
        }
    }

    fn compare(self, a: &ProcessSample, b: &ProcessSample) -> std::cmp::Ordering {
        match self {
            SortKey::TreePss => b.subtree_pss_kb.cmp(&a.subtree_pss_kb),
            SortKey::SelfPss => b.pss_kb.cmp(&a.pss_kb),
            SortKey::Swap => b.swap_kb.cmp(&a.swap_kb),
            SortKey::Oom => b.oom_score.cmp(&a.oom_score),
            SortKey::Pid => a.pid.cmp(&b.pid),
            SortKey::Name => a.comm.to_lowercase().cmp(&b.comm.to_lowercase()),
        }
        .then_with(|| a.pid.cmp(&b.pid))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum InputMode {
    Normal,
    Filter,
}

enum RecorderState {
    NoDatabase,
    Empty,
    Live(f64),
    Stale(f64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fold {
    Leaf,
    Collapsed,
    Expanded,
}

struct ProcRow {
    idx: usize,
    prefix: String,
    fold: Fold,
}

struct TreeWalk<'a> {
    samples: &'a [ProcessSample],
    children: &'a HashMap<u32, Vec<usize>>,
    expanded: &'a HashSet<u32>,
    visible: Option<&'a HashSet<usize>>,
    rows: Vec<ProcRow>,
}

impl TreeWalk<'_> {
    fn is_visible(&self, i: usize) -> bool {
        self.visible.is_none_or(|v| v.contains(&i))
    }

    fn visit(&mut self, nodes: &[usize], guide: &str, root: bool) {
        let nodes: Vec<usize> = nodes
            .iter()
            .copied()
            .filter(|&i| self.is_visible(i))
            .collect();
        let children = self.children;
        for (n, &i) in nodes.iter().enumerate() {
            let last = n + 1 == nodes.len();
            let pid = self.samples[i].pid;
            let kids = children.get(&pid).map_or(&[][..], |v| v.as_slice());
            let has_kids = kids.iter().any(|&k| self.is_visible(k));
            let fold = if !has_kids {
                Fold::Leaf
            } else if self.visible.is_some() || self.expanded.contains(&pid) {
                Fold::Expanded
            } else {
                Fold::Collapsed
            };
            let (prefix, child_guide) = if root {
                (String::new(), String::new())
            } else if last {
                (format!("{guide}└─"), format!("{guide}  "))
            } else {
                (format!("{guide}├─"), format!("{guide}│ "))
            };
            self.rows.push(ProcRow {
                idx: i,
                prefix,
                fold,
            });
            if fold == Fold::Expanded {
                self.visit(kids, &child_guide, false);
            }
        }
    }
}

struct History {
    pid: u32,
    comm: String,
    points: Vec<u64>,
}

pub struct App {
    rewind: Option<String>,
    conn: Option<Connection>,
    active_tab: TabIndex,
    samples: Vec<ProcessSample>,
    leaks: Vec<LeakInfo>,
    proc_view: Vec<ProcRow>,
    tree_mode: bool,
    expanded: HashSet<u32>,
    tree_seeded: bool,
    leak_view: Vec<usize>,
    sort_key: SortKey,
    filter: String,
    input_mode: InputMode,
    table_state: TableState,
    should_quit: bool,
    confirm_kill_pid: Option<(u32, String)>,
    status_msg: Option<(String, Instant)>,
    last_refresh: Instant,
    last_leak_scan: Option<Instant>,
    recorder: RecorderState,
    history: Option<History>,
    total_pss_mb: f64,
    total_swap_mb: f64,
    zombie_count: usize,
    selected_process_pid: Option<u32>,
    selected_leak_pid: Option<u32>,
}

impl App {
    pub fn new(conn: Option<Connection>) -> Self {
        let mut state = TableState::default();
        state.select(Some(0));
        Self {
            rewind: None,
            conn,
            active_tab: TabIndex::Processes,
            samples: Vec::new(),
            leaks: Vec::new(),
            proc_view: Vec::new(),
            tree_mode: true,
            expanded: HashSet::new(),
            tree_seeded: false,
            leak_view: Vec::new(),
            sort_key: SortKey::TreePss,
            filter: String::new(),
            input_mode: InputMode::Normal,
            table_state: state,
            should_quit: false,
            confirm_kill_pid: None,
            status_msg: None,
            last_refresh: Instant::now() - REFRESH_EVERY,
            last_leak_scan: None,
            recorder: RecorderState::NoDatabase,
            history: None,
            total_pss_mb: 0.0,
            total_swap_mb: 0.0,
            zombie_count: 0,
            selected_process_pid: None,
            selected_leak_pid: None,
        }
    }

    pub fn refresh_data(&mut self, force_leak_scan: bool) {
        self.set_samples(procfs::collect_samples());

        if let Some(c) = &self.conn {
            let scan_due = self
                .last_leak_scan
                .is_none_or(|t| t.elapsed() >= LEAK_SCAN_EVERY);
            if force_leak_scan || scan_due {
                let since_ts = db::now_ts() - HISTORY_WINDOW_SECS;
                if let Ok(series) = db::load_series(c, since_ts) {
                    self.leaks = detect_leaks(series, &LeakParams::default());
                }
                self.last_leak_scan = Some(Instant::now());
            }
            self.recorder = match db::last_sample_ts(c) {
                Ok(Some(ts)) => {
                    let age = (db::now_ts() - ts).max(0.0);
                    if age <= RECORDER_LIVE_SECS {
                        RecorderState::Live(age)
                    } else {
                        RecorderState::Stale(age)
                    }
                }
                _ => RecorderState::Empty,
            };
        }
        self.last_refresh = Instant::now();

        self.rebuild_views();
        self.restore_selection();
        self.load_history(true);
    }

    fn set_samples(&mut self, samples: Vec<ProcessSample>) {
        self.total_pss_mb = samples.iter().map(|s| s.pss_kb).sum::<u64>() as f64 / 1024.0;
        self.total_swap_mb = samples.iter().map(|s| s.swap_kb).sum::<u64>() as f64 / 1024.0;
        self.zombie_count = samples.iter().filter(|s| s.is_zombie).count();
        self.samples = samples;
    }

    fn matches_filter(&self, fields: &[&str]) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let needle = self.filter.to_lowercase();
        fields.iter().any(|f| f.to_lowercase().contains(&needle))
    }

    fn sort_indices(&self, indices: &mut [usize]) {
        let key = self.sort_key;
        indices.sort_by(|&a, &b| {
            let (a, b) = (&self.samples[a], &self.samples[b]);
            a.is_zombie
                .cmp(&b.is_zombie)
                .then_with(|| key.compare(a, b))
        });
    }

    fn rebuild_views(&mut self) {
        let mut matching: Vec<usize> = (0..self.samples.len())
            .filter(|&i| {
                let s = &self.samples[i];
                self.matches_filter(&[&s.comm, &s.cmdline, &s.cgroup_tag, &s.pid.to_string()])
            })
            .collect();
        self.proc_view = if self.tree_mode {
            self.build_tree(&matching)
        } else {
            self.sort_indices(&mut matching);
            matching
                .into_iter()
                .map(|idx| ProcRow {
                    idx,
                    prefix: String::new(),
                    fold: Fold::Leaf,
                })
                .collect()
        };

        self.leak_view = (0..self.leaks.len())
            .filter(|&i| {
                let l = &self.leaks[i];
                self.matches_filter(&[&l.comm, &l.pid.to_string()])
            })
            .collect();
    }

    fn build_tree(&mut self, matching: &[usize]) -> Vec<ProcRow> {
        let index_of: HashMap<u32, usize> = self
            .samples
            .iter()
            .enumerate()
            .map(|(i, s)| (s.pid, i))
            .collect();
        let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut roots = Vec::new();
        for (i, s) in self.samples.iter().enumerate() {
            if s.ppid != s.pid && index_of.contains_key(&s.ppid) {
                children.entry(s.ppid).or_default().push(i);
            } else {
                roots.push(i);
            }
        }

        if !self.tree_seeded && !roots.is_empty() {
            let root_pids: Vec<u32> = roots.iter().map(|&i| self.samples[i].pid).collect();
            self.expanded.extend(root_pids);
            self.tree_seeded = true;
        }

        self.sort_indices(&mut roots);
        let mut children_sorted = HashMap::with_capacity(children.len());
        for (pid, mut kids) in children {
            self.sort_indices(&mut kids);
            children_sorted.insert(pid, kids);
        }

        let visible = (!self.filter.is_empty()).then(|| {
            let mut visible = HashSet::new();
            for &i in matching {
                let mut cur = i;
                while visible.insert(cur) {
                    match index_of.get(&self.samples[cur].ppid) {
                        Some(&parent) if parent != cur => cur = parent,
                        _ => break,
                    }
                }
            }
            visible
        });

        let mut walk = TreeWalk {
            samples: &self.samples,
            children: &children_sorted,
            expanded: &self.expanded,
            visible: visible.as_ref(),
            rows: Vec::new(),
        };
        walk.visit(&roots, "", true);
        walk.rows
    }

    fn view_position(&self, pid: u32) -> Option<usize> {
        self.proc_view
            .iter()
            .position(|r| self.samples[r.idx].pid == pid)
    }

    fn nearest_visible_ancestor(&self, pid: u32) -> Option<usize> {
        let mut cur = pid;
        for _ in 0..self.samples.len() {
            let parent = self.samples.iter().find(|s| s.pid == cur)?.ppid;
            if parent == cur {
                return None;
            }
            if let Some(i) = self.view_position(parent) {
                return Some(i);
            }
            cur = parent;
        }
        None
    }

    fn selected_row(&self) -> Option<&ProcRow> {
        self.table_state
            .selected()
            .and_then(|i| self.proc_view.get(i))
    }

    fn set_expanded(&mut self, open: bool) {
        let Some(row) = self.selected_row() else {
            return;
        };
        let pid = self.samples[row.idx].pid;
        if open {
            self.expanded.insert(pid);
        } else {
            self.expanded.remove(&pid);
        }
        self.apply_view_change();
    }

    fn fold_key(&mut self, action: KeyCode) {
        if !self.tree_mode || self.active_tab != TabIndex::Processes {
            return;
        }
        let Some(row) = self.selected_row() else {
            return;
        };
        let (fold, idx) = (row.fold, row.idx);
        match (action, fold) {
            (KeyCode::Right, Fold::Collapsed) => self.set_expanded(true),
            (KeyCode::Right, Fold::Expanded) => self.move_selection(1),
            (KeyCode::Left, Fold::Expanded) => self.set_expanded(false),
            (KeyCode::Left, _) => {
                if let Some(i) = self.nearest_visible_ancestor(self.samples[idx].pid) {
                    self.table_state.select(Some(i));
                    self.sync_selected_pid();
                    self.load_history(false);
                }
            }
            (KeyCode::Enter, Fold::Collapsed) => self.set_expanded(true),
            (KeyCode::Enter, Fold::Expanded) => self.set_expanded(false),
            (KeyCode::Char('*'), _) => {
                let pids = self.collect_subtree_pids(self.samples[idx].pid);
                self.expanded.extend(pids);
                self.apply_view_change();
            }
            _ => {}
        }
    }

    fn view_len(&self) -> usize {
        match self.active_tab {
            TabIndex::Processes => self.proc_view.len(),
            TabIndex::Leaks => self.leak_view.len(),
        }
    }

    fn restore_selection(&mut self) {
        match self.active_tab {
            TabIndex::Processes => {
                let idx = self
                    .selected_process_pid
                    .and_then(|pid| self.view_position(pid));
                match idx {
                    Some(i) => self.table_state.select(Some(i)),
                    None => {
                        if let Some(pid) = self.selected_process_pid {
                            if !self.samples.iter().any(|s| s.pid == pid) {
                                self.status_msg =
                                    Some(("Selected process exited".to_string(), Instant::now()));
                            }
                        }
                        match self
                            .selected_process_pid
                            .and_then(|pid| self.nearest_visible_ancestor(pid))
                        {
                            Some(i) => {
                                self.table_state.select(Some(i));
                                self.sync_selected_pid();
                            }
                            None => self.select_first(),
                        }
                    }
                }
            }
            TabIndex::Leaks => {
                let idx = self.selected_leak_pid.and_then(|pid| {
                    self.leak_view
                        .iter()
                        .position(|&i| self.leaks[i].pid == pid)
                });
                match idx {
                    Some(i) => self.table_state.select(Some(i)),
                    None => self.select_first(),
                }
            }
        }
    }

    fn select_first(&mut self) {
        if self.view_len() == 0 {
            self.table_state.select(None);
        } else {
            self.table_state.select(Some(0));
        }
        self.sync_selected_pid();
    }

    fn sync_selected_pid(&mut self) {
        match self.active_tab {
            TabIndex::Processes => {
                self.selected_process_pid = self.selected_process().map(|s| s.pid)
            }
            TabIndex::Leaks => self.selected_leak_pid = self.selected_leak().map(|l| l.pid),
        }
    }

    fn selected_process(&self) -> Option<&ProcessSample> {
        self.selected_row().map(|r| &self.samples[r.idx])
    }

    fn selected_leak(&self) -> Option<&LeakInfo> {
        self.table_state
            .selected()
            .and_then(|i| self.leak_view.get(i))
            .map(|&i| &self.leaks[i])
    }

    fn selected_target(&self) -> Option<(u32, String)> {
        match self.active_tab {
            TabIndex::Processes => self
                .selected_process()
                .filter(|s| !s.is_zombie)
                .map(|s| (s.pid, s.comm.clone())),
            TabIndex::Leaks => self.selected_leak().map(|l| (l.pid, l.comm.clone())),
        }
    }

    fn load_history(&mut self, force: bool) {
        let Some((pid, comm)) = self.selected_target() else {
            self.history = None;
            return;
        };
        if !force
            && self
                .history
                .as_ref()
                .is_some_and(|h| h.pid == pid && h.comm == comm)
        {
            return;
        }
        let points = match &self.conn {
            Some(c) => db::pss_history(c, pid, &comm, db::now_ts() - HISTORY_WINDOW_SECS)
                .unwrap_or_default(),
            None => Vec::new(),
        };
        self.history = Some(History { pid, comm, points });
    }

    fn move_selection(&mut self, delta: isize) {
        let count = self.view_len();
        if count == 0 {
            return;
        }
        let current = self.table_state.selected().unwrap_or(0) as isize;
        let i = if delta.abs() == 1 {
            (current + delta).rem_euclid(count as isize)
        } else {
            (current + delta).clamp(0, count as isize - 1)
        };
        self.table_state.select(Some(i as usize));
        self.sync_selected_pid();
        self.load_history(false);
    }

    fn switch_tab(&mut self, tab: TabIndex) {
        if self.active_tab == tab {
            return;
        }
        self.active_tab = tab;
        self.restore_selection();
        self.load_history(false);
    }

    fn apply_view_change(&mut self) {
        self.rebuild_views();
        self.restore_selection();
        self.load_history(false);
    }

    fn request_kill(&mut self) {
        let Some((pid, comm)) = self.selected_target() else {
            return;
        };
        if self
            .samples
            .iter()
            .any(|s| s.pid == pid && s.comm == comm && !s.is_zombie)
        {
            self.confirm_kill_pid = Some((pid, comm));
        } else {
            self.status_msg = Some((
                format!("'{comm}' (PID {pid}) is no longer running"),
                Instant::now(),
            ));
        }
    }

    fn collect_subtree_pids(&self, root: u32) -> Vec<u32> {
        let mut children_of: HashMap<u32, Vec<u32>> = HashMap::new();
        for s in &self.samples {
            children_of.entry(s.ppid).or_default().push(s.pid);
        }

        let mut pids = vec![root];
        let mut stack = vec![root];
        while let Some(pid) = stack.pop() {
            if let Some(children) = children_of.get(&pid) {
                for &child in children {
                    pids.push(child);
                    stack.push(child);
                }
            }
        }
        pids
    }

    fn kill_selected(&mut self) {
        if let Some((pid, comm)) = self.confirm_kill_pid.take() {
            let pids = self.collect_subtree_pids(pid);

            let mut cmd = Command::new("kill");
            cmd.arg("-15");
            for p in &pids {
                cmd.arg(p.to_string());
            }

            self.status_msg = Some((
                match cmd.output() {
                    Ok(out) if out.status.success() => {
                        if pids.len() > 1 {
                            format!(
                                "SIGTERM sent to '{}' (PID {}) and {} descendant(s)",
                                comm,
                                pid,
                                pids.len() - 1
                            )
                        } else {
                            format!("SIGTERM sent to '{comm}' (PID {pid})")
                        }
                    }
                    Ok(out) => {
                        let reason = String::from_utf8_lossy(&out.stderr);
                        let reason = reason.trim();
                        if reason.is_empty() {
                            format!("Failed to kill PID {pid} (permission denied?)")
                        } else {
                            format!("Failed to kill PID {pid}: {reason}")
                        }
                    }
                    Err(e) => format!("Failed to run kill: {e}"),
                },
                Instant::now(),
            ));
        }
    }

    fn handle_filter_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Enter => self.input_mode = InputMode::Normal,
            KeyCode::Esc => {
                self.input_mode = InputMode::Normal;
                self.filter.clear();
                self.apply_view_change();
            }
            KeyCode::Backspace => {
                self.filter.pop();
                self.apply_view_change();
            }
            KeyCode::Char(c) => {
                self.filter.push(c);
                self.apply_view_change();
            }
            _ => {}
        }
    }

    fn open_rewind(&mut self) {
        self.rewind = Some(match &self.conn {
            Some(conn) => {
                crate::rewind::report(conn, 3600.0, None).unwrap_or_else(|e| e.to_string())
            }
            None => "History database unavailable".into(),
        });
    }

    fn handle_key(&mut self, code: KeyCode) {
        if self.rewind.is_some() {
            match code {
                KeyCode::Char('q') => self.should_quit = true,
                KeyCode::Esc | KeyCode::Char('3') => self.rewind = None,
                _ => {}
            }
            return;
        }
        if self.confirm_kill_pid.is_some() {
            match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.kill_selected(),
                _ => self.confirm_kill_pid = None,
            }
            return;
        }

        if self.input_mode == InputMode::Filter {
            self.handle_filter_key(code);
            return;
        }

        match code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Esc => {
                if self.filter.is_empty() {
                    self.should_quit = true;
                } else {
                    self.filter.clear();
                    self.apply_view_change();
                }
            }
            KeyCode::Tab | KeyCode::BackTab => self.switch_tab(match self.active_tab {
                TabIndex::Processes => TabIndex::Leaks,
                TabIndex::Leaks => TabIndex::Processes,
            }),
            KeyCode::Char('3') => self.open_rewind(),
            KeyCode::Char('1') => self.switch_tab(TabIndex::Processes),
            KeyCode::Char('2') => self.switch_tab(TabIndex::Leaks),
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Char('s') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') | KeyCode::Char('w') => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(PAGE_SIZE as isize),
            KeyCode::PageUp => self.move_selection(-(PAGE_SIZE as isize)),
            KeyCode::Home | KeyCode::Char('g') => self.move_selection(isize::MIN / 2),
            KeyCode::End | KeyCode::Char('G') => self.move_selection(isize::MAX / 2),
            KeyCode::Char('/') => self.input_mode = InputMode::Filter,
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Char('+') => {
                self.fold_key(KeyCode::Right)
            }
            KeyCode::Left | KeyCode::Char('h') | KeyCode::Char('-') => self.fold_key(KeyCode::Left),
            KeyCode::Enter | KeyCode::Char(' ') => self.fold_key(KeyCode::Enter),
            KeyCode::Char('*') => self.fold_key(KeyCode::Char('*')),
            KeyCode::Char('t') => {
                if self.active_tab == TabIndex::Processes {
                    self.tree_mode = !self.tree_mode;
                    self.apply_view_change();
                }
            }
            KeyCode::Char('o') => {
                if self.active_tab == TabIndex::Processes {
                    self.sort_key = self.sort_key.next();
                    self.apply_view_change();
                }
            }
            KeyCode::Char('r') => self.refresh_data(true),
            KeyCode::Char('x') | KeyCode::Char('d') | KeyCode::Delete => self.request_kill(),
            _ => {}
        }
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(stdout(), LeaveAlternateScreen);
}

pub fn start(db_path: &Path) -> Result<()> {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        default_hook(info);
    }));

    enable_raw_mode()?;
    let mut stdout = stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(db::connect(db_path).ok());
    app.open_rewind();

    let res = run_loop(&mut terminal, &mut app);

    restore_terminal();
    terminal.show_cursor()?;

    res
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
) -> Result<()> {
    loop {
        if app.rewind.is_none() && app.last_refresh.elapsed() >= REFRESH_EVERY {
            app.refresh_data(false);
        }

        terminal.draw(|f| ui(f, app))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat {
                    app.handle_key(key.code);
                }
            }
        }

        if app.should_quit {
            break;
        }
    }
    Ok(())
}

fn make_bar(val: f64, max: f64, width: usize) -> String {
    if max <= 0.0 {
        return "▱".repeat(width);
    }
    let ratio = (val / max).clamp(0.0, 1.0);
    let filled = (ratio * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("{}{}", "▰".repeat(filled), "▱".repeat(empty))
}

fn downsample(points: &[u64], width: usize) -> Vec<u64> {
    if width == 0 || points.len() <= width {
        return points.to_vec();
    }
    (0..width)
        .map(|i| {
            let start = i * points.len() / width;
            let end = ((i + 1) * points.len() / width).max(start + 1);
            let chunk = &points[start..end];
            chunk.iter().sum::<u64>() / chunk.len() as u64
        })
        .collect()
}

fn format_age(secs: f64) -> String {
    if secs < 60.0 {
        format!("{secs:.0}s")
    } else if secs < 3600.0 {
        format!("{:.0}m", secs / 60.0)
    } else if secs < 86400.0 {
        format!("{:.1}h", secs / 3600.0)
    } else {
        format!("{:.1}d", secs / 86400.0)
    }
}

fn state_label(state: &str) -> &'static str {
    match state.chars().next() {
        Some('R') => "running",
        Some('S') => "sleeping",
        Some('D') => "disk sleep",
        Some('Z') => "zombie",
        Some('T') => "stopped",
        Some('t') => "traced",
        Some('I') => "idle",
        Some('X') => "dead",
        _ => "unknown",
    }
}

fn panel_block(title: String) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Palette::MINT_DIM))
        .title(title)
}

fn ui(f: &mut Frame, app: &mut App) {
    if let Some(report) = &app.rewind {
        f.render_widget(
            Paragraph::new(report.as_str()).block(panel_block(
                "History • last hour • Esc: live • q: quit".into(),
            )),
            f.area(),
        );
        return;
    }
    let main_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(1),
        ])
        .split(f.area());

    // 1. Header
    let header_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(36),
            Constraint::Length(46),
            Constraint::Min(10),
        ])
        .split(main_layout[0]);

    let logo_text = vec![
        Line::from(vec![
            Span::styled(
                "█▀▄▀█ █▀▀ █▀▄▀█ ",
                Style::default()
                    .fg(Palette::MINT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("░▒▓ memdar", Style::default().fg(Palette::SLATE)),
        ]),
        Line::from(vec![
            Span::styled("█ ▀ █ ██▄ █ ▀ █ ", Style::default().fg(Palette::MINT_DIM)),
            Span::styled("devops/cgroup radar", Style::default().fg(Palette::DITHER)),
        ]),
    ];
    let logo_widget = Paragraph::new(logo_text).block(Block::default());
    f.render_widget(logo_widget, header_chunks[0]);

    let leak_tab = if app.leaks.is_empty() {
        " [2] Leak Radar ".to_string()
    } else {
        format!(" [2] Leak Radar ({}) ", app.leaks.len())
    };
    let tabs = Tabs::new(vec![" [1] Process Trees ".to_string(), leak_tab])
        .select(app.active_tab as usize)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Palette::MINT_DIM)),
        )
        .style(Style::default().fg(Palette::SLATE))
        .highlight_style(
            Style::default()
                .fg(Palette::MINT)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, header_chunks[1]);

    let zombie_style = if app.zombie_count > 0 {
        Style::default()
            .fg(Palette::CORAL)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Palette::SLATE)
    };

    let (recorder_text, recorder_style) = match app.recorder {
        RecorderState::Live(age) => (
            format!("● LIVE ({} ago)", format_age(age)),
            Style::default().fg(Palette::MINT),
        ),
        RecorderState::Stale(age) => (
            format!("◐ STALE ({} ago)", format_age(age)),
            Style::default().fg(Palette::AMBER),
        ),
        RecorderState::Empty => (
            "○ OFF (memdar run)".to_string(),
            Style::default().fg(Palette::SLATE),
        ),
        RecorderState::NoDatabase => ("✕ NO DB".to_string(), Style::default().fg(Palette::CORAL)),
    };

    let sys_stats = Paragraph::new(vec![
        Line::from(vec![
            Span::styled("Total PSS: ", Style::default().fg(Palette::SLATE)),
            Span::styled(
                format!("{:.1} GB", app.total_pss_mb / 1024.0),
                Style::default()
                    .fg(Palette::MINT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  Swap: ", Style::default().fg(Palette::SLATE)),
            Span::styled(
                format!("{:.1} GB", app.total_swap_mb / 1024.0),
                Style::default().fg(Palette::AMBER),
            ),
        ]),
        Line::from(vec![
            Span::styled("Zombies: ", Style::default().fg(Palette::SLATE)),
            Span::styled(format!("● {}", app.zombie_count), zombie_style),
            Span::styled("  Recorder: ", Style::default().fg(Palette::SLATE)),
            Span::styled(recorder_text, recorder_style),
        ]),
    ])
    .alignment(Alignment::Right)
    .block(Block::default());
    f.render_widget(sys_stats, header_chunks[2]);

    // 2. Body
    let body_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
        .split(main_layout[1]);

    let inspector_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(7)])
        .split(body_chunks[1]);

    match app.active_tab {
        TabIndex::Processes => {
            render_processes_table(f, body_chunks[0], app);
            render_process_inspector(f, inspector_chunks[0], app);
        }
        TabIndex::Leaks => {
            render_leaks_table(f, body_chunks[0], app);
            render_leak_inspector(f, inspector_chunks[0], app);
        }
    }
    render_history(f, inspector_chunks[1], app);

    // 3. Footer
    render_footer(f, main_layout[2], app);

    if let Some((pid, comm)) = &app.confirm_kill_pid {
        render_popup(f, pid, comm);
    }
}

fn render_footer(f: &mut Frame, area: Rect, app: &App) {
    let line = if app.input_mode == InputMode::Filter {
        Line::from(vec![
            Span::styled(
                " Filter: ",
                Style::default()
                    .fg(Palette::MINT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{}█", app.filter),
                Style::default().fg(Palette::MINT),
            ),
            Span::styled(
                "   [Enter] Apply • [Esc] Clear ",
                Style::default().fg(Palette::SLATE),
            ),
        ])
    } else if let Some((msg, _)) = app
        .status_msg
        .as_ref()
        .filter(|(_, t)| t.elapsed() < Duration::from_secs(3))
    {
        Line::from(Span::styled(
            msg.as_str(),
            Style::default()
                .fg(Palette::AMBER)
                .add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            " [3] History • [Tab/1/2] Tabs • [↑↓] Select • [←→/Space] Fold • [t] Tree/Flat • [/] Filter • [o] Sort • [x] Kill • [q] Exit ",
            Style::default().fg(Palette::SLATE),
        ))
    };
    f.render_widget(Paragraph::new(line).alignment(Alignment::Center), area);
}

fn filter_suffix(app: &App, shown: usize, total: usize) -> String {
    if app.filter.is_empty() {
        String::new()
    } else {
        format!(" · filter \"{}\" ({shown}/{total})", app.filter)
    }
}

fn render_processes_table(f: &mut Frame, area: Rect, app: &mut App) {
    let header = Row::new(vec![
        "PID",
        "Process",
        "Tree Impact",
        "Self PSS",
        "Tree",
        "Scope/Cgroup",
    ])
    .style(
        Style::default()
            .fg(Palette::MINT)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let max_tree_pss = app
        .proc_view
        .iter()
        .map(|r| app.samples[r.idx].subtree_pss_kb)
        .max()
        .unwrap_or(1) as f64
        / 1024.0;

    let rows: Vec<Row> = app
        .proc_view
        .iter()
        .map(|r| {
            let s = &app.samples[r.idx];
            let marker = match r.fold {
                Fold::Leaf if app.tree_mode => "  ",
                Fold::Leaf => "",
                Fold::Collapsed => "▸ ",
                Fold::Expanded => "▾ ",
            };
            let name_cell = Cell::from(Line::from(vec![
                Span::styled(r.prefix.clone(), Style::default().fg(Palette::MINT_DIM)),
                Span::styled(marker, Style::default().fg(Palette::AMBER)),
                Span::raw(s.comm.clone()),
            ]));
            if s.is_zombie {
                Row::new(vec![
                    Cell::from(s.pid.to_string()),
                    name_cell,
                    Cell::from("0 MB"),
                    Cell::from("ZOMBIE"),
                    Cell::from("-"),
                    Cell::from(s.cgroup_tag.clone()),
                ])
                .style(
                    Style::default()
                        .fg(Palette::CORAL)
                        .add_modifier(Modifier::DIM),
                )
            } else {
                let tree_mb = s.subtree_pss_kb as f64 / 1024.0;
                let self_pss_mb = s.pss_kb as f64 / 1024.0;
                let bar = make_bar(tree_mb, max_tree_pss, 5);

                let tree_impact_display = format!("{tree_mb:>6.1}MB {bar}");

                let children_label = if s.children_count > 0 {
                    format!("+{} ch", s.children_count)
                } else {
                    "·".to_string()
                };

                let cgroup_style = if s.cgroup_tag.starts_with("docker:") {
                    Style::default().fg(Palette::CYAN_ACCENT)
                } else if s.cgroup_tag.starts_with("sysd:") {
                    Style::default().fg(Palette::MINT_DIM)
                } else {
                    Style::default().fg(Palette::SLATE)
                };

                Row::new(vec![
                    Cell::from(s.pid.to_string()),
                    name_cell,
                    Cell::from(tree_impact_display),
                    Cell::from(format!("{self_pss_mb:.1}MB")),
                    Cell::from(children_label).style(Style::default().fg(Palette::AMBER)),
                    Cell::from(s.cgroup_tag.clone()).style(cgroup_style),
                ])
            }
        })
        .collect();

    let mode = if app.tree_mode {
        "Process Tree"
    } else {
        "Processes (flat)"
    };
    let title = format!(
        " {mode} & Cgroups · sort: {}{} ",
        app.sort_key.label(),
        filter_suffix(app, app.proc_view.len(), app.samples.len())
    );

    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(if app.tree_mode { 32 } else { 18 }),
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(14),
        ],
    )
    .header(header)
    .block(panel_block(title))
    .row_highlight_style(
        Style::default()
            .bg(Palette::PANEL_BG)
            .fg(Palette::MINT)
            .add_modifier(Modifier::BOLD),
    );

    f.render_stateful_widget(table, area, &mut app.table_state);
}

fn render_process_inspector(f: &mut Frame, area: Rect, app: &App) {
    let block = panel_block(" DevOps Process Inspector ".to_string());

    if let Some(s) = app.selected_process() {
        // Шкала OOM Score
        let oom_danger = if s.oom_score > 600 {
            Style::default()
                .fg(Palette::CORAL)
                .add_modifier(Modifier::BOLD)
        } else if s.oom_score > 200 {
            Style::default().fg(Palette::AMBER)
        } else {
            Style::default().fg(Palette::MINT)
        };
        let oom_bar = make_bar(s.oom_score as f64, 1000.0, 10);

        let text = vec![
            Line::from(vec![
                Span::styled("PROCESS: ", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    &s.comm,
                    Style::default()
                        .fg(Palette::MINT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" (PID: {})", s.pid),
                    Style::default().fg(Palette::SLATE),
                ),
            ]),
            Line::from(vec![
                Span::styled("STATE:   ", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    format!("{} ({})", s.state, state_label(&s.state)),
                    Style::default().fg(Palette::MINT),
                ),
            ]),
            Line::from(vec![
                Span::styled("PARENT:  ", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    format!("{} (PPID: {})", s.parent_comm, s.ppid),
                    Style::default().fg(Palette::MINT),
                ),
            ]),
            Line::from(vec![
                Span::styled("SCOPE:   ", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    &s.cgroup_tag,
                    Style::default()
                        .fg(Palette::CYAN_ACCENT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("TREE RAM: ", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    format!("{:.1} MB", s.subtree_pss_kb as f64 / 1024.0),
                    Style::default()
                        .fg(Palette::MINT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" ({} children)", s.children_count),
                    Style::default().fg(Palette::AMBER),
                ),
            ]),
            Line::from(vec![
                Span::styled("SELF RAM: ", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    format!("{:.1} MB PSS", s.pss_kb as f64 / 1024.0),
                    Style::default().fg(Palette::SLATE),
                ),
                Span::styled(
                    format!("  Swap: {:.1} MB", s.swap_kb as f64 / 1024.0),
                    Style::default().fg(Palette::AMBER),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("OOM RISK: ", Style::default().fg(Palette::SLATE)),
                Span::styled(format!("{}/1000 ", s.oom_score), oom_danger),
                Span::styled(oom_bar, oom_danger),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "Full Command:",
                Style::default().fg(Palette::SLATE),
            )),
            Line::from(Span::styled(
                if s.cmdline.is_empty() {
                    "<kernel thread>"
                } else {
                    &s.cmdline
                },
                Style::default().fg(Palette::SLATE),
            )),
        ];

        let p = Paragraph::new(text).block(block).wrap(Wrap { trim: false });
        f.render_widget(p, area);
    } else {
        let msg = if app.filter.is_empty() {
            "No process selected"
        } else {
            "No processes match the filter"
        };
        f.render_widget(Paragraph::new(msg).block(block), area);
    }
}

fn render_leaks_table(f: &mut Frame, area: Rect, app: &mut App) {
    let header = Row::new(vec![
        "PID",
        "Process",
        "Start",
        "Current",
        "Growth",
        "Over",
        "Certainty (r)",
    ])
    .style(
        Style::default()
            .fg(Palette::CORAL)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let rows: Vec<Row> = app
        .leak_view
        .iter()
        .map(|&i| {
            let l = &app.leaks[i];
            let r_color = if l.r > 0.85 {
                Palette::CORAL
            } else {
                Palette::AMBER
            };
            Row::new(vec![
                Cell::from(l.pid.to_string()),
                Cell::from(l.comm.clone()),
                Cell::from(format!("{:.0}MB", l.start_mb)),
                Cell::from(format!("{:.0}MB", l.end_mb)),
                Cell::from(format!("+{:.1}MB", l.growth_mb))
                    .style(Style::default().fg(Palette::CORAL)),
                Cell::from(format!("{:.0}m", l.duration_min)),
                Cell::from(format!("{:.2}", l.r)).style(Style::default().fg(r_color)),
            ])
        })
        .collect();

    let title = format!(
        " Memory Leaks (24h Trend){} ",
        filter_suffix(app, app.leak_view.len(), app.leaks.len())
    );

    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Length(8),
            Constraint::Length(14),
        ],
    )
    .header(header)
    .block(panel_block(title))
    .row_highlight_style(
        Style::default()
            .bg(Palette::PANEL_BG)
            .fg(Palette::CORAL)
            .add_modifier(Modifier::BOLD),
    );

    f.render_stateful_widget(table, area, &mut app.table_state);
}

fn render_leak_inspector(f: &mut Frame, area: Rect, app: &App) {
    let block = panel_block(" Leak Diagnosis ".to_string());

    if let Some(l) = app.selected_leak() {
        let confidence = if l.r > 0.85 {
            "CRITICAL LEAK (High Confidence)"
        } else {
            "SUSPECTED LEAK"
        };
        let alive = app
            .samples
            .iter()
            .any(|s| s.pid == l.pid && s.comm == l.comm && !s.is_zombie);
        let action = if alive {
            Span::styled(
                "Press [x] to gracefully terminate this process tree.",
                Style::default().fg(Palette::MINT),
            )
        } else {
            Span::styled(
                "Process is no longer running.",
                Style::default().fg(Palette::SLATE),
            )
        };
        let text = vec![
            Line::from(vec![
                Span::styled("Verdict: ", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    confidence,
                    Style::default()
                        .fg(Palette::CORAL)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(""),
            Line::from(format!(
                "Process '{}' steadily increased memory by +{:.1} MB over {:.0} minutes.",
                l.comm, l.growth_mb, l.duration_min
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled("Growth Rate: ~", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    format!("{:.2} MB/hour", l.growth_mb / (l.duration_min / 60.0)),
                    Style::default().fg(Palette::MINT),
                ),
            ]),
            Line::from(vec![
                Span::styled("Correlation: ", Style::default().fg(Palette::SLATE)),
                Span::styled(
                    format!("{:.2} (1.0 = linear)", l.r),
                    Style::default().fg(Palette::AMBER),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "Recommendation:",
                Style::default().fg(Palette::SLATE),
            )),
            Line::from(action),
        ];
        let p = Paragraph::new(text).block(block).wrap(Wrap { trim: false });
        f.render_widget(p, area);
    } else {
        let msg = match (&app.recorder, app.filter.is_empty()) {
            (_, false) => "No leaks match the filter.",
            (RecorderState::Empty | RecorderState::NoDatabase, _) => {
                "No history recorded yet.\nRun `memdar run` in the background to collect samples."
            }
            _ => "No active leak selected.\nMemory trends are normal.",
        };
        let text = Paragraph::new(msg).block(block).wrap(Wrap { trim: false });
        f.render_widget(text, area);
    }
}

fn render_history(f: &mut Frame, area: Rect, app: &App) {
    let history = app.history.as_ref().filter(|h| h.points.len() >= 2);
    let Some(h) = history else {
        let msg = if app.history.is_none() {
            "Select a process to see its PSS history."
        } else {
            "No samples for this process in the last 24h. Start the recorder: memdar run"
        };
        let p = Paragraph::new(Span::styled(msg, Style::default().fg(Palette::SLATE)))
            .block(panel_block(" PSS History (24h) ".to_string()))
            .wrap(Wrap { trim: false });
        f.render_widget(p, area);
        return;
    };

    let lo = *h.points.iter().min().unwrap_or(&0);
    let hi = *h.points.iter().max().unwrap_or(&0);
    let now = *h.points.last().unwrap_or(&0);
    let title = format!(
        " 24h PSS · now {:.1} · {:.1}–{:.1} MB ",
        now as f64 / 1024.0,
        lo as f64 / 1024.0,
        hi as f64 / 1024.0
    );
    let block = panel_block(title);
    let inner_width = block.inner(area).width as usize;

    let span = hi - lo;
    let floor = lo.saturating_sub((span / 4).max(1));
    let data: Vec<u64> = downsample(&h.points, inner_width)
        .into_iter()
        .map(|v| v - floor)
        .collect();
    let max = if span == 0 { 2 } else { hi - floor };
    let color = if app.leaks.iter().any(|l| l.pid == h.pid && l.comm == h.comm) {
        Palette::CORAL
    } else {
        Palette::MINT
    };

    let sparkline = Sparkline::default()
        .block(block)
        .data(&data)
        .max(max)
        .style(Style::default().fg(color));
    f.render_widget(sparkline, area);
}

fn render_popup(f: &mut Frame, pid: &u32, comm: &str) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Palette::CORAL))
        .title(" Terminate Process Tree ");

    let area = centered_rect(45, 20, f.area());
    f.render_widget(Clear, area);

    let text = vec![
        Line::from(""),
        Line::from(format!("Kill '{comm}' (PID: {pid}) and all its children?")).style(
            Style::default()
                .fg(Palette::MINT)
                .add_modifier(Modifier::BOLD),
        ),
        Line::from(""),
        Line::from(vec![
            Span::styled("[y] Confirm (SIGTERM)", Style::default().fg(Palette::CORAL)),
            Span::raw("   "),
            Span::styled("[Esc/Any] Cancel", Style::default().fg(Palette::SLATE)),
        ]),
    ];

    let p = Paragraph::new(text)
        .block(block)
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: false });

    f.render_widget(p, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        pid: u32,
        comm: &str,
        pss_kb: u64,
        subtree_pss_kb: u64,
        zombie: bool,
    ) -> ProcessSample {
        ProcessSample {
            pid,
            ppid: 1,
            parent_comm: "init".to_string(),
            comm: comm.to_string(),
            cmdline: format!("/usr/bin/{comm}"),
            state: if zombie { "Z" } else { "S" }.to_string(),
            is_zombie: zombie,
            start_ticks: None,
            measured_pss: true,
            rss_kb: pss_kb,
            pss_kb,
            swap_kb: 0,
            oom_score: 0,
            cgroup_tag: "host".to_string(),
            subtree_pss_kb,
            children_count: 0,
        }
    }

    fn app_with(samples: Vec<ProcessSample>) -> App {
        let mut app = App::new(None);
        app.tree_mode = false;
        app.set_samples(samples);
        app.rebuild_views();
        app.restore_selection();
        app
    }

    fn visible_pids(app: &App) -> Vec<u32> {
        app.proc_view
            .iter()
            .map(|r| app.samples[r.idx].pid)
            .collect()
    }

    #[test]
    fn default_sort_puts_zombies_last() {
        let app = app_with(vec![
            sample(1, "zed", 0, 0, true),
            sample(2, "small", 10, 10, false),
            sample(3, "big", 50, 500, false),
        ]);
        assert_eq!(visible_pids(&app), vec![3, 2, 1]);
        assert_eq!(app.zombie_count, 1);
    }

    #[test]
    fn sort_cycles_and_filter_narrows() {
        let mut app = app_with(vec![
            sample(10, "Firefox", 300, 300, false),
            sample(5, "bash", 20, 900, false),
            sample(7, "firefox-helper", 100, 100, false),
        ]);
        app.handle_key(KeyCode::Char('o'));
        assert_eq!(app.sort_key, SortKey::SelfPss);
        assert_eq!(visible_pids(&app), vec![10, 7, 5]);

        app.handle_key(KeyCode::Char('/'));
        for c in "FIRE".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        app.handle_key(KeyCode::Enter);
        assert_eq!(visible_pids(&app), vec![10, 7]);
        assert_eq!(app.input_mode, InputMode::Normal);

        app.handle_key(KeyCode::Esc);
        assert!(app.filter.is_empty());
        assert!(!app.should_quit);
        assert_eq!(visible_pids(&app).len(), 3);
    }

    #[test]
    fn selection_follows_pid_across_resort() {
        let mut app = app_with(vec![
            sample(1, "a", 10, 30, false),
            sample(2, "b", 30, 20, false),
            sample(3, "c", 20, 10, false),
        ]);
        app.move_selection(1);
        assert_eq!(app.selected_process().map(|s| s.pid), Some(2));
        app.handle_key(KeyCode::Char('o'));
        assert_eq!(app.selected_process().map(|s| s.pid), Some(2));
        assert_eq!(app.table_state.selected(), Some(0));
    }

    #[test]
    fn navigation_wraps_and_clamps() {
        let mut app = app_with(
            (1..=5)
                .map(|p| sample(p, "p", p as u64, p as u64, false))
                .collect(),
        );
        app.move_selection(-1);
        assert_eq!(app.table_state.selected(), Some(4));
        app.move_selection(1);
        assert_eq!(app.table_state.selected(), Some(0));
        app.handle_key(KeyCode::End);
        assert_eq!(app.table_state.selected(), Some(4));
        app.handle_key(KeyCode::PageUp);
        assert_eq!(app.table_state.selected(), Some(0));
    }

    fn node(pid: u32, ppid: u32, comm: &str, subtree_pss_kb: u64) -> ProcessSample {
        let mut s = sample(pid, comm, 10, subtree_pss_kb, false);
        s.ppid = ppid;
        s
    }

    fn tree_app() -> App {
        let mut app = App::new(None);
        app.set_samples(vec![
            node(1, 0, "init", 1000),
            node(10, 1, "shell", 500),
            node(11, 10, "vim", 300),
            node(12, 10, "cargo", 100),
            node(20, 1, "sshd", 50),
        ]);
        app.rebuild_views();
        app.restore_selection();
        app
    }

    fn rows(app: &App) -> Vec<(u32, &str, Fold)> {
        app.proc_view
            .iter()
            .map(|r| (app.samples[r.idx].pid, r.prefix.as_str(), r.fold))
            .collect()
    }

    #[test]
    fn tree_starts_with_roots_expanded() {
        let app = tree_app();
        assert_eq!(
            rows(&app),
            vec![
                (1, "", Fold::Expanded),
                (10, "├─", Fold::Collapsed),
                (20, "└─", Fold::Leaf),
            ]
        );
    }

    #[test]
    fn expand_collapse_and_jump_to_parent() {
        let mut app = tree_app();
        app.move_selection(1);
        app.handle_key(KeyCode::Right);
        assert_eq!(
            rows(&app),
            vec![
                (1, "", Fold::Expanded),
                (10, "├─", Fold::Expanded),
                (11, "│ ├─", Fold::Leaf),
                (12, "│ └─", Fold::Leaf),
                (20, "└─", Fold::Leaf),
            ]
        );
        app.handle_key(KeyCode::Right);
        assert_eq!(app.selected_process().map(|s| s.pid), Some(11));
        app.handle_key(KeyCode::Left);
        assert_eq!(app.selected_process().map(|s| s.pid), Some(10));
        app.handle_key(KeyCode::Char(' '));
        assert_eq!(rows(&app).len(), 3);
        assert_eq!(app.selected_process().map(|s| s.pid), Some(10));
    }

    #[test]
    fn collapsing_parent_moves_selection_to_it() {
        let mut app = tree_app();
        app.handle_key(KeyCode::Char('*'));
        app.handle_key(KeyCode::End);
        app.move_selection(-1);
        assert_eq!(app.selected_process().map(|s| s.pid), Some(12));
        app.handle_key(KeyCode::Up);
        app.handle_key(KeyCode::Up);
        app.handle_key(KeyCode::Up);
        assert_eq!(app.selected_process().map(|s| s.pid), Some(1));
        app.handle_key(KeyCode::Left);
        assert_eq!(rows(&app), vec![(1, "", Fold::Collapsed)]);
    }

    #[test]
    fn filter_in_tree_keeps_ancestors() {
        let mut app = tree_app();
        app.handle_key(KeyCode::Char('/'));
        for c in "cargo".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        app.handle_key(KeyCode::Enter);
        assert_eq!(
            rows(&app),
            vec![
                (1, "", Fold::Expanded),
                (10, "└─", Fold::Expanded),
                (12, "  └─", Fold::Leaf),
            ]
        );
    }

    #[test]
    fn toggle_flat_mode() {
        let mut app = tree_app();
        app.handle_key(KeyCode::Char('t'));
        assert!(!app.tree_mode);
        assert_eq!(visible_pids(&app), vec![1, 10, 11, 12, 20]);
        app.handle_key(KeyCode::Char('t'));
        assert_eq!(rows(&app).len(), 3);
    }

    #[test]
    fn downsample_averages_buckets() {
        assert_eq!(downsample(&[1, 2, 3], 10), vec![1, 2, 3]);
        assert_eq!(downsample(&[1, 3, 5, 7], 2), vec![2, 6]);
        assert_eq!(downsample(&[4; 100], 7), vec![4; 7]);
    }
}
