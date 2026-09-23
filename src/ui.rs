use crate::analysis::{linreg, LeakInfo};
use crate::db;
use crate::procfs::{self, ProcessSample};
use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph, Row, Table, TableState, Tabs},
    Frame, Terminal,
};
use rusqlite::{params, Connection};
use std::collections::HashMap;
use std::io::stdout;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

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

pub struct App {
    active_tab: TabIndex,
    samples: Vec<ProcessSample>,
    leaks: Vec<LeakInfo>,
    table_state: TableState,
    should_quit: bool,
    confirm_kill_pid: Option<(u32, String)>,
    status_msg: Option<(String, Instant)>,
    last_refresh: Instant,
    total_pss_mb: f64,
    total_swap_mb: f64,
    zombie_count: usize,
    selected_process_pid: Option<u32>,
    selected_leak_pid: Option<u32>,
}

impl App {
    pub fn new() -> Self {
        let mut state = TableState::default();
        state.select(Some(0));
        Self {
            active_tab: TabIndex::Processes,
            samples: Vec::new(),
            leaks: Vec::new(),
            table_state: state,
            should_quit: false,
            confirm_kill_pid: None,
            status_msg: None,
            last_refresh: Instant::now() - Duration::from_secs(10),
            total_pss_mb: 0.0,
            total_swap_mb: 0.0,
            zombie_count: 0,
            selected_process_pid: None,
            selected_leak_pid: None,
        }
    }

    pub fn refresh_data(&mut self, conn: &Option<Connection>) {
        let mut samples = procfs::collect_samples();

        let mut pss_sum = 0;
        let mut swap_sum = 0;
        let mut zombies = 0;

        for s in &samples {
            pss_sum += s.pss_kb;
            swap_sum += s.swap_kb;
            if s.is_zombie {
                zombies += 1;
            }
        }

        self.total_pss_mb = pss_sum as f64 / 1024.0;
        self.total_swap_mb = swap_sum as f64 / 1024.0;
        self.zombie_count = zombies;

        // Сортировка: сначала самые жирные поддеревья процессов
        samples.sort_by(|a, b| {
            if a.is_zombie != b.is_zombie {
                return a.is_zombie.cmp(&b.is_zombie);
            }
            b.subtree_pss_kb.cmp(&a.subtree_pss_kb)
        });
        self.samples = samples;

        if let Some(c) = conn {
            if let Ok(leaks) = fetch_leaks(c) {
                self.leaks = leaks;
            }
        }
        self.last_refresh = Instant::now();

        self.restore_selection();
    }

    fn restore_selection(&mut self) {
        match self.active_tab {
            TabIndex::Processes => {
                let idx = self
                    .selected_process_pid
                    .and_then(|pid| self.samples.iter().position(|s| s.pid == pid));
                match idx {
                    Some(i) => self.table_state.select(Some(i)),
                    None => {
                        if self.selected_process_pid.is_some() {
                            self.status_msg =
                                Some(("Selected process exited".to_string(), Instant::now()));
                        }
                        if self.samples.is_empty() {
                            self.table_state.select(None);
                            self.selected_process_pid = None;
                        } else {
                            self.table_state.select(Some(0));
                            self.selected_process_pid = Some(self.samples[0].pid);
                        }
                    }
                }
            }
            TabIndex::Leaks => {
                let idx = self
                    .selected_leak_pid
                    .and_then(|pid| self.leaks.iter().position(|l| l.pid == pid));
                match idx {
                    Some(i) => self.table_state.select(Some(i)),
                    None => {
                        if self.leaks.is_empty() {
                            self.table_state.select(None);
                            self.selected_leak_pid = None;
                        } else {
                            self.table_state.select(Some(0));
                            self.selected_leak_pid = Some(self.leaks[0].pid);
                        }
                    }
                }
            }
        }
    }

    fn sync_selected_pid(&mut self, i: usize) {
        match self.active_tab {
            TabIndex::Processes => self.selected_process_pid = self.samples.get(i).map(|s| s.pid),
            TabIndex::Leaks => self.selected_leak_pid = self.leaks.get(i).map(|l| l.pid),
        }
    }

    pub fn selected_process(&self) -> Option<&ProcessSample> {
        self.table_state.selected().and_then(|i| self.samples.get(i))
    }

    pub fn next(&mut self) {
        let count = match self.active_tab {
            TabIndex::Processes => self.samples.len(),
            TabIndex::Leaks => self.leaks.len(),
        };
        if count == 0 { return; }
        let i = match self.table_state.selected() {
            Some(i) => if i >= count - 1 { 0 } else { i + 1 },
            None => 0,
        };
        self.table_state.select(Some(i));
        self.sync_selected_pid(i);
    }

    pub fn previous(&mut self) {
        let count = match self.active_tab {
            TabIndex::Processes => self.samples.len(),
            TabIndex::Leaks => self.leaks.len(),
        };
        if count == 0 { return; }
        let i = match self.table_state.selected() {
            Some(i) => if i == 0 { count - 1 } else { i - 1 },
            None => 0,
        };
        self.table_state.select(Some(i));
        self.sync_selected_pid(i);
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

    pub fn kill_selected(&mut self) {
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
                            format!("SIGTERM sent to '{}' (PID {}) and {} descendant(s)", comm, pid, pids.len() - 1)
                        } else {
                            format!("SIGTERM sent to '{}' (PID {})", comm, pid)
                        }
                    }
                    Ok(out) => {
                        let reason = String::from_utf8_lossy(&out.stderr);
                        let reason = reason.trim();
                        if reason.is_empty() {
                            format!("Failed to kill PID {} (permission denied?)", pid)
                        } else {
                            format!("Failed to kill PID {}: {}", pid, reason)
                        }
                    }
                    Err(e) => format!("Failed to run kill: {}", e),
                },
                Instant::now(),
            ));
        }
    }
}

fn fetch_leaks(conn: &Connection) -> Result<Vec<LeakInfo>> {
    let since_ts = db::now_ts() - 86400.0;
    let mut stmt = conn.prepare("SELECT pid, comm, ts, pss_kb FROM samples WHERE ts >= ?1 ORDER BY pid, ts")?;
    let mut rows = stmt.query(params![since_ts])?;

    let mut by_pid: HashMap<u32, Vec<(f64, f64)>> = HashMap::new();
    let mut comms: HashMap<u32, String> = HashMap::new();

    while let Some(row) = rows.next()? {
        let pid: u32 = row.get(0)?;
        let comm: String = row.get(1)?;
        let ts: f64 = row.get(2)?;
        let pss: f64 = row.get(3)?;
        by_pid.entry(pid).or_default().push((ts, pss));
        comms.insert(pid, comm);
    }

    let mut results = Vec::new();
    for (pid, pts) in by_pid {
        if pts.len() < 6 { continue; }
        let t0 = pts[0].0;
        let duration_min = (pts.last().unwrap().0 - t0) / 60.0;
        if duration_min < 10.0 { continue; }

        let xs: Vec<f64> = pts.iter().map(|(t, _)| (t - t0) / 60.0).collect();
        let ys: Vec<f64> = pts.iter().map(|(_, p)| *p).collect();
        let (slope, _, r) = linreg(&xs, &ys);
        let growth_mb = slope * duration_min / 1024.0;

        if slope > 0.0 && growth_mb >= 20.0 && r >= 0.6 {
            results.push(LeakInfo {
                comm: comms.get(&pid).cloned().unwrap_or_default(),
                pid,
                start_mb: pts[0].1 / 1024.0,
                end_mb: pts.last().unwrap().1 / 1024.0,
                growth_mb,
                duration_min,
                r,
            });
        }
    }
    results.sort_by(|a, b| b.growth_mb.partial_cmp(&a.growth_mb).unwrap());
    Ok(results)
}

pub fn start(db_path: &Path) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let conn = db::connect(db_path).ok();
    let mut app = App::new();
    app.refresh_data(&conn);

    let res = run_loop(&mut terminal, &mut app, &conn);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    res
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
    conn: &Option<Connection>,
) -> Result<()> {
    loop {
        if app.last_refresh.elapsed() > Duration::from_secs(3) {
            app.refresh_data(conn);
        }

        terminal.draw(|f| ui(f, app))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat {
                    if app.confirm_kill_pid.is_some() {
                        match key.code {
                            KeyCode::Char('y') | KeyCode::Char('Y') => app.kill_selected(),
                            _ => app.confirm_kill_pid = None,
                        }
                        continue;
                    }

                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => app.should_quit = true,
                        KeyCode::Tab => {
                            app.active_tab = match app.active_tab {
                                TabIndex::Processes => TabIndex::Leaks,
                                TabIndex::Leaks => TabIndex::Processes,
                            };
                            app.table_state.select(Some(0));
                            app.sync_selected_pid(0);
                        }
                        KeyCode::Down | KeyCode::Char('j') | KeyCode::Char('s') => app.next(),
                        KeyCode::Up | KeyCode::Char('k') | KeyCode::Char('w') => app.previous(),
                        KeyCode::Char('r') => app.refresh_data(conn),
                        KeyCode::Char('x') | KeyCode::Char('d') | KeyCode::Delete => {
                            if let TabIndex::Processes = app.active_tab {
                                if let Some(s) = app.selected_process() {
                                    app.confirm_kill_pid = Some((s.pid, s.comm.clone()));
                                }
                            }
                        }
                        _ => {}
                    }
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
    if max <= 0.0 { return "▱".repeat(width); }
    let ratio = (val / max).clamp(0.0, 1.0);
    let filled = (ratio * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("{}{}", "▰".repeat(filled), "▱".repeat(empty))
}

fn ui(f: &mut Frame, app: &mut App) {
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
            Constraint::Length(32),
            Constraint::Length(30),
            Constraint::Min(10),
        ])
        .split(main_layout[0]);

    let logo_text = vec![
        Line::from(vec![
            Span::styled("█▀▄▀█ █▀▀ █▀▄▀█ ", Style::default().fg(Palette::MINT).add_modifier(Modifier::BOLD)),
            Span::styled("░▒▓ memdar", Style::default().fg(Palette::SLATE)),
        ]),
        Line::from(vec![
            Span::styled("█ ▀ █ ██▄ █ ▀ █ ", Style::default().fg(Palette::MINT_DIM)),
            Span::styled("devops/cgroup radar", Style::default().fg(Palette::DITHER)),
        ]),
    ];
    let logo_widget = Paragraph::new(logo_text).block(Block::default());
    f.render_widget(logo_widget, header_chunks[0]);

    let tabs = Tabs::new(vec![" [1] Process Trees ", " [2] Leak Radar "])
        .select(app.active_tab as usize)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).border_style(Style::default().fg(Palette::MINT_DIM)))
        .style(Style::default().fg(Palette::SLATE))
        .highlight_style(Style::default().fg(Palette::MINT).add_modifier(Modifier::BOLD));
    f.render_widget(tabs, header_chunks[1]);

    let zombie_style = if app.zombie_count > 0 {
        Style::default().fg(Palette::CORAL).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Palette::SLATE)
    };

    let sys_stats = Paragraph::new(vec![
        Line::from(vec![
            Span::styled("Cluster PSS: ", Style::default().fg(Palette::SLATE)),
            Span::styled(format!("{:.1} GB", app.total_pss_mb / 1024.0), Style::default().fg(Palette::MINT).add_modifier(Modifier::BOLD)),
            Span::styled("  Swap: ", Style::default().fg(Palette::SLATE)),
            Span::styled(format!("{:.1} GB", app.total_swap_mb / 1024.0), Style::default().fg(Palette::AMBER)),
        ]),
        Line::from(vec![
            Span::styled("Zombies: ", Style::default().fg(Palette::SLATE)),
            Span::styled(format!("● {}", app.zombie_count), zombie_style),
            Span::styled("  OOM Watchdog: ", Style::default().fg(Palette::SLATE)),
            Span::styled("ARMED", Style::default().fg(Palette::MINT)),
        ]),
    ])
    .alignment(Alignment::Right)
    .block(Block::default());
    f.render_widget(sys_stats, header_chunks[2]);

    // 2. Body
    let body_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(68),
            Constraint::Percentage(32),
        ])
        .split(main_layout[1]);

    match app.active_tab {
        TabIndex::Processes => {
            render_processes_table(f, body_chunks[0], app);
            render_process_inspector(f, body_chunks[1], app);
        }
        TabIndex::Leaks => {
            render_leaks_table(f, body_chunks[0], app);
            render_leak_inspector(f, body_chunks[1], app);
        }
    }

    // 3. Footer
    let footer_text = if let Some((msg, time)) = &app.status_msg {
        if time.elapsed() < Duration::from_secs(3) {
            Span::styled(msg, Style::default().fg(Palette::AMBER).add_modifier(Modifier::BOLD))
        } else {
            default_footer()
        }
    } else {
        default_footer()
    };
    let footer = Paragraph::new(Line::from(footer_text)).alignment(Alignment::Center);
    f.render_widget(footer, main_layout[2]);

    if let Some((pid, comm)) = &app.confirm_kill_pid {
        render_popup(f, pid, comm);
    }
}

fn default_footer<'a>() -> Span<'a> {
    Span::styled(
        " [Tab] Switch • [↑/↓, j/k] Select • [x] Kill (SIGTERM) • [r] Refresh • [q] Exit ",
        Style::default().fg(Palette::SLATE),
    )
}

fn render_processes_table(f: &mut Frame, area: Rect, app: &mut App) {
    let header = Row::new(vec!["PID", "Process", "Tree Impact", "Self PSS", "Tree", "Scope/Cgroup"])
        .style(Style::default().fg(Palette::MINT).add_modifier(Modifier::BOLD))
        .bottom_margin(1);

    let max_tree_pss = app.samples.iter().map(|s| s.subtree_pss_kb).max().unwrap_or(1) as f64 / 1024.0;

    let rows: Vec<Row> = app
        .samples
        .iter()
        .map(|s| {
            if s.is_zombie {
                Row::new(vec![
                    ratatui::widgets::Cell::from(s.pid.to_string()),
                    ratatui::widgets::Cell::from(s.comm.clone()),
                    ratatui::widgets::Cell::from("0 MB"),
                    ratatui::widgets::Cell::from("ZOMBIE"),
                    ratatui::widgets::Cell::from("-"),
                    ratatui::widgets::Cell::from(s.cgroup_tag.clone()),
                ])
                .style(Style::default().fg(Palette::CORAL).add_modifier(Modifier::DIM))
            } else {
                let tree_mb = s.subtree_pss_kb as f64 / 1024.0;
                let self_pss_mb = s.pss_kb as f64 / 1024.0;
                let bar = make_bar(tree_mb, max_tree_pss, 5);

                let tree_impact_display = format!("{:>6.1}MB {}", tree_mb, bar);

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
                    ratatui::widgets::Cell::from(s.pid.to_string()),
                    ratatui::widgets::Cell::from(s.comm.clone()),
                    ratatui::widgets::Cell::from(tree_impact_display),
                    ratatui::widgets::Cell::from(format!("{:.1}MB", self_pss_mb)),
                    ratatui::widgets::Cell::from(children_label).style(Style::default().fg(Palette::AMBER)),
                    ratatui::widgets::Cell::from(s.cgroup_tag.clone()).style(cgroup_style),
                ])
            }
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(18),
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(14),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Palette::MINT_DIM))
            .title(" Process Trees & Cgroups (Sorted by Total Tree PSS) "),
    )
    .row_highlight_style(
        Style::default()
            .bg(Palette::PANEL_BG)
            .fg(Palette::MINT)
            .add_modifier(Modifier::BOLD),
    );

    f.render_stateful_widget(table, area, &mut app.table_state);
}

fn render_process_inspector(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Palette::MINT_DIM))
        .title(" DevOps Process Inspector ");

    if let Some(s) = app.selected_process() {
        // Шкала OOM Score
        let oom_danger = if s.oom_score > 600 {
            Style::default().fg(Palette::CORAL).add_modifier(Modifier::BOLD)
        } else if s.oom_score > 200 {
            Style::default().fg(Palette::AMBER)
        } else {
            Style::default().fg(Palette::MINT)
        };
        let oom_bar = make_bar(s.oom_score as f64, 1000.0, 10);

        let text = vec![
            Line::from(vec![
                Span::styled("PROCESS: ", Style::default().fg(Palette::SLATE)),
                Span::styled(&s.comm, Style::default().fg(Palette::MINT).add_modifier(Modifier::BOLD)),
                Span::styled(format!(" (PID: {})", s.pid), Style::default().fg(Palette::SLATE)),
            ]),
            Line::from(vec![
                Span::styled("PARENT:  ", Style::default().fg(Palette::SLATE)),
                Span::styled(format!("{} (PPID: {})", s.parent_comm, s.ppid), Style::default().fg(Palette::MINT)),
            ]),
            Line::from(vec![
                Span::styled("SCOPE:   ", Style::default().fg(Palette::SLATE)),
                Span::styled(&s.cgroup_tag, Style::default().fg(Palette::CYAN_ACCENT).add_modifier(Modifier::BOLD)),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("TREE RAM: ", Style::default().fg(Palette::SLATE)),
                Span::styled(format!("{:.1} MB", s.subtree_pss_kb as f64 / 1024.0), Style::default().fg(Palette::MINT).add_modifier(Modifier::BOLD)),
                Span::styled(format!(" ({} children)", s.children_count), Style::default().fg(Palette::AMBER)),
            ]),
            Line::from(vec![
                Span::styled("SELF RAM: ", Style::default().fg(Palette::SLATE)),
                Span::styled(format!("{:.1} MB PSS", s.pss_kb as f64 / 1024.0), Style::default().fg(Palette::SLATE)),
                Span::styled(format!("  Swap: {:.1} MB", s.swap_kb as f64 / 1024.0), Style::default().fg(Palette::AMBER)),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("OOM RISK: ", Style::default().fg(Palette::SLATE)),
                Span::styled(format!("{}/1000 ", s.oom_score), oom_danger),
                Span::styled(oom_bar, oom_danger),
            ]),
            Line::from(""),
            Line::from(Span::styled("Full Command:", Style::default().fg(Palette::SLATE))),
            Line::from(Span::styled(
                if s.cmdline.is_empty() { "<kernel thread>" } else { &s.cmdline },
                Style::default().fg(Palette::SLATE),
            )),
        ];

        let p = Paragraph::new(text).block(block);
        f.render_widget(p, area);
    } else {
        let empty = Paragraph::new("No process selected").block(block);
        f.render_widget(empty, area);
    }
}

fn render_leaks_table(f: &mut Frame, area: Rect, app: &mut App) {
    let header = Row::new(vec!["PID", "Process", "Start", "Current", "Growth", "Over", "Certainty (r)"])
        .style(Style::default().fg(Palette::CORAL).add_modifier(Modifier::BOLD))
        .bottom_margin(1);

    let rows: Vec<Row> = app
        .leaks
        .iter()
        .map(|l| {
            let r_color = if l.r > 0.85 { Palette::CORAL } else { Palette::AMBER };
            Row::new(vec![
                ratatui::widgets::Cell::from(l.pid.to_string()),
                ratatui::widgets::Cell::from(l.comm.clone()),
                ratatui::widgets::Cell::from(format!("{:.0}MB", l.start_mb)),
                ratatui::widgets::Cell::from(format!("{:.0}MB", l.end_mb)),
                ratatui::widgets::Cell::from(format!("+{:.1}MB", l.growth_mb)).style(Style::default().fg(Palette::CORAL)),
                ratatui::widgets::Cell::from(format!("{:.0}m", l.duration_min)),
                ratatui::widgets::Cell::from(format!("{:.2}", l.r)).style(Style::default().fg(r_color)),
            ])
        })
        .collect();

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
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Palette::MINT_DIM))
            .title(" Memory Leaks (24h Trend) "),
    )
    .row_highlight_style(
        Style::default()
            .bg(Palette::PANEL_BG)
            .fg(Palette::CORAL)
            .add_modifier(Modifier::BOLD),
    );

    f.render_stateful_widget(table, area, &mut app.table_state);
}

fn render_leak_inspector(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Palette::MINT_DIM))
        .title(" Leak Diagnosis ");

    let selected_leak = app.table_state.selected().and_then(|i| app.leaks.get(i));

    if let Some(l) = selected_leak {
        let confidence = if l.r > 0.85 { "CRITICAL LEAK (High Confidence)" } else { "SUSPECTED LEAK" };
        let text = vec![
            Line::from(vec![
                Span::styled("Verdict: ", Style::default().fg(Palette::SLATE)),
                Span::styled(confidence, Style::default().fg(Palette::CORAL).add_modifier(Modifier::BOLD)),
            ]),
            Line::from(""),
            Line::from(format!("Process '{}' steadily increased memory by +{:.1} MB over {:.0} minutes.", l.comm, l.growth_mb, l.duration_min)),
            Line::from(""),
            Line::from(vec![
                Span::styled("Growth Rate: ~", Style::default().fg(Palette::SLATE)),
                Span::styled(format!("{:.2} MB/hour", l.growth_mb / (l.duration_min / 60.0)), Style::default().fg(Palette::MINT)),
            ]),
            Line::from(vec![
                Span::styled("Correlation: ", Style::default().fg(Palette::SLATE)),
                Span::styled(format!("{:.2} (1.0 = linear)", l.r), Style::default().fg(Palette::AMBER)),
            ]),
            Line::from(""),
            Line::from(Span::styled("Recommendation:", Style::default().fg(Palette::SLATE))),
            Line::from(Span::styled("Press [x] to gracefully terminate this process tree.", Style::default().fg(Palette::MINT))),
        ];
        let p = Paragraph::new(text).block(block);
        f.render_widget(p, area);
    } else {
        let text = Paragraph::new("No active leak selected.\nMemory trends are normal.").block(block);
        f.render_widget(text, area);
    }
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
        Line::from(format!("Kill '{}' (PID: {}) and all its children?", comm, pid)).style(Style::default().fg(Palette::MINT).add_modifier(Modifier::BOLD)),
        Line::from(""),
        Line::from(vec![
            Span::styled("[y] Confirm (SIGTERM)", Style::default().fg(Palette::CORAL)),
            Span::raw("   "),
            Span::styled("[Esc/Any] Cancel", Style::default().fg(Palette::SLATE)),
        ]),
    ];

    let p = Paragraph::new(text)
        .block(block)
        .alignment(Alignment::Center);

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