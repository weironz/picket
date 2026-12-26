//! Interactive pure-Rust `ratatui` Zero-Trust Operations Workstation (`picket ui`).
//!
//! Zero C dependencies — runs cleanly over SSH, macOS, Linux, and Windows terminals.

use std::io;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use picket_api_types::{AccessRequestDto, AgentDto, AgentStatus, AssetDto, AssetProtocol};
use picket_core::AppError;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};

use crate::api::PicketCliClient;
use crate::config::CliSessionConfig;
use crate::extract_host;

/// Selected launch action returned when the user presses Enter in the TUI workstation.
#[derive(Debug, Clone)]
pub enum TuiLaunchAction {
    Ssh { asset: String, account: String },
    Db { asset: String, account: String },
    Kubeconfig { asset: String },
}

struct TuiApp {
    username: String,
    server_url: String,
    assets: Vec<AssetDto>,
    agents: Vec<AgentDto>,
    jit_requests: Vec<AccessRequestDto>,
    filter: String,
    filtering: bool,
    table_state: TableState,
    status_line: String,
}

impl TuiApp {
    fn filtered_assets(&self) -> Vec<&AssetDto> {
        let q = self.filter.trim().to_ascii_lowercase();
        self.assets
            .iter()
            .filter(|a| {
                q.is_empty()
                    || a.name.to_ascii_lowercase().contains(&q)
                    || a.host.to_ascii_lowercase().contains(&q)
                    || a.protocol.as_str().contains(&q)
                    || a.env.as_str().contains(&q)
            })
            .collect()
    }

    fn selected_asset(&self) -> Option<&AssetDto> {
        let list = self.filtered_assets();
        let idx = self.table_state.selected().unwrap_or(0);
        list.get(idx).copied()
    }

    fn clamp_selection(&mut self) {
        let len = self.filtered_assets().len();
        if len == 0 {
            self.table_state.select(None);
        } else {
            let cur = self.table_state.selected().unwrap_or(0);
            self.table_state.select(Some(cur.min(len - 1)));
        }
    }

    fn next(&mut self) {
        let len = self.filtered_assets().len();
        if len == 0 {
            return;
        }
        let next = match self.table_state.selected() {
            Some(i) => (i + 1) % len,
            None => 0,
        };
        self.table_state.select(Some(next));
    }

    fn prev(&mut self) {
        let len = self.filtered_assets().len();
        if len == 0 {
            return;
        }
        let prev = match self.table_state.selected() {
            Some(0) | None => len - 1,
            Some(i) => i - 1,
        };
        self.table_state.select(Some(prev));
    }
}

/// Launch the interactive full-screen Picket Zero-Trust Terminal Workstation (`picket ui`).
pub async fn run_workstation_tui(
    cfg: &CliSessionConfig,
    client: &PicketCliClient,
) -> Result<Option<TuiLaunchAction>, AppError> {
    let assets = client.list_assets().await?;
    let agents = client.list_agents().await.unwrap_or_default();
    let jit_requests = client.list_jit_requests().await.unwrap_or_default();

    let mut table_state = TableState::default();
    if !assets.is_empty() {
        table_state.select(Some(0));
    }

    let mut app = TuiApp {
        username: cfg.username.clone(),
        server_url: cfg.server_url.clone(),
        assets,
        agents,
        jit_requests,
        filter: String::new(),
        filtering: false,
        table_state,
        status_line: "已加载零信任资产清单 · 按 [/] 检索 · [Enter] 发起连接 · [r] 刷新 · [q] 退出"
            .into(),
    };

    enable_raw_mode()
        .map_err(|e| AppError::Internal(format!("failed to enable terminal raw mode: {e}")))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)
        .map_err(|e| AppError::Internal(format!("failed to enter alternate screen: {e}")))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)
        .map_err(|e| AppError::Internal(format!("failed to init ratatui terminal: {e}")))?;

    let result = event_loop(&mut terminal, &mut app, client).await;

    // Always restore terminal cleanly even on error
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    result
}

async fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut TuiApp,
    client: &PicketCliClient,
) -> Result<Option<TuiLaunchAction>, AppError> {
    loop {
        terminal
            .draw(|frame| draw_ui(frame, app))
            .map_err(|e| AppError::Internal(format!("TUI draw error: {e}")))?;

        if !event::poll(Duration::from_millis(120))
            .map_err(|e| AppError::Internal(format!("TUI poll error: {e}")))?
        {
            continue;
        }
        let Event::Key(key) =
            event::read().map_err(|e| AppError::Internal(format!("TUI read error: {e}")))?
        else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        if app.filtering {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    app.filtering = false;
                }
                KeyCode::Backspace => {
                    app.filter.pop();
                    app.clamp_selection();
                }
                KeyCode::Char(c) => {
                    app.filter.push(c);
                    app.clamp_selection();
                }
                _ => {}
            }
            continue;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(None),
            KeyCode::Down | KeyCode::Char('j') => app.next(),
            KeyCode::Up | KeyCode::Char('k') => app.prev(),
            KeyCode::Char('/') => {
                app.filtering = true;
            }
            KeyCode::Char('r') => {
                app.status_line = "正在刷新资产、Agent 与 JIT 工单...".into();
                if let Ok(a) = client.list_assets().await {
                    app.assets = a;
                }
                if let Ok(ag) = client.list_agents().await {
                    app.agents = ag;
                }
                if let Ok(j) = client.list_jit_requests().await {
                    app.jit_requests = j;
                }
                app.clamp_selection();
                app.status_line = "已刷新最新零信任状态".into();
            }
            KeyCode::Enter => {
                if let Some(asset) = app.selected_asset() {
                    let default_account = asset
                        .accounts
                        .first()
                        .map(|a| a.os_username.clone())
                        .unwrap_or_else(|| {
                            if asset.protocol == AssetProtocol::Redis {
                                "default".to_owned()
                            } else {
                                "ops".to_owned()
                            }
                        });
                    let action = match asset.protocol {
                        AssetProtocol::Postgres | AssetProtocol::Mysql | AssetProtocol::Redis => {
                            TuiLaunchAction::Db {
                                asset: asset.name.clone(),
                                account: default_account,
                            }
                        }
                        AssetProtocol::K8s => TuiLaunchAction::Kubeconfig {
                            asset: asset.name.clone(),
                        },
                        _ => TuiLaunchAction::Ssh {
                            asset: asset.name.clone(),
                            account: default_account,
                        },
                    };
                    return Ok(Some(action));
                }
            }
            _ => {}
        }
    }
}

fn draw_ui(frame: &mut ratatui::Frame<'_>, app: &mut TuiApp) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let online_agents = app
        .agents
        .iter()
        .filter(|a| matches!(a.status, AgentStatus::Online))
        .count();

    let header_title = format!(
        " Picket Zero-Trust Workstation · {} @ {} · 资产 {} · 在线 Agent {}/{} · JIT 工单 {} ",
        app.username,
        app.server_url,
        app.assets.len(),
        online_agents,
        app.agents.len(),
        app.jit_requests.len()
    );
    let filter_text = if app.filtering {
        format!("检索过滤（输入中，Enter 确认）: {}_", app.filter)
    } else if app.filter.is_empty() {
        "检索过滤: （按 / 输入名称、IP、协议或环境）".into()
    } else {
        format!("检索过滤: {}（按 / 修改）", app.filter)
    };
    let header = Paragraph::new(filter_text)
        .style(Style::default().fg(Color::Cyan))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(header_title)
                .border_style(Style::default().fg(Color::Blue)),
        );
    frame.render_widget(header, root[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(root[1]);

    // Left: Asset Table
    let filtered = app.filtered_assets();
    let rows: Vec<Row<'_>> = filtered
        .iter()
        .map(|a| {
            let route = if a.agent_id.is_some() {
                "tunnel"
            } else {
                "direct"
            };
            let accs = a
                .accounts
                .iter()
                .map(|acc| acc.os_username.as_str())
                .collect::<Vec<_>>()
                .join(",");
            Row::new(vec![
                Cell::from(a.name.clone()),
                Cell::from(a.protocol.as_str()),
                Cell::from(a.env.as_str()),
                Cell::from(route),
                Cell::from(format!("{}:{}", a.host, a.port)),
                Cell::from(accs),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Length(9),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(20),
            Constraint::Min(10),
        ],
    )
    .header(
        Row::new(["资产名称", "协议", "环境", "路由", "端点", "受管账号"]).style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" 受管资产清单 "),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

    frame.render_stateful_widget(table, body[0], &mut app.table_state);

    // Right: Detail & Agent/JIT Panel
    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(body[1]);

    let detail_lines = if let Some(a) = app.selected_asset() {
        let gw_host = extract_host(&app.server_url);
        let acc = a
            .accounts
            .first()
            .map(|x| x.os_username.as_str())
            .unwrap_or_else(|| {
                if a.protocol == AssetProtocol::Redis {
                    "default"
                } else {
                    "ops"
                }
            });
        let cmd_preview = match a.protocol {
            AssetProtocol::Postgres => format!(
                "psql \"host={gw_host} port=5433 user={}+{}+{acc} dbname={acc} sslmode=require\"",
                app.username, a.name
            ),
            AssetProtocol::Mysql => format!(
                "mysql -h {gw_host} -P 3307 -u {}+{}+{acc} -p",
                app.username, a.name
            ),
            AssetProtocol::Redis => format!(
                "redis-cli -h {gw_host} -p 6380 --user {}+{}+{acc} --askpass",
                app.username, a.name
            ),
            AssetProtocol::K8s => format!("picket kube login {}", a.name),
            _ => format!("ssh -p 2222 {}+{}+{acc}@{gw_host}", app.username, a.name),
        };
        vec![
            Line::from(vec![
                Span::styled("名称: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    a.name.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(format!(
                "协议: {}  |  环境: {}  |  认证: {}",
                a.protocol.as_str(),
                a.env.as_str(),
                a.auth_mode.as_str()
            )),
            Line::from(format!("地址: {}:{}", a.host, a.port)),
            Line::from(""),
            Line::from(Span::styled(
                "回车 (Enter) 将执行的接入指令:",
                Style::default().fg(Color::Green),
            )),
            Line::from(Span::styled(cmd_preview, Style::default().fg(Color::Cyan))),
        ]
    } else {
        vec![Line::from("暂无选中资产")]
    };
    let detail = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" 接入详情与命令预览 "),
        );
    frame.render_widget(detail, right_chunks[0]);

    let mut agent_lines = Vec::new();
    if app.agents.is_empty() {
        agent_lines.push(Line::from("暂无已注册反向穿透 Agent"));
    } else {
        for ag in app.agents.iter().take(6) {
            let (st_label, color) = match ag.status {
                AgentStatus::Online => ("ONLINE", Color::Green),
                AgentStatus::Offline => ("OFFLINE", Color::Yellow),
                AgentStatus::Revoked => ("REVOKED", Color::Red),
            };
            agent_lines.push(Line::from(vec![
                Span::styled(format!("[{st_label}] "), Style::default().fg(color)),
                Span::raw(format!("{} ({})", ag.name, ag.mode.as_str())),
            ]));
        }
    }
    let agents_widget = Paragraph::new(agent_lines).wrap(Wrap { trim: true }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" 反向穿透 Edge Agents "),
    );
    frame.render_widget(agents_widget, right_chunks[1]);

    let footer = Paragraph::new(app.status_line.clone())
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, root[2]);
}
