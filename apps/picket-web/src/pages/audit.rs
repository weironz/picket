use dioxus::document;
use dioxus::prelude::*;
use picket_api_types::{
    AssetProtocol, AuditEventDto, K8sAuditEventDto, SessionCommandDto, SessionDto, SessionStatus,
};
use uuid::Uuid;

use crate::api_client::{self, RdpRecordedFrameDto};
use crate::components::cast_player::CastPlayer;
use crate::components::xterm_canvas::XtermCanvas;
use crate::router::Route;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn AuditLivePage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut sessions = use_signal(Vec::<SessionDto>::new);
    let mut watching = use_signal(|| Option::<SessionDto>::None);

    let reload = move || {
        spawn(async move {
            match api_client::list_sessions(Some("active")).await {
                Ok(list) => sessions.set(list),
                Err(e) => ctx.show_error(e.message),
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "audit-live".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "在线会话实时监控墙" }
                        p { class: "pk-page-desc", "实时掌握全平台活跃运维会话，支持零侵入管理员只读旁路围观与毫秒级跨节点一键强踢。" }
                    }
                    button { class: "pk-btn", onclick: move |_| reload(), "刷新列表" }
                }

                div { class: "pk-card",
                    if sessions.read().is_empty() {
                        div { style: "padding: 24px; text-align: center; color: var(--text-muted);",
                            "当前暂无活跃的在线会话。"
                        }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "操作人" }
                                    th { "目标资产账号" }
                                    th { "客户端来源" }
                                    th { "来源 IP" }
                                    th { "开始时间" }
                                    th { "实时管控" }
                                }
                            }
                            tbody {
                                for sess in sessions.read().iter() {
                                    {
                                        let s_watch = sess.clone();
                                        let sid = sess.id;
                                        let started_str = sess.started_at.format("%H:%M:%S UTC").to_string();
                                        rsx! {
                                            tr { key: "{sess.id}",
                                                td { style: "font-weight: 600;", "{sess.username}" }
                                                td { class: "pk-mono", "{sess.os_username}@{sess.asset_name}" }
                                                td { span { class: "pk-badge pk-badge-blue", "{sess.client_source.as_str()}" } }
                                                td { class: "pk-mono", "{sess.client_ip}" }
                                                td { class: "pk-mono", "{started_str}" }
                                                td { style: "display: flex; gap: 6px;",
                                                    button {
                                                        class: "pk-btn pk-btn-primary pk-btn-sm",
                                                        onclick: move |_| watching.set(Some(s_watch.clone())),
                                                        "实时围观"
                                                    }
                                                    button {
                                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                match api_client::terminate_session(sid, "管理员通过实时监控墙强制断开").await {
                                                                    Ok(_) => {
                                                                        ctx.show_info("已广播强制断连指令 (PG NOTIFY)");
                                                                        reload();
                                                                    }
                                                                    Err(e) => ctx.show_error(e.message),
                                                                }
                                                            });
                                                        },
                                                        "强制断开"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some(target) = watching.read().clone() {
                    div { class: "pk-modal-backdrop",
                        div { class: "pk-modal",
                            div { style: "padding: 12px 16px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center;",
                                div {
                                    span { class: "pk-badge pk-badge-amber", style: "margin-right: 8px;", "只读实时围观中" }
                                    span { class: "pk-mono", "{target.username} -> {target.os_username}@{target.asset_name}" }
                                }
                                div { style: "display: flex; gap: 8px;",
                                    button {
                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                        onclick: move |_| {
                                            let sid = target.id;
                                            spawn(async move {
                                                let _ = api_client::terminate_session(sid, "管理员在实时围观中强制终止会话").await;
                                                watching.set(None);
                                                reload();
                                            });
                                        },
                                        "立即强踢"
                                    }
                                    button {
                                        class: "pk-btn pk-btn-sm",
                                        onclick: move |_| watching.set(None),
                                        "关闭窗口"
                                    }
                                }
                            }
                            div { style: "height: 480px;",
                                XtermCanvas {
                                    container_id: format!("watch-{}", target.id),
                                    ws_url: format!("/api/v1/ws/watch/{}", target.id),
                                    read_only: true,
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn AuditHistoryPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut tab = use_signal(|| "sessions".to_string());
    let mut sessions = use_signal(Vec::<SessionDto>::new);
    let mut commands = use_signal(Vec::<SessionCommandDto>::new);
    let mut events = use_signal(Vec::<AuditEventDto>::new);
    let mut k8s_events = use_signal(Vec::<K8sAuditEventDto>::new);
    let mut search_q = use_signal(String::new);

    let load_commands = move |q: String| {
        spawn(async move {
            match api_client::search_commands(Some(&q), None).await {
                Ok(page) => commands.set(page.items),
                Err(e) => ctx.show_error(e.message),
            }
        });
    };

    use_effect(move || {
        spawn(async move {
            if let Ok(list) = api_client::list_sessions(None).await {
                sessions.set(list);
            }
            if let Ok(page) = api_client::search_commands(None, None).await {
                commands.set(page.items);
            }
            if let Ok(ev) = api_client::list_audit_events().await {
                events.set(ev);
            }
            if let Ok(kev) = api_client::list_k8s_audit_events().await {
                k8s_events.set(kev);
            }
        });
    });

    rsx! {
        ConsoleShell { active: "audit-history".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "历史审计、全文命令检索与录像回放" }
                        p { class: "pk-page-desc", "基于 PostgreSQL GIN 全文索引秒级检索历史命令，支持 K8s 细粒度动词审计及 SHA-256 完整性校验的终端/RDP 图形录像回放。" }
                    }
                    div { style: "display: flex; gap: 6px; flex-wrap: wrap;",
                        button {
                            class: if tab.read().as_str() == "sessions" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("sessions".to_string()),
                            "历史会话"
                        }
                        button {
                            class: if tab.read().as_str() == "commands" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("commands".to_string()),
                            "全文命令检索"
                        }
                        button {
                            class: if tab.read().as_str() == "k8s" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("k8s".to_string()),
                            "K8s 动词审计"
                        }
                        button {
                            class: if tab.read().as_str() == "events" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("events".to_string()),
                            "安全审计事件"
                        }
                    }
                }

                if tab.read().as_str() == "sessions" {
                    div { class: "pk-card",
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "操作人" }
                                    th { "目标资产账号" }
                                    th { "会话状态" }
                                    th { "来源 IP" }
                                    th { "开始时间" }
                                    th { "录像回放" }
                                }
                            }
                            tbody {
                                for sess in sessions.read().iter() {
                                    {
                                        let (badge, status_label) = match sess.status {
                                            SessionStatus::Active => ("pk-badge pk-badge-green", "进行中"),
                                            SessionStatus::Terminated => ("pk-badge pk-badge-red", "已强踢"),
                                            SessionStatus::Closed => ("pk-badge pk-badge-slate", "已结束"),
                                        };
                                        let started_str = sess.started_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                        rsx! {
                                            tr { key: "{sess.id}",
                                                td { style: "font-weight: 600;", "{sess.username}" }
                                                td { class: "pk-mono", "[{sess.protocol.as_str()}] {sess.os_username}@{sess.asset_name}" }
                                                td { span { class: "{badge}", "{status_label}" } }
                                                td { class: "pk-mono", "{sess.client_ip}" }
                                                td { class: "pk-mono", "{started_str}" }
                                                td {
                                                    Link {
                                                        to: Route::AuditSessionReplay { id: sess.id.to_string() },
                                                        class: "pk-btn pk-btn-primary pk-btn-sm",
                                                        if sess.has_recording { "播放录像" } else { "查看详情" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if tab.read().as_str() == "commands" {
                    div { class: "pk-card",
                        div { style: "display: flex; gap: 8px; margin-bottom: 14px;",
                            input {
                                class: "pk-input pk-mono",
                                value: "{search_q}",
                                oninput: move |e| search_q.set(e.value()),
                                placeholder: "全文检索所有历史会话执行过的命令（如 rm、whoami、chmod）...",
                            }
                            button {
                                class: "pk-btn pk-btn-primary",
                                onclick: move |_| load_commands(search_q.read().clone()),
                                "检索"
                            }
                        }
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "执行时间" }
                                    th { "通道" }
                                    th { "命令内容" }
                                    th { "风控处置" }
                                    th { "关联录像" }
                                }
                            }
                            tbody {
                                for cmd in commands.read().iter() {
                                    {
                                        let (risk_badge, action_label) = match cmd.risk_action.as_str() {
                                            "block" => ("pk-badge pk-badge-red", "已拦截"),
                                            "terminate_session" => ("pk-badge pk-badge-red", "已断连"),
                                            "review" => ("pk-badge pk-badge-amber", "复核挂起"),
                                            "audit_high" => ("pk-badge pk-badge-amber", "高危"),
                                            _ => ("pk-badge pk-badge-slate", "放行"),
                                        };
                                        let exec_str = cmd.executed_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                        rsx! {
                                            tr { key: "{cmd.id}",
                                                td { class: "pk-mono", "{exec_str}" }
                                                td { span { class: "pk-badge pk-badge-blue", "{cmd.channel_type.as_str()}" } }
                                                td { class: "pk-mono", "{cmd.command_text}" }
                                                td { span { class: "{risk_badge}", "{action_label}" } }
                                                td {
                                                    Link {
                                                        to: Route::AuditSessionReplay { id: cmd.session_id.to_string() },
                                                        class: "pk-btn pk-btn-sm",
                                                        "跳转回放"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if tab.read().as_str() == "k8s" {
                    div { class: "pk-card",
                        if k8s_events.read().is_empty() {
                            p { style: "color: var(--text-muted); font-size: 13px;", "暂无 Kubernetes API 细粒度动词审计记录。" }
                        } else {
                            table { class: "pk-table",
                                thead {
                                    tr {
                                        th { "时间" }
                                        th { "动词 (Verb)" }
                                        th { "命名空间" }
                                        th { "资源对象" }
                                        th { "请求路径" }
                                        th { "状态码" }
                                    }
                                }
                                tbody {
                                    for ev in k8s_events.read().iter() {
                                        {
                                            let ts = ev.created_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                            let verb_cls = match ev.verb.as_str() {
                                                "delete" | "exec" => "pk-badge pk-badge-red",
                                                "create" | "update" | "patch" => "pk-badge pk-badge-amber",
                                                _ => "pk-badge pk-badge-blue",
                                            };
                                            let obj = if ev.resource_name.is_empty() {
                                                ev.resource_kind.clone()
                                            } else {
                                                format!("{}/{}", ev.resource_kind, ev.resource_name)
                                            };
                                            rsx! {
                                                tr { key: "{ev.id}",
                                                    td { class: "pk-mono", "{ts}" }
                                                    td { span { class: "{verb_cls}", "{ev.verb}" } }
                                                    td { class: "pk-mono", "{ev.namespace}" }
                                                    td { class: "pk-mono", "{obj}" }
                                                    td { class: "pk-mono", style: "font-size: 11px;", "{ev.request_path}" }
                                                    td { class: "pk-mono", "{ev.status_code}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    div { class: "pk-card",
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "发生时间" }
                                    th { "事件类型" }
                                    th { "目标对象" }
                                    th { "来源 IP" }
                                    th { "裁决结果" }
                                }
                            }
                            tbody {
                                for ev in events.read().iter() {
                                    {
                                        let occurred_str = ev.occurred_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                        let target_id = ev.target_id.clone().unwrap_or_default();
                                        let client_ip = ev.client_ip.clone().unwrap_or_default();
                                        rsx! {
                                            tr { key: "{ev.id}",
                                                td { class: "pk-mono", "{occurred_str}" }
                                                td { class: "pk-mono", "{ev.event_type}" }
                                                td { "{ev.target_type}: {target_id}" }
                                                td { class: "pk-mono", "{client_ip}" }
                                                td {
                                                    span {
                                                        class: if ev.decision == "deny" { "pk-badge pk-badge-red" } else { "pk-badge pk-badge-green" },
                                                        if ev.decision == "deny" { "拒绝" } else { "允许" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn AuditSessionReplayPage(id: String) -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut session = use_signal(|| Option::<SessionDto>::None);
    let mut risk_summary = use_signal(|| Option::<picket_api_types::SessionRiskSummaryDto>::None);
    let mut analyzing = use_signal(|| false);
    let mut cast_text = use_signal(String::new);
    let mut rdp_frames = use_signal(Vec::<RdpRecordedFrameDto>::new);
    let mut rdp_frame_idx = use_signal(|| 0usize);
    let mut commands = use_signal(Vec::<SessionCommandDto>::new);
    let mut loading = use_signal(|| true);

    let session_uuid = Uuid::parse_str(&id).ok();

    use_effect(move || {
        let raw_id = id.clone();
        spawn(async move {
            loading.set(true);
            if let Ok(sid) = Uuid::parse_str(&raw_id) {
                let mut has_rec = false;
                let mut is_rdp = false;
                if let Ok(s) = api_client::get_session(sid).await {
                    has_rec = s.has_recording;
                    is_rdp = s.protocol == AssetProtocol::Rdp;
                    if let Some(ref val) = s.ai_risk_summary
                        && let Ok(parsed) = serde_json::from_value::<
                            picket_api_types::SessionRiskSummaryDto,
                        >(val.clone())
                    {
                        risk_summary.set(Some(parsed));
                    }
                    session.set(Some(s));
                }
                if let Ok(c) = api_client::search_commands(None, Some(sid)).await {
                    commands.set(c.items);
                }
                if has_rec {
                    if is_rdp {
                        match api_client::fetch_rdp_recording_frames(sid).await {
                            Ok(frames) => rdp_frames.set(frames),
                            Err(e) => {
                                ctx.show_error(format!("无法读取 RDP 图形录像：{}", e.message))
                            }
                        }
                    } else {
                        match api_client::fetch_recording_cast(sid).await {
                            Ok(cast) => cast_text.set(cast),
                            Err(e) => ctx.show_error(format!("无法读取会话录像：{}", e.message)),
                        }
                    }
                }
            }
            loading.set(false);
        });
    });

    // Redraw RDP replay canvas whenever frames or selected index change
    use_effect(move || {
        let frames = rdp_frames.read().clone();
        let idx = *rdp_frame_idx.read();
        if frames.is_empty() {
            return;
        }
        let upto = (idx + 1).min(frames.len());
        let slice_json = serde_json::to_string(&frames[..upto]).unwrap_or_else(|_| "[]".into());
        let js = format!(
            r#"(function() {{
                const canvas = document.getElementById('picket-rdp-replay-canvas');
                if (!canvas) return;
                const ctx = canvas.getContext('2d');
                ctx.fillStyle = '#050914';
                ctx.fillRect(0, 0, canvas.width, canvas.height);
                const tiles = {slice_json};
                for (const t of tiles) {{
                    const img = new Image();
                    img.onload = () => ctx.drawImage(img, t.x, t.y, t.width, t.height);
                    img.src = 'data:image/png;base64,' + t.png_base64;
                }}
            }})();"#
        );
        let _ = document::eval(&js);
    });

    rsx! {
        ConsoleShell { active: "audit-history".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "会话审计详情、录像回放与 AI 风险研判" }
                        if let Some(s) = session.read().as_ref() {
                            p { class: "pk-page-desc pk-mono",
                                "{s.username} -> [{s.protocol.as_str()}] {s.os_username}@{s.asset_name} · {s.client_ip} · {s.status.as_str()}"
                            }
                        }
                    }
                    div { style: "display: flex; gap: 8px;",
                        if let Some(sid) = session_uuid {
                            button {
                                class: "pk-btn pk-btn-primary",
                                disabled: *analyzing.read(),
                                onclick: move |_| {
                                    analyzing.set(true);
                                    spawn(async move {
                                        match api_client::analyze_session_risk(sid).await {
                                            Ok(summary) => {
                                                ctx.show_info(format!("离线 AI 风险研判完成：风险分 {}/100 ({})", summary.risk_score, summary.risk_level));
                                                risk_summary.set(Some(summary));
                                            }
                                            Err(e) => ctx.show_error(format!("AI 风险研判失败：{}", e.message)),
                                        }
                                        analyzing.set(false);
                                    });
                                },
                                if *analyzing.read() { "正在脱敏并研判..." } else { "AI 风险研判" }
                            }
                        }
                        Link { to: Route::AuditHistory {}, class: "pk-btn", "返回历史审计" }
                    }
                }

                if let Some(rs) = risk_summary.read().as_ref() {
                    {
                        let (lvl_badge, lvl_label) = match rs.risk_level.as_str() {
                            "critical" => ("pk-badge pk-badge-red", "严重高危 (Critical)"),
                            "high" => ("pk-badge pk-badge-red", "高风险 (High)"),
                            "medium" => ("pk-badge pk-badge-amber", "中风险 (Medium)"),
                            _ => ("pk-badge pk-badge-green", "低风险 (Low)"),
                        };
                        rsx! {
                            div { class: "pk-card", style: "margin-bottom: 18px; border-left: 3px solid var(--accent);",
                                div { style: "display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px;",
                                    div { style: "display: flex; align-items: center; gap: 10px;",
                                        h3 { style: "margin: 0;", "AI 离线安全风险研判报告" }
                                        span { class: "{lvl_badge}", "评分 {rs.risk_score}/100 · {lvl_label}" }
                                    }
                                    span { class: "pk-mono", style: "font-size: 11px; color: var(--text-muted);",
                                        "引擎：{rs.analyzer} · 已脱敏命令：{rs.scrubbed_command_count} 条"
                                    }
                                }
                                p { style: "margin: 0 0 12px 0; font-size: 13px; line-height: 1.6;", "{rs.summary_zh}" }
                                if !rs.findings.is_empty() {
                                    div { style: "margin-bottom: 12px;",
                                        div { style: "font-size: 12px; font-weight: 600; color: var(--text-secondary); margin-bottom: 6px;", "识别出的风险项（已自动脱敏密钥/密码）：" }
                                        for f in rs.findings.iter() {
                                            div { style: "padding: 8px 10px; background: rgba(255,255,255,0.03); border-radius: 6px; margin-bottom: 6px; font-size: 12px;",
                                                div { style: "display: flex; gap: 8px; align-items: center; margin-bottom: 4px;",
                                                    span { class: "pk-badge pk-badge-red", "{f.severity}" }
                                                    span { class: "pk-mono", style: "color: var(--text-secondary);", "{f.category} (+{f.offset_ms}ms)" }
                                                }
                                                div { class: "pk-mono", style: "color: #fde68a; margin-bottom: 4px; word-break: break-all;", "{f.command_excerpt}" }
                                                div { style: "color: var(--text-muted);", "{f.explanation_zh}" }
                                            }
                                        }
                                    }
                                }
                                if !rs.recommended_actions.is_empty() {
                                    div {
                                        div { style: "font-size: 12px; font-weight: 600; color: var(--text-secondary); margin-bottom: 4px;", "处置建议：" }
                                        ul { style: "margin: 0; padding-left: 18px; font-size: 12px; color: var(--text-muted);",
                                            for rec in rs.recommended_actions.iter() {
                                                li { "{rec}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if *loading.read() {
                    div { class: "pk-card", "正在校验 SHA-256 防篡改摘要并加载审计数据..." }
                } else if !rdp_frames.read().is_empty() {
                    {
                        let total = rdp_frames.read().len();
                        let cur = (*rdp_frame_idx.read()).min(total.saturating_sub(1));
                        let cur_offset = rdp_frames.read().get(cur).map_or(0, |f| f.offset_ms);
                        rsx! {
                            div { class: "pk-card", style: "margin-bottom: 18px;",
                                div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;",
                                    h3 { style: "margin: 0;", "RDP 图形录像回放（SHA-256 已校验 · 共 {total} 帧）" }
                                    span { class: "pk-mono", style: "font-size: 12px; color: var(--text-muted);", "帧 #{cur + 1}/{total} · +{cur_offset}ms" }
                                }
                                canvas {
                                    id: "picket-rdp-replay-canvas",
                                    width: "1024",
                                    height: "540",
                                    style: "display: block; width: 100%; max-width: 1024px; border-radius: 8px; border: 1px solid var(--border); background: #050914; margin-bottom: 12px;",
                                }
                                div { style: "display: flex; align-items: center; gap: 10px;",
                                    button {
                                        class: "pk-btn pk-btn-sm",
                                        onclick: move |_| rdp_frame_idx.set(0),
                                        "首帧"
                                    }
                                    button {
                                        class: "pk-btn pk-btn-sm",
                                        disabled: cur == 0,
                                        onclick: move |_| rdp_frame_idx.set(cur.saturating_sub(1)),
                                        "上一帧"
                                    }
                                    input {
                                        r#type: "range",
                                        min: "0",
                                        max: "{total.saturating_sub(1)}",
                                        value: "{cur}",
                                        style: "flex: 1;",
                                        oninput: move |e| {
                                            if let Ok(v) = e.value().parse::<usize>() {
                                                rdp_frame_idx.set(v);
                                            }
                                        },
                                    }
                                    button {
                                        class: "pk-btn pk-btn-sm",
                                        disabled: cur + 1 >= total,
                                        onclick: move |_| rdp_frame_idx.set((cur + 1).min(total.saturating_sub(1))),
                                        "下一帧"
                                    }
                                }
                            }
                        }
                    }
                } else if !cast_text.read().is_empty() {
                    CastPlayer {
                        cast_ndjson: cast_text.read().clone(),
                        commands: commands.read().clone(),
                    }
                } else {
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "协议审计操作流水（SQL / K8s API / MCP / Exec）" }
                        if commands.read().is_empty() {
                            p { style: "color: var(--text-muted); font-size: 13px;", "本次会话暂无命令或录像记录。" }
                        } else {
                            table { class: "pk-table",
                                thead {
                                    tr {
                                        th { "时间偏移" }
                                        th { "通道" }
                                        th { "操作内容" }
                                        th { "风控处置" }
                                    }
                                }
                                tbody {
                                    for cmd in commands.read().iter() {
                                        tr { key: "{cmd.id}",
                                            td { class: "pk-mono", "+{cmd.offset_ms}ms" }
                                            td { span { class: "pk-badge pk-badge-blue", "{cmd.channel_type.as_str()}" } }
                                            td { class: "pk-mono", "{cmd.command_text}" }
                                            td { span { class: if cmd.risk_action == "block" { "pk-badge pk-badge-red" } else { "pk-badge pk-badge-slate" }, "{cmd.risk_action}" } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
