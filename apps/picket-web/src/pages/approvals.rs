use dioxus::prelude::*;
use picket_api_types::{
    AccessRequestDto, AccessRequestStatus, AssetDto, CommandApprovalDto,
    CreateAccessRequestPayload, CreateWebhookChannelRequest, UserRole, WebhookChannelDto,
    WebhookProvider,
};
use uuid::Uuid;

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn ApprovalsPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut assets = use_signal(Vec::<AssetDto>::new);
    let mut requests = use_signal(Vec::<AccessRequestDto>::new);
    let mut cmd_approvals = use_signal(Vec::<CommandApprovalDto>::new);
    let mut webhooks = use_signal(Vec::<WebhookChannelDto>::new);
    let mut filter_status = use_signal(String::new);

    // JIT request form signals
    let mut selected_asset_id = use_signal(|| Option::<Uuid>::None);
    let mut os_username = use_signal(|| "ops".to_string());
    let mut action = use_signal(|| "ssh:connect".to_string());
    let mut duration_mins = use_signal(|| "60".to_string());
    let mut reason = use_signal(String::new);

    // Webhook form signals (admin)
    let mut hook_name = use_signal(String::new);
    let mut hook_provider = use_signal(|| "feishu".to_string());
    let mut hook_url = use_signal(String::new);
    let mut hook_secret = use_signal(String::new);

    let current_user = ctx.current_user.read().clone();
    let is_admin = current_user
        .as_ref()
        .is_some_and(|u| matches!(u.role, UserRole::Admin));
    let current_uid = current_user.as_ref().map(|u| u.id);

    let reload_requests = move || {
        let st = filter_status.read().clone();
        spawn(async move {
            let st_opt = if st.is_empty() {
                None
            } else {
                Some(st.as_str())
            };
            match api_client::list_jit_requests(st_opt).await {
                Ok(list) => requests.set(list),
                Err(e) => ctx.show_error(e.message),
            }
            if let Ok(list) = api_client::list_command_approvals().await {
                cmd_approvals.set(list);
            }
        });
    };

    let reload_all = move || {
        reload_requests();
        spawn(async move {
            if let Ok(list) = api_client::list_assets().await {
                if selected_asset_id.read().is_none()
                    && let Some(first) = list.first()
                {
                    selected_asset_id.set(Some(first.id));
                    if let Some(acc) = first.accounts.first() {
                        os_username.set(acc.os_username.clone());
                    }
                }
                assets.set(list);
            }
            if is_admin && let Ok(list) = api_client::list_webhooks().await {
                webhooks.set(list);
            }
        });
    };

    use_effect(move || {
        reload_all();
    });

    rsx! {
        ConsoleShell { active: "approvals".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "JIT 临时提权与审批中心" }
                        p { class: "pk-page-desc", "贯彻生产环境零常驻权限（Zero Standing Privileges）：按需申请限时访问，审批通过后实时注入 Cedar `has_approved_ticket` 上下文，到期或撤销即时断线。" }
                    }
                    button { class: "pk-btn", onclick: move |_| reload_all(), "刷新工单" }
                }

                div { class: if is_admin { "pk-grid-2" } else { "" }, style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "发起临时权限申请" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "目标资产" }
                                select {
                                    class: "pk-select",
                                    onchange: move |e| {
                                        if let Ok(aid) = Uuid::parse_str(&e.value()) {
                                            selected_asset_id.set(Some(aid));
                                            if let Some(a) = assets.read().iter().find(|x| x.id == aid)
                                                && let Some(acc) = a.accounts.first()
                                            {
                                                os_username.set(acc.os_username.clone());
                                            }
                                        }
                                    },
                                    for a in assets.read().iter() {
                                        option { value: "{a.id}", "{a.name} ({a.env.as_str()})" }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "目标 OS 账号" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{os_username}",
                                    oninput: move |e| os_username.set(e.value()),
                                    placeholder: "ops",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "申请权限动作" }
                                select {
                                    class: "pk-select",
                                    value: "{action}",
                                    onchange: move |e| action.set(e.value()),
                                    option { value: "ssh:connect", "SSH 登录终端 (ssh:connect)" }
                                    option { value: "sftp:read", "SFTP 文件下载 (sftp:read)" }
                                    option { value: "sftp:write", "SFTP 文件上传/删除 (sftp:write)" }
                                    option { value: "ssh:port_forward", "SSH 端口转发 (ssh:port_forward)" }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "临时授权时长" }
                                select {
                                    class: "pk-select",
                                    value: "{duration_mins}",
                                    onchange: move |e| duration_mins.set(e.value()),
                                    option { value: "15", "15 分钟（紧急排查）" }
                                    option { value: "30", "30 分钟" }
                                    option { value: "60", "1 小时（推荐）" }
                                    option { value: "240", "4 小时（变更窗口）" }
                                    option { value: "720", "12 小时" }
                                }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "申请理由 / 变更工单号（必填）" }
                            input {
                                class: "pk-input",
                                value: "{reason}",
                                oninput: move |e| reason.set(e.value()),
                                placeholder: "例如：INC-2026-088 排查生产 GPU 节点驱动异常",
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let Some(aid) = *selected_asset_id.read() else {
                                    ctx.show_error("请先选择目标资产");
                                    return;
                                };
                                let req = CreateAccessRequestPayload {
                                    asset_id: aid,
                                    os_username: os_username.read().clone(),
                                    action: action.read().clone(),
                                    reason: reason.read().clone(),
                                    duration_mins: duration_mins.read().parse().unwrap_or(60),
                                };
                                spawn(async move {
                                    match api_client::create_jit_request(&req).await {
                                        Ok(_) => {
                                            reason.set(String::new());
                                            ctx.show_info("已提交 JIT 提权申请，等待管理员审批");
                                            reload_requests();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "提交临时提权申请"
                        }
                    }

                    if is_admin {
                        div { class: "pk-card",
                            h3 { style: "margin-top: 0;", "审批通知 Webhook 通道（Vault 加密存储）" }
                            div { class: "pk-grid-2",
                                div { class: "pk-field",
                                    label { class: "pk-label", "通道名称" }
                                    input {
                                        class: "pk-input",
                                        value: "{hook_name}",
                                        oninput: move |e| hook_name.set(e.value()),
                                        placeholder: "sre-feishu-bot",
                                    }
                                }
                                div { class: "pk-field",
                                    label { class: "pk-label", "推送平台" }
                                    select {
                                        class: "pk-select",
                                        value: "{hook_provider}",
                                        onchange: move |e| hook_provider.set(e.value()),
                                        option { value: "feishu", "飞书机器人 (Feishu)" }
                                        option { value: "wecom", "企业微信机器人 (WeCom)" }
                                        option { value: "dingtalk", "钉钉机器人 (DingTalk)" }
                                        option { value: "generic", "通用 HMAC-SHA256 Webhook" }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Webhook URL" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{hook_url}",
                                    oninput: move |e| hook_url.set(e.value()),
                                    placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/...",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "签名密钥（可选，用于 HMAC-SHA256 验签）" }
                                input {
                                    class: "pk-input pk-mono",
                                    r#type: "password",
                                    value: "{hook_secret}",
                                    oninput: move |e| hook_secret.set(e.value()),
                                    placeholder: "留空则不启用签名",
                                }
                            }
                            button {
                                class: "pk-btn pk-btn-primary",
                                onclick: move |_| {
                                    let provider = match hook_provider.read().as_str() {
                                        "wecom" => WebhookProvider::Wecom,
                                        "dingtalk" => WebhookProvider::Dingtalk,
                                        "generic" => WebhookProvider::Generic,
                                        _ => WebhookProvider::Feishu,
                                    };
                                    let sec = hook_secret.read().trim().to_string();
                                    let req = CreateWebhookChannelRequest {
                                        name: hook_name.read().clone(),
                                        provider,
                                        webhook_url: hook_url.read().clone(),
                                        signing_secret: if sec.is_empty() { None } else { Some(sec) },
                                    };
                                    spawn(async move {
                                        match api_client::create_webhook(&req).await {
                                            Ok(created) => {
                                                hook_name.set(String::new());
                                                hook_url.set(String::new());
                                                hook_secret.set(String::new());
                                                ctx.show_info(format!("已添加 Webhook 通知通道：{}", created.name));
                                                if let Ok(list) = api_client::list_webhooks().await {
                                                    webhooks.set(list);
                                                }
                                            }
                                            Err(e) => ctx.show_error(e.message),
                                        }
                                    });
                                },
                                "添加通知通道"
                            }

                            if !webhooks.read().is_empty() {
                                div { style: "margin-top: 14px; border-top: 1px solid var(--border); padding-top: 10px;",
                                    for ch in webhooks.read().iter() {
                                        {
                                            let cid = ch.id;
                                            let cname = ch.name.clone();
                                            let provider_str = ch.provider.as_str().to_string();
                                            let signed_label = if ch.has_signing_secret { "已签名" } else { "未签名" };
                                            rsx! {
                                                div {
                                                    key: "{cid}",
                                                    style: "display: flex; align-items: center; justify-content: space-between; padding: 6px 0; font-size: 13px;",
                                                    span { "{cname} ({provider_str} · {signed_label})" }
                                                    button {
                                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                if api_client::delete_webhook(cid).await.is_ok() {
                                                                    ctx.show_info("已删除 Webhook 通道");
                                                                    if let Ok(list) = api_client::list_webhooks().await {
                                                                        webhooks.set(list);
                                                                    }
                                                                }
                                                            });
                                                        },
                                                        "删除"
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

                div { class: "pk-card",
                    div { style: "display: flex; align-items: center; justify-content: space-between; margin-bottom: 12px;",
                        h3 { style: "margin: 0;", "提权工单列表 ({requests.read().len()})" }
                        div { style: "display: flex; gap: 6px;",
                            for (code, label) in [("", "全部"), ("pending", "待审批"), ("approved", "生效中"), ("revoked", "已撤销"), ("denied", "已拒绝")] {
                                {
                                    let active_cls = if filter_status.read().as_str() == code {
                                        "pk-btn pk-btn-primary pk-btn-sm"
                                    } else {
                                        "pk-btn pk-btn-sm"
                                    };
                                    let code_str = code.to_string();
                                    rsx! {
                                        button {
                                            class: "{active_cls}",
                                            onclick: move |_| {
                                                filter_status.set(code_str.clone());
                                                reload_requests();
                                            },
                                            "{label}"
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if requests.read().is_empty() {
                        div { style: "color: var(--text-muted); font-size: 13px; padding: 18px 0;",
                            "当前筛选条件下暂无 JIT 提权工单。"
                        }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "申请人" }
                                    th { "目标资产 / 账号" }
                                    th { "动作 / 时长" }
                                    th { "申请理由" }
                                    th { "状态" }
                                    th { "到期时间" }
                                    if is_admin {
                                        th { "审批操作" }
                                    }
                                }
                            }
                            tbody {
                                for r in requests.read().iter() {
                                    {
                                        let id = r.id;
                                        let requester = r.requester_username.clone();
                                        let target = format!("{}@{}", r.os_username, r.asset_name);
                                        let act = format!("{} · {}分钟", r.action, r.duration_mins);
                                        let rsn = r.reason.clone();
                                        let st = r.status;
                                        let is_self = current_uid == Some(r.requester_id);
                                        let (st_label, st_cls) = match st {
                                            AccessRequestStatus::Pending => ("待审批", "pk-badge pk-badge-amber"),
                                            AccessRequestStatus::Approved => ("已生效", "pk-badge pk-badge-green"),
                                            AccessRequestStatus::Denied => ("已拒绝", "pk-badge pk-badge-red"),
                                            AccessRequestStatus::Expired => ("已过期", "pk-badge"),
                                            AccessRequestStatus::Revoked => ("已撤销", "pk-badge pk-badge-red"),
                                        };
                                        let exp_str = r
                                            .expires_at
                                            .map(|t| t.format("%m-%d %H:%M").to_string())
                                            .unwrap_or_else(|| "—".to_string());
                                        rsx! {
                                            tr { key: "{id}",
                                                td { style: "font-weight: 600;", "{requester}" }
                                                td { class: "pk-mono", style: "font-size: 12px;", "{target}" }
                                                td { class: "pk-mono", style: "font-size: 12px;", "{act}" }
                                                td { style: "max-width: 260px; font-size: 13px;", "{rsn}" }
                                                td { span { class: "{st_cls}", "{st_label}" } }
                                                td { class: "pk-mono", style: "font-size: 12px;", "{exp_str}" }
                                                if is_admin {
                                                    td {
                                                        if matches!(st, AccessRequestStatus::Pending) {
                                                            div { style: "display: flex; gap: 6px;",
                                                                button {
                                                                    class: "pk-btn pk-btn-primary pk-btn-sm",
                                                                    disabled: is_self,
                                                                    title: if is_self { "零信任规则：严禁自己审批自己的申请" } else { "批准此工单" },
                                                                    onclick: move |_| {
                                                                        spawn(async move {
                                                                            match api_client::approve_jit_request(id, "控制台批准").await {
                                                                                Ok(_) => {
                                                                                    ctx.show_info("已批准 JIT 工单，权限立即生效");
                                                                                    reload_requests();
                                                                                }
                                                                                Err(e) => ctx.show_error(e.message),
                                                                            }
                                                                        });
                                                                    },
                                                                    "批准"
                                                                }
                                                                button {
                                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                                    onclick: move |_| {
                                                                        spawn(async move {
                                                                            match api_client::deny_jit_request(id, "控制台拒绝").await {
                                                                                Ok(_) => {
                                                                                    ctx.show_info("已拒绝该提权申请");
                                                                                    reload_requests();
                                                                                }
                                                                                Err(e) => ctx.show_error(e.message),
                                                                            }
                                                                        });
                                                                    },
                                                                    "拒绝"
                                                                }
                                                            }
                                                        } else if matches!(st, AccessRequestStatus::Approved) {
                                                            button {
                                                                class: "pk-btn pk-btn-danger pk-btn-sm",
                                                                onclick: move |_| {
                                                                    spawn(async move {
                                                                        match api_client::revoke_jit_request(id, "管理员提前收回权限").await {
                                                                            Ok(_) => {
                                                                                ctx.show_info("已撤销工单并通知切断关联会话");
                                                                                reload_requests();
                                                                            }
                                                                            Err(e) => ctx.show_error(e.message),
                                                                        }
                                                                    });
                                                                },
                                                                "立即撤销"
                                                            }
                                                        } else {
                                                            span { style: "font-size: 12px; color: var(--text-muted);", "—" }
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

                div { class: "pk-card", style: "margin-top: 20px;",
                    div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;",
                        div {
                            h3 { style: "margin: 0;", "高危命令实时复核队列 (Suspend & Approve)" }
                            p { style: "margin: 4px 0 0 0; font-size: 12px; color: var(--text-muted);",
                                "命中 `review` 策略的实时 SSH 命令将自动挂起并经 PG LISTEN/NOTIFY 跨节点等待管理员放行或拒绝。"
                            }
                        }
                        button { class: "pk-btn pk-btn-sm", onclick: move |_| reload_requests(), "刷新复核队列" }
                    }
                    if cmd_approvals.read().is_empty() {
                        p { style: "color: var(--text-muted); font-size: 13px;", "当前暂无挂起的高危命令复核请求。" }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "命中规则" }
                                    th { "挂起命令" }
                                    th { "状态" }
                                    th { "过期时间" }
                                    if is_admin {
                                        th { "实时裁决" }
                                    }
                                }
                            }
                            tbody {
                                for ca in cmd_approvals.read().iter() {
                                    {
                                        let id = ca.id;
                                        let rule = ca.rule_name.clone();
                                        let cmd_txt = ca.command_text.clone();
                                        let status = ca.status.clone();
                                        let (cls, label) = match status.as_str() {
                                            "pending" => ("pk-badge pk-badge-amber", "挂起待审"),
                                            "approved" => ("pk-badge pk-badge-green", "已放行"),
                                            "denied" => ("pk-badge pk-badge-red", "已拒绝"),
                                            _ => ("pk-badge pk-badge-slate", "已超时"),
                                        };
                                        let exp_str = ca.expires_at.format("%H:%M:%S").to_string();
                                        rsx! {
                                            tr { key: "{id}",
                                                td { style: "font-weight: 600;", "{rule}" }
                                                td { class: "pk-mono", style: "color: #fde68a; max-width: 360px; word-break: break-all;", "{cmd_txt}" }
                                                td { span { class: "{cls}", "{label}" } }
                                                td { class: "pk-mono", "{exp_str}" }
                                                if is_admin {
                                                    td {
                                                        if status == "pending" {
                                                            div { style: "display: flex; gap: 6px;",
                                                                button {
                                                                    class: "pk-btn pk-btn-primary pk-btn-sm",
                                                                    onclick: move |_| {
                                                                        spawn(async move {
                                                                            match api_client::approve_command(id, "控制台放行").await {
                                                                                Ok(_) => {
                                                                                    ctx.show_info("已放行挂起命令，目标终端将继续执行");
                                                                                    reload_requests();
                                                                                }
                                                                                Err(e) => ctx.show_error(e.message),
                                                                            }
                                                                        });
                                                                    },
                                                                    "放行执行"
                                                                }
                                                                button {
                                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                                    onclick: move |_| {
                                                                        spawn(async move {
                                                                            match api_client::deny_command(id, "控制台拒绝").await {
                                                                                Ok(_) => {
                                                                                    ctx.show_info("已拒绝该高危命令");
                                                                                    reload_requests();
                                                                                }
                                                                                Err(e) => ctx.show_error(e.message),
                                                                            }
                                                                        });
                                                                    },
                                                                    "拒绝拦截"
                                                                }
                                                            }
                                                        } else {
                                                            span { style: "font-size: 12px; color: var(--text-muted);", "{ca.decision_note}" }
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
}
