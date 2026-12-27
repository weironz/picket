use std::collections::BTreeMap;

use dioxus::prelude::*;
use picket_api_types::{
    AgentDto, AgentStatus, AssetAuthMode, AssetDto, AssetEnv, AssetGroupDto, AssetProtocol,
    BulkImportAssetsRequest, CreateAssetAccountRequest, CreateAssetGroupRequest,
    CreateAssetRequest, CreateRotationScheduleRequest, PqcMode, PqcPolicyDto,
    RotateAccountSecretRequest, RotationScheduleDto, SecretType, SshCaPublicKeyResponse,
    UpdatePqcPolicyRequest,
};
use uuid::Uuid;

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn AssetsPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut assets = use_signal(Vec::<AssetDto>::new);
    let mut agents = use_signal(Vec::<AgentDto>::new);
    let mut asset_groups = use_signal(Vec::<AssetGroupDto>::new);
    let mut schedules = use_signal(Vec::<RotationScheduleDto>::new);
    let mut sched_interval_hours = use_signal(|| "168".to_string());
    let mut name = use_signal(String::new);
    let mut protocol = use_signal(|| "ssh".to_string());
    let mut host = use_signal(|| "127.0.0.1".to_string());
    let mut port = use_signal(|| "22".to_string());
    let mut auth_mode = use_signal(|| "ssh_ca".to_string());
    let mut selected_agent_id = use_signal(String::new);
    let mut env = use_signal(|| "dev".to_string());
    let mut custom_ca_pem = use_signal(String::new);
    let mut pqc_mode = use_signal(|| "preferred".to_string());

    let mut selected_asset_id = use_signal(|| Option::<Uuid>::None);
    let mut os_user = use_signal(|| "ops".to_string());
    let mut secret_type = use_signal(|| "none_ca".to_string());
    let mut secret_plain = use_signal(String::new);

    let mut group_name = use_signal(String::new);
    let mut group_desc = use_signal(String::new);
    let mut csv_payload = use_signal(|| {
        "name,protocol,host,port,env,auth_mode\nwin-jump-01,rdp,10.1.30.88,3389,dev,vault\n"
            .to_string()
    });

    let reload = move || {
        spawn(async move {
            match api_client::list_assets().await {
                Ok(list) => assets.set(list),
                Err(e) => ctx.show_error(e.to_string()),
            }
            if let Ok(agent_list) = api_client::list_agents().await {
                agents.set(agent_list);
            }
            if let Ok(groups) = api_client::list_asset_groups().await {
                asset_groups.set(groups);
            }
            if let Ok(rot) = api_client::list_rotation_schedules().await {
                schedules.set(rot);
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "assets".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "多协议资产与 Vault 凭据库" }
                        p { class: "pk-page-desc", "统一纳管 SSH 主机、PostgreSQL / MySQL 数据库、Kubernetes 集群与 Windows RDP 远程桌面，支持 Cedar 资产分组、CSV 批量导入导出及 Vault 凭据一键轮换。" }
                    }
                    a {
                        class: "pk-btn pk-btn-sm",
                        href: "/api/v1/assets/export?format=csv",
                        target: "_blank",
                        "导出资产 CSV"
                    }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "新增纳管资产" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "资产名称" }
                                input { class: "pk-input", value: "{name}", oninput: move |e| name.set(e.value()), placeholder: "prod-gpu-01 / prod-pg-01 / win-rdp-01" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "协议类型" }
                                select {
                                    class: "pk-select",
                                    value: "{protocol}",
                                    onchange: move |e| {
                                        let v = e.value();
                                        match v.as_str() {
                                            "postgres" => {
                                                port.set("5432".into());
                                                auth_mode.set("vault".into());
                                            }
                                            "mysql" => {
                                                port.set("3306".into());
                                                auth_mode.set("vault".into());
                                            }
                                            "redis" => {
                                                port.set("6379".into());
                                                auth_mode.set("vault".into());
                                            }
                                            "k8s" => {
                                                port.set("6443".into());
                                                auth_mode.set("vault".into());
                                            }
                                            "rdp" => {
                                                port.set("3389".into());
                                                auth_mode.set("vault".into());
                                            }
                                            "vnc" => {
                                                port.set("5900".into());
                                                auth_mode.set("vault".into());
                                            }
                                            _ => {
                                                port.set("22".into());
                                            }
                                        }
                                        protocol.set(v);
                                    },
                                    option { value: "ssh", "SSH 主机 (port 22)" }
                                    option { value: "postgres", "PostgreSQL 数据库 (port 5432)" }
                                    option { value: "mysql", "MySQL 数据库 (port 3306)" }
                                    option { value: "redis", "Redis 缓存数据库 (port 6379)" }
                                    option { value: "k8s", "Kubernetes API 集群 (port 6443)" }
                                    option { value: "rdp", "Windows / Linux RDP 桌面 (port 3389)" }
                                    option { value: "vnc", "VNC 远程桌面 (port 5900)" }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "主机地址 / IP / API URL" }
                                input { class: "pk-input pk-mono", value: "{host}", oninput: move |e| host.set(e.value()), placeholder: "10.1.30.50" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "目标端口" }
                                input { class: "pk-input pk-mono", value: "{port}", oninput: move |e| port.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "所属环境" }
                                select { class: "pk-select", value: "{env}", onchange: move |e| env.set(e.value()),
                                    option { value: "dev", "开发环境 (dev)" }
                                    option { value: "staging", "预发环境 (staging)" }
                                    option { value: "prod", "生产环境 (prod)" }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "认证接入模式" }
                                select { class: "pk-select", value: "{auth_mode}", onchange: move |e| auth_mode.set(e.value()),
                                    option { value: "ssh_ca", "SSH CA 5 分钟短效证书免密（SSH 推荐）" }
                                    option { value: "vault", "Vault 信封加密密码 / 私钥 / Token 透明代填" }
                                }
                            }
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "网络路由方式" }
                                select { class: "pk-select", value: "{selected_agent_id}", onchange: move |e| selected_agent_id.set(e.value()),
                                    option { value: "", "网关直连 (Direct TCP)" }
                                    for ag in agents.read().iter().filter(|a| !matches!(a.status, AgentStatus::Revoked)) {
                                        {
                                            let st = if matches!(ag.status, AgentStatus::Online) { "在线" } else { "离线" };
                                            let label = format!("穿透代理：{} ({st})", ag.name);
                                            rsx! { option { value: "{ag.id}", "{label}" } }
                                        }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "后量子密码（PQC）策略" }
                                select { class: "pk-select", value: "{pqc_mode}", onchange: move |e| pqc_mode.set(e.value()),
                                    option { value: "preferred", "优先混合 ML-KEM（推荐）" }
                                    option { value: "required", "强制 ML-KEM 后量子" }
                                    option { value: "default", "仅经典算法兼容" }
                                }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "每目标自定义根 CA PEM（可选，用于 K8s / HTTPS 严格校验）" }
                            textarea {
                                class: "pk-textarea",
                                rows: "2",
                                value: "{custom_ca_pem}",
                                oninput: move |e| custom_ca_pem.set(e.value()),
                                placeholder: "-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----",
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let agent_id = Uuid::parse_str(selected_agent_id.read().trim()).ok();
                                let proto = match protocol.read().as_str() {
                                    "postgres" => AssetProtocol::Postgres,
                                    "mysql" => AssetProtocol::Mysql,
                                    "redis" => AssetProtocol::Redis,
                                    "k8s" => AssetProtocol::K8s,
                                    "rdp" => AssetProtocol::Rdp,
                                    "vnc" => AssetProtocol::Vnc,
                                    _ => AssetProtocol::Ssh,
                                };
                                let default_port = match proto {
                                    AssetProtocol::Postgres => 5432,
                                    AssetProtocol::Mysql => 3306,
                                    AssetProtocol::Redis => 6379,
                                    AssetProtocol::K8s => 6443,
                                    AssetProtocol::Rdp => 3389,
                                    AssetProtocol::Vnc => 5900,
                                    _ => 22,
                                };
                                let ca_opt = {
                                    let t = custom_ca_pem.read().trim().to_string();
                                    if t.is_empty() { None } else { Some(t) }
                                };
                                let req = CreateAssetRequest {
                                    name: name.read().clone(),
                                    protocol: proto,
                                    host: host.read().clone(),
                                    port: port.read().parse().unwrap_or(default_port),
                                    auth_mode: if auth_mode.read().as_str() == "vault" { AssetAuthMode::Vault } else { AssetAuthMode::SshCa },
                                    agent_id,
                                    env: match env.read().as_str() {
                                        "prod" => AssetEnv::Prod,
                                        "staging" => AssetEnv::Staging,
                                        _ => AssetEnv::Dev,
                                    },
                                    host_key_fingerprint: None,
                                    custom_ca_pem: ca_opt,
                                    pqc_mode: PqcMode::parse(&pqc_mode.read()),
                                    tags: BTreeMap::new(),
                                };
                                spawn(async move {
                                    match api_client::create_asset(&req).await {
                                        Ok(created) => {
                                            name.set(String::new());
                                            custom_ca_pem.set(String::new());
                                            selected_asset_id.set(Some(created.id));
                                            ctx.show_info(format!("已创建资产：{} ({})", created.name, created.protocol.as_str()));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "创建资产"
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "绑定受管账号 / DB 用户 / K8s SA（只写不回显）" }
                        div { class: "pk-field",
                            label { class: "pk-label", "目标资产" }
                            select {
                                class: "pk-select",
                                onchange: move |e| {
                                    selected_asset_id.set(Uuid::parse_str(&e.value()).ok());
                                },
                                option { value: "", "-- 请选择资产 --" }
                                for a in assets.read().iter() {
                                    option {
                                        value: "{a.id}",
                                        selected: *selected_asset_id.read() == Some(a.id),
                                        "[{a.protocol.as_str()}] {a.name} ({a.host}:{a.port})"
                                    }
                                }
                            }
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "目标账号 / DB 用户 / SA 名称" }
                                input { class: "pk-input pk-mono", value: "{os_user}", oninput: move |e| os_user.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "凭据类型" }
                                select { class: "pk-select", value: "{secret_type}", onchange: move |e| secret_type.set(e.value()),
                                    option { value: "none_ca", "SSH CA 证书免密 (none_ca)" }
                                    option { value: "password", "托管密码 (SSH / DB / RDP Vault 加密)" }
                                    option { value: "ssh_key", "托管私钥 PEM (Vault 加密)" }
                                    option { value: "bearer_token", "K8s ServiceAccount Token (Vault 加密)" }
                                }
                            }
                        }
                        if secret_type.read().as_str() != "none_ca" {
                            div { class: "pk-field",
                                label { class: "pk-label", "敏感凭据明文（入库即加密，永不明文回显）" }
                                textarea {
                                    class: "pk-textarea",
                                    rows: 2,
                                    value: "{secret_plain}",
                                    oninput: move |e| secret_plain.set(e.value()),
                                    placeholder: "请输入目标密码、OpenSSH 私钥 PEM 或 Kubernetes ServiceAccount Bearer Token...",
                                }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let Some(aid) = *selected_asset_id.read() else {
                                    ctx.show_error("请先选择一个目标资产");
                                    return;
                                };
                                let st = match secret_type.read().as_str() {
                                    "password" => SecretType::Password,
                                    "ssh_key" => SecretType::SshKey,
                                    "bearer_token" => SecretType::BearerToken,
                                    _ => SecretType::NoneCa,
                                };
                                let plain = secret_plain.read().clone();
                                let req = CreateAssetAccountRequest {
                                    os_username: os_user.read().clone(),
                                    secret_type: st,
                                    secret_plaintext: if st == SecretType::NoneCa { None } else { Some(plain) },
                                };
                                spawn(async move {
                                    match api_client::create_asset_account(aid, &req).await {
                                        Ok(acc) => {
                                            secret_plain.set(String::new());
                                            ctx.show_info(format!("已绑定系统账号：{}", acc.os_username));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "绑定账号"
                        }
                    }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "Cedar 资产分组 (Picket::AssetGroup)" }
                        p { style: "font-size: 12px; color: #94a3b8; margin-top: 0;",
                            "创建分组后可在 Cedar 策略中使用 resource in Picket::AssetGroup::\"分组名\" 进行统一授权。"
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "分组名称" }
                                input { class: "pk-input pk-mono", value: "{group_name}", oninput: move |e| group_name.set(e.value()), placeholder: "gpu-prod" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "分组说明" }
                                input { class: "pk-input", value: "{group_desc}", oninput: move |e| group_desc.set(e.value()), placeholder: "生产 GPU 集群节点" }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary pk-btn-sm",
                            onclick: move |_| {
                                let req = CreateAssetGroupRequest {
                                    name: group_name.read().trim().to_string(),
                                    description: group_desc.read().trim().to_string(),
                                };
                                spawn(async move {
                                    match api_client::create_asset_group(&req).await {
                                        Ok(g) => {
                                            group_name.set(String::new());
                                            group_desc.set(String::new());
                                            ctx.show_info(format!("已创建资产分组：{}", g.name));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "新建分组"
                        }
                        div { style: "display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px;",
                            for g in asset_groups.read().iter() {
                                {
                                    let gid = g.id;
                                    let gname = g.name.clone();
                                    let count = g.asset_ids.len();
                                    rsx! {
                                        span { key: "{gid}", class: "pk-badge pk-badge-blue", style: "gap: 6px;",
                                            "{gname} ({count} 资产)"
                                            span {
                                                style: "cursor: pointer; color: #fca5a5;",
                                                onclick: move |_| {
                                                    spawn(async move {
                                                        if api_client::delete_asset_group(gid).await.is_ok() {
                                                            ctx.show_info("资产分组已删除");
                                                            reload();
                                                        }
                                                    });
                                                },
                                                "×"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "CSV 批量导入资产" }
                        div { class: "pk-field",
                            label { class: "pk-label", "CSV 内容（表头：name,protocol,host,port,env,auth_mode）" }
                            textarea {
                                class: "pk-textarea pk-mono",
                                rows: 4,
                                value: "{csv_payload}",
                                oninput: move |e| csv_payload.set(e.value()),
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary pk-btn-sm",
                            onclick: move |_| {
                                let req = BulkImportAssetsRequest {
                                    format: "csv".to_string(),
                                    payload: csv_payload.read().clone(),
                                };
                                spawn(async move {
                                    match api_client::bulk_import_assets(&req).await {
                                        Ok(res) => {
                                            ctx.show_info(format!("导入完成：成功 {}，跳过 {}", res.imported, res.skipped));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "批量导入 CSV"
                        }
                    }
                }

                div { class: "pk-card",
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "资产名称" }
                                th { "协议" }
                                th { "连接端点" }
                                th { "环境" }
                                th { "认证模式" }
                                th { "托管账号（支持一键轮换）" }
                                th { "操作" }
                            }
                        }
                        tbody {
                            for asset in assets.read().iter() {
                                {
                                    let aid = asset.id;
                                    let proto_badge = match asset.protocol {
                                        AssetProtocol::Postgres => "pk-badge pk-badge-blue",
                                        AssetProtocol::Mysql => "pk-badge pk-badge-amber",
                                        AssetProtocol::K8s => "pk-badge pk-badge-green",
                                        AssetProtocol::Rdp => "pk-badge pk-badge-blue",
                                        AssetProtocol::Vnc => "pk-badge pk-badge-amber",
                                        _ => "pk-badge pk-badge-slate",
                                    };
                                    rsx! {
                                        tr { key: "{asset.id}",
                                            td {
                                                style: "font-weight: 600;",
                                                "{asset.name} "
                                                if asset.has_custom_ca {
                                                    span { class: "pk-badge pk-badge-green", title: "已配置每目标自定义根 CA", "CA" }
                                                }
                                                if matches!(asset.pqc_mode, PqcMode::Required) {
                                                    span { class: "pk-badge pk-badge-amber", style: "margin-left: 4px;", "PQC!" }
                                                }
                                            }
                                            td { span { class: "{proto_badge}", "{asset.protocol.as_str()}" } }
                                            td { class: "pk-mono", "{asset.host}:{asset.port}" }
                                            td { span { class: "pk-badge pk-badge-blue", "{asset.env.as_str()}" } }
                                            td { span { class: "pk-badge pk-badge-green", "{asset.auth_mode.as_str()}" } }
                                            td {
                                                div { style: "display: flex; flex-wrap: wrap; gap: 6px;",
                                                    for acc in asset.accounts.iter() {
                                                        {
                                                            let acc_id = acc.id;
                                                            let acc_user = acc.os_username.clone();
                                                            let can_rotate = acc.secret_type != SecretType::NoneCa;
                                                            rsx! {
                                                                span { key: "{acc.id}", class: "pk-badge pk-badge-slate", style: "gap: 6px;",
                                                                    "{acc.os_username} ({acc.secret_type.as_str()})"
                                                                    if can_rotate {
                                                                        {
                                                                            let uname_vault = acc_user.clone();
                                                                            let uname_target = acc_user.clone();
                                                                            let uname_sched = acc_user.clone();
                                                                            rsx! {
                                                                                span {
                                                                                    style: "cursor: pointer; color: #93c5fd; font-size: 11px;",
                                                                                    title: "仅轮换 Vault 密文",
                                                                                    onclick: move |_| {
                                                                                        let uname = uname_vault.clone();
                                                                                        spawn(async move {
                                                                                            match api_client::rotate_account_secret(
                                                                                                aid,
                                                                                                acc_id,
                                                                                                &RotateAccountSecretRequest {
                                                                                                    new_secret: None,
                                                                                                    apply_to_target: false,
                                                                                                },
                                                                                            )
                                                                                            .await
                                                                                            {
                                                                                                Ok(res) => ctx.show_info(format!(
                                                                                                    "账号 {uname} Vault 凭据已轮换（{}，{} 位）",
                                                                                                    res.rotation_mode, res.secret_length
                                                                                                )),
                                                                                                Err(e) => ctx.show_error(e.message),
                                                                                            }
                                                                                        });
                                                                                    },
                                                                                    "轮换"
                                                                                }
                                                                                span {
                                                                                    style: "cursor: pointer; color: #6ee7b7; font-size: 11px;",
                                                                                    title: "真实登录目标机改密并原子同步 Vault（失败自动回滚）",
                                                                                    onclick: move |_| {
                                                                                        let uname = uname_target.clone();
                                                                                        spawn(async move {
                                                                                            match api_client::rotate_account_secret(
                                                                                                aid,
                                                                                                acc_id,
                                                                                                &RotateAccountSecretRequest {
                                                                                                    new_secret: None,
                                                                                                    apply_to_target: true,
                                                                                                },
                                                                                            )
                                                                                            .await
                                                                                            {
                                                                                                Ok(res) => ctx.show_info(format!(
                                                                                                    "账号 {uname} 已完成目标机真改密（{}，{} 位）",
                                                                                                    res.rotation_mode, res.secret_length
                                                                                                )),
                                                                                                Err(e) => ctx.show_error(e.message),
                                                                                            }
                                                                                        });
                                                                                    },
                                                                                    "真改密"
                                                                                }
                                                                                span {
                                                                                    style: "cursor: pointer; color: #fcd34d; font-size: 11px;",
                                                                                    title: "按下方周期加入自动改密计划",
                                                                                    onclick: move |_| {
                                                                                        let uname = uname_sched.clone();
                                                                                        let hrs = sched_interval_hours.read().parse::<i32>().unwrap_or(168);
                                                                                        spawn(async move {
                                                                                            match api_client::upsert_rotation_schedule(&CreateRotationScheduleRequest {
                                                                                                asset_id: aid,
                                                                                                asset_account_id: acc_id,
                                                                                                interval_hours: hrs,
                                                                                                apply_to_target: true,
                                                                                            })
                                                                                            .await
                                                                                            {
                                                                                                Ok(_) => {
                                                                                                    ctx.show_info(format!("已为 {uname} 启用每 {hrs} 小时定时目标机真改密计划"));
                                                                                                    reload();
                                                                                                }
                                                                                                Err(e) => ctx.show_error(e.message),
                                                                                            }
                                                                                        });
                                                                                    },
                                                                                    "定时"
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                    span {
                                                                        style: "cursor: pointer; color: #fca5a5;",
                                                                        onclick: move |_| {
                                                                            spawn(async move {
                                                                                if api_client::delete_asset_account(aid, acc_id).await.is_ok() {
                                                                                    reload();
                                                                                }
                                                                            });
                                                                        },
                                                                        "×"
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            td {
                                                button {
                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                    onclick: move |_| {
                                                        spawn(async move {
                                                            match api_client::delete_asset(aid).await {
                                                                Ok(_) => {
                                                                    ctx.show_info("资产已删除");
                                                                    reload();
                                                                }
                                                                Err(e) => ctx.show_error(e.message),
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

                div { class: "pk-card", style: "margin-top: 20px;",
                    div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 12px; flex-wrap: wrap;",
                        div {
                            h3 { style: "margin: 0;", "定时自动改密计划 (Scheduled Target Rotation)" }
                            p { style: "margin: 4px 0 0 0; font-size: 12px; color: var(--text-muted);",
                                "支持后台定时通过直连或反向隧道真实修改 SSH / PostgreSQL / MySQL 目标账号密码并原子更新 Vault 密文。"
                            }
                        }
                        div { style: "display: flex; align-items: center; gap: 8px;",
                            span { style: "font-size: 12px; color: var(--text-muted);", "默认轮换周期（小时）：" }
                            input {
                                class: "pk-input pk-mono",
                                style: "width: 90px;",
                                value: "{sched_interval_hours}",
                                oninput: move |e| sched_interval_hours.set(e.value()),
                            }
                        }
                    }
                    if schedules.read().is_empty() {
                        p { style: "color: var(--text-muted); font-size: 13px;", "暂无定时改密计划。点击上方托管账号旁的“定时”即可加入后台自动改密调度。" }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "账号 ID" }
                                    th { "周期 (小时)" }
                                    th { "目标真改密" }
                                    th { "上次状态" }
                                    th { "下次执行时间" }
                                    th { "操作" }
                                }
                            }
                            tbody {
                                for s in schedules.read().iter() {
                                    {
                                        let sid = s.id;
                                        let next_str = s.next_run_at.format("%Y-%m-%d %H:%M").to_string();
                                        let st_cls = match s.last_status.as_str() {
                                            "ok" => "pk-badge pk-badge-green",
                                            "failed" => "pk-badge pk-badge-red",
                                            _ => "pk-badge pk-badge-slate",
                                        };
                                        rsx! {
                                            tr { key: "{sid}",
                                                td { class: "pk-mono", style: "font-size: 11px;", "{s.asset_account_id}" }
                                                td { class: "pk-mono", "{s.interval_hours}h" }
                                                td {
                                                    span {
                                                        class: if s.apply_to_target { "pk-badge pk-badge-green" } else { "pk-badge pk-badge-slate" },
                                                        if s.apply_to_target { "同步目标机" } else { "仅 Vault" }
                                                    }
                                                }
                                                td {
                                                    span { class: "{st_cls}", "{s.last_status}" }
                                                    if let Some(ref err) = s.last_error {
                                                        div { style: "font-size: 11px; color: #fca5a5;", "{err}" }
                                                    }
                                                }
                                                td { class: "pk-mono", "{next_str}" }
                                                td {
                                                    button {
                                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                if api_client::delete_rotation_schedule(sid).await.is_ok() {
                                                                    ctx.show_info("已删除定时改密计划");
                                                                    reload();
                                                                }
                                                            });
                                                        },
                                                        "移除"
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
pub fn SettingsCaPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut ca = use_signal(|| Option::<SshCaPublicKeyResponse>::None);
    let mut pqc = use_signal(|| Option::<PqcPolicyDto>::None);

    let reload_pqc = move || {
        spawn(async move {
            if let Ok(p) = api_client::get_pqc_policy().await {
                pqc.set(Some(p));
            }
        });
    };

    use_effect(move || {
        spawn(async move {
            match api_client::get_ssh_user_ca().await {
                Ok(resp) => ca.set(Some(resp)),
                Err(e) => ctx.show_error(e.message),
            }
        });
        reload_pqc();
    });

    let save_pqc = move |mode: PqcMode, label: &'static str| {
        spawn(async move {
            match api_client::update_pqc_policy(&UpdatePqcPolicyRequest { ssh_kex_mode: mode })
                .await
            {
                Ok(updated) => {
                    pqc.set(Some(updated));
                    ctx.show_info(format!(
                        "已更新全局 PQC 策略：{label}（重启网关后对新监听生效）"
                    ));
                }
                Err(e) => ctx.show_error(e.message),
            }
        });
    };

    rsx! {
        ConsoleShell { active: "ca".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "SSH 用户 CA 与后量子密码（PQC）" }
                        p { class: "pk-page-desc", "管理内置 Ed25519 SSH 用户 CA 公钥，并配置全局混合 ML-KEM 后量子密钥协商策略（mlkem768x25519-sha256 / RFC 10042）。" }
                    }
                }

                div { class: "pk-card", style: "margin-bottom: 16px;",
                    h3 { style: "margin-top: 0;", "全局后量子密码（PQC）密钥协商策略" }
                    p { style: "font-size: 13px; color: var(--text-secondary); margin: 0 0 12px;",
                        "纯 Rust `russh` 已内置 `mlkem768x25519-sha256`、`mlkem768nistp256-sha256` 与 `mlkem1024nistp384-sha384`；TLS 同样支持混合后量子密钥交换。"
                    }
                    if let Some(policy) = pqc.read().clone() {
                        {
                            let algos = policy.algorithms.join(", ");
                            rsx! {
                                div { style: "display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px;",
                                    button {
                                        class: if policy.ssh_kex_mode == PqcMode::Preferred { "pk-btn pk-btn-primary" } else { "pk-btn" },
                                        onclick: move |_| save_pqc(PqcMode::Preferred, "优先混合 ML-KEM（推荐）"),
                                        "优先混合 ML-KEM（推荐）"
                                    }
                                    button {
                                        class: if policy.ssh_kex_mode == PqcMode::Required { "pk-btn pk-btn-primary" } else { "pk-btn" },
                                        onclick: move |_| save_pqc(PqcMode::Required, "强制后量子 ML-KEM"),
                                        "强制后量子 ML-KEM"
                                    }
                                    button {
                                        class: if policy.ssh_kex_mode == PqcMode::Default { "pk-btn pk-btn-primary" } else { "pk-btn" },
                                        onclick: move |_| save_pqc(PqcMode::Default, "仅经典算法兼容"),
                                        "仅经典算法兼容"
                                    }
                                }
                                div { class: "pk-code-box",
                                    "当前生效 KEX 算法优先级: {algos}"
                                }
                            }
                        }
                    } else {
                        div { style: "color: var(--text-muted); font-size: 13px;", "正在读取 PQC 策略..." }
                    }
                }

                if let Some(info) = ca.read().clone() {
                    div { class: "pk-card", style: "margin-bottom: 16px;",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;",
                            h3 { style: "margin: 0;", "SSH User CA 公钥" }
                            button {
                                class: "pk-btn pk-btn-primary pk-btn-sm",
                                onclick: move |_| {
                                    let pk = info.public_key.clone();
                                    spawn(async move {
                                        api_client::copy_to_clipboard(&pk).await;
                                        ctx.show_info("已复制 SSH User CA 公钥");
                                    });
                                },
                                "复制公钥"
                            }
                        }
                        div { class: "pk-code-box", "{info.public_key}" }
                    }

                    div { class: "pk-card",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;",
                            h3 { style: "margin: 0;", "目标主机一行纳管安装命令" }
                            button {
                                class: "pk-btn pk-btn-primary pk-btn-sm",
                                onclick: move |_| {
                                    let cmd = info.install_command.clone();
                                    spawn(async move {
                                        api_client::copy_to_clipboard(&cmd).await;
                                        ctx.show_info("已复制一行安装命令");
                                    });
                                },
                                "复制安装命令"
                            }
                        }
                        div { class: "pk-code-box", "{info.install_command}" }
                    }
                } else {
                    div { class: "pk-card", "正在加载 SSH CA 公钥..." }
                }
            }
        }
    }
}
