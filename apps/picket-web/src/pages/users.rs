use dioxus::prelude::*;
use picket_api_types::{
    CreateGroupRequest, CreateUserRequest, PrincipalType, UpdateGroupMembersRequest, UserDto,
    UserGroupDto, UserRole,
};
use uuid::Uuid;

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn UsersPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut users = use_signal(Vec::<UserDto>::new);
    let mut groups = use_signal(Vec::<UserGroupDto>::new);

    let mut username = use_signal(String::new);
    let mut email = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut role = use_signal(|| "member".to_string());
    let mut principal_type = use_signal(|| "human".to_string());

    let mut group_name = use_signal(String::new);
    let mut group_desc = use_signal(String::new);

    let mut bind_group_id = use_signal(|| Option::<Uuid>::None);
    let mut bind_user_id = use_signal(|| Option::<Uuid>::None);

    let reload = move || {
        spawn(async move {
            if let Ok(u) = api_client::list_users().await {
                users.set(u);
            }
            if let Ok(g) = api_client::list_groups().await {
                groups.set(g);
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "users".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "Users & Access Groups" }
                        p { class: "pk-page-desc", "Manage human operators, service identities, AI agent principals, and Cedar UserGroups." }
                    }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "Create User" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "Username" }
                                input { class: "pk-input", value: "{username}", oninput: move |e| username.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Email" }
                                input { class: "pk-input", value: "{email}", oninput: move |e| email.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Initial Password (min 8 chars)" }
                                input { class: "pk-input", r#type: "password", value: "{password}", oninput: move |e| password.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Platform Role" }
                                select { class: "pk-select", value: "{role}", onchange: move |e| role.set(e.value()),
                                    option { value: "member", "member" }
                                    option { value: "auditor", "auditor" }
                                    option { value: "admin", "admin" }
                                }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Principal Type (PAM for AI Ready)" }
                            select { class: "pk-select", value: "{principal_type}", onchange: move |e| principal_type.set(e.value()),
                                option { value: "human", "human" }
                                option { value: "service", "service" }
                                option { value: "ai_agent", "ai_agent" }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let req = CreateUserRequest {
                                    username: username.read().clone(),
                                    email: if email.read().trim().is_empty() { None } else { Some(email.read().clone()) },
                                    password: password.read().clone(),
                                    role: match role.read().as_str() {
                                        "admin" => UserRole::Admin,
                                        "auditor" => UserRole::Auditor,
                                        _ => UserRole::Member,
                                    },
                                    principal_type: match principal_type.read().as_str() {
                                        "service" => PrincipalType::Service,
                                        "ai_agent" => PrincipalType::AiAgent,
                                        _ => PrincipalType::Human,
                                    },
                                    sponsor_user_id: None,
                                    group_ids: Vec::new(),
                                };
                                spawn(async move {
                                    match api_client::create_user(&req).await {
                                        Ok(u) => {
                                            username.set(String::new());
                                            email.set(String::new());
                                            password.set(String::new());
                                            ctx.show_info(format!("Created user '{}'", u.username));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "Create User"
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "User Groups & Membership" }
                        div { style: "display: flex; gap: 8px; margin-bottom: 12px;",
                            input { class: "pk-input", placeholder: "Group name (e.g. dev-backend)", value: "{group_name}", oninput: move |e| group_name.set(e.value()) }
                            input { class: "pk-input", placeholder: "Description", value: "{group_desc}", oninput: move |e| group_desc.set(e.value()) }
                            button {
                                class: "pk-btn pk-btn-primary",
                                onclick: move |_| {
                                    let req = CreateGroupRequest {
                                        name: group_name.read().clone(),
                                        description: group_desc.read().clone(),
                                    };
                                    spawn(async move {
                                        match api_client::create_group(&req).await {
                                            Ok(g) => {
                                                group_name.set(String::new());
                                                group_desc.set(String::new());
                                                ctx.show_info(format!("Created group '{}'", g.name));
                                                reload();
                                            }
                                            Err(e) => ctx.show_error(e.message),
                                        }
                                    });
                                },
                                "Add"
                            }
                        }

                        div { style: "display: flex; gap: 8px; margin-bottom: 14px;",
                            select {
                                class: "pk-select",
                                onchange: move |e| bind_group_id.set(Uuid::parse_str(&e.value()).ok()),
                                option { value: "", "Select Group" }
                                for g in groups.read().iter() {
                                    option { value: "{g.id}", "{g.name} ({g.member_count})" }
                                }
                            }
                            select {
                                class: "pk-select",
                                onchange: move |e| bind_user_id.set(Uuid::parse_str(&e.value()).ok()),
                                option { value: "", "Select User" }
                                for u in users.read().iter() {
                                    option { value: "{u.id}", "{u.username}" }
                                }
                            }
                            button {
                                class: "pk-btn",
                                onclick: move |_| {
                                    let (Some(gid), Some(uid)) = (*bind_group_id.read(), *bind_user_id.read()) else {
                                        ctx.show_error("Pick both a group and a user");
                                        return;
                                    };
                                    spawn(async move {
                                        match api_client::update_group_members(gid, &UpdateGroupMembersRequest { user_ids: vec![uid] }).await {
                                            Ok(_) => {
                                                ctx.show_info("Updated group membership");
                                                reload();
                                            }
                                            Err(e) => ctx.show_error(e.message),
                                        }
                                    });
                                },
                                "Assign"
                            }
                        }

                        div { style: "display: flex; flex-wrap: wrap; gap: 6px;",
                            for g in groups.read().iter() {
                                span { key: "{g.id}", class: "pk-badge pk-badge-blue", "{g.name} ({g.member_count})" }
                            }
                        }
                    }
                }

                div { class: "pk-card",
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "Username" }
                                th { "Principal" }
                                th { "Role" }
                                th { "MFA" }
                                th { "Groups" }
                                th { "Actions" }
                            }
                        }
                        tbody {
                            for u in users.read().iter() {
                                {
                                    let uid = u.id;
                                    let groups_str = u.groups.join(", ");
                                    rsx! {
                                        tr { key: "{u.id}",
                                            td { style: "font-weight: 600;", "{u.username}" }
                                            td { span { class: "pk-badge pk-badge-slate", "{u.principal_type.as_str()}" } }
                                            td { span { class: "pk-badge pk-badge-blue", "{u.role.as_str()}" } }
                                            td {
                                                if u.totp_enabled {
                                                    span { class: "pk-badge pk-badge-green", "TOTP" }
                                                } else {
                                                    span { class: "pk-badge pk-badge-slate", "None" }
                                                }
                                            }
                                            td { class: "pk-mono", "{groups_str}" }
                                            td {
                                                button {
                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                    onclick: move |_| {
                                                        spawn(async move {
                                                            match api_client::delete_user(uid).await {
                                                                Ok(_) => {
                                                                    ctx.show_info("User deleted");
                                                                    reload();
                                                                }
                                                                Err(e) => ctx.show_error(e.message),
                                                            }
                                                        });
                                                    },
                                                    "Delete"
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
