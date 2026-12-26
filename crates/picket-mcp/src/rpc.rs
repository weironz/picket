use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::token::AuthenticatedMcpToken;
use crate::tools::McpGatewayService;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Standard MCP JSON-RPC 2.0 request envelope over Streamable HTTP (`POST /api/v1/mcp`).
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcSuccess {
    jsonrpc: &'static str,
    id: Value,
    result: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcErrorBody {
    code: i32,
    message: String,
}

#[derive(Debug, Serialize)]
struct JsonRpcErrorResp {
    jsonrpc: &'static str,
    id: Value,
    error: JsonRpcErrorBody,
}

/// Dispatch an authenticated MCP JSON-RPC 2.0 request (`initialize`, `tools/list`, `tools/call`).
pub async fn handle_json_rpc(
    service: &McpGatewayService,
    auth: &AuthenticatedMcpToken,
    req: JsonRpcRequest,
    client_ip: &str,
) -> Value {
    let id = req.id.unwrap_or(Value::Null);
    if req.jsonrpc != "2.0" {
        return rpc_error(id, -32600, "jsonrpc must be '2.0'");
    }

    match req.method.as_str() {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "picket-pam-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "picketAttribution": {
                    "agent": auth.agent_user.username,
                    "sponsor": auth.sponsor_user.username,
                }
            }),
        ),
        "notifications/initialized" | "ping" => rpc_ok(id, json!({})),
        "tools/list" => {
            let mut tools = Vec::new();
            if auth
                .allowed_tools
                .iter()
                .any(|t| t == "list_authorized_assets")
            {
                tools.push(json!({
                    "name": "list_authorized_assets",
                    "description": "List SSH assets and OS accounts authorized for this AI Agent by Picket Cedar policy.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }
                }));
            }
            if auth.allowed_tools.iter().any(|t| t == "ssh_exec_readonly") {
                tools.push(json!({
                    "name": "ssh_exec_readonly",
                    "description": "Execute a deterministic read-only diagnostic command on an authorized SSH asset with full session audit attribution.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "asset_name": { "type": "string" },
                            "os_username": { "type": "string" },
                            "command": { "type": "string" }
                        },
                        "required": ["asset_name", "os_username", "command"]
                    }
                }));
            }
            if auth.allowed_tools.iter().any(|t| t == "ssh_exec_write") {
                tools.push(json!({
                    "name": "ssh_exec_write",
                    "description": "Request or execute a mutating SSH command with mandatory Human-in-the-Loop approval from the bound human sponsor or admin.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "asset_name": { "type": "string" },
                            "os_username": { "type": "string" },
                            "command": { "type": "string" },
                            "rationale": { "type": "string" },
                            "approval_id": { "type": "string", "description": "Optional UUID returned by a prior call once approved by a human." }
                        },
                        "required": ["asset_name", "os_username", "command"]
                    }
                }));
            }
            rpc_ok(id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let tool_name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let call_res: Result<Value, String> = match tool_name {
                "list_authorized_assets" => service
                    .list_authorized_assets(auth, client_ip)
                    .await
                    .and_then(|list| {
                        serde_json::to_value(list)
                            .map_err(|e| picket_core::AppError::Internal(e.to_string()))
                    })
                    .map_err(|e| e.to_string()),
                "ssh_exec_readonly" => {
                    let asset_name = args.get("asset_name").and_then(Value::as_str).unwrap_or("");
                    let os_username = args
                        .get("os_username")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let command = args.get("command").and_then(Value::as_str).unwrap_or("");
                    service
                        .ssh_exec_readonly(auth, asset_name, os_username, command, client_ip)
                        .await
                        .and_then(|out| {
                            serde_json::to_value(out)
                                .map_err(|e| picket_core::AppError::Internal(e.to_string()))
                        })
                        .map_err(|e| e.to_string())
                }
                "ssh_exec_write" => {
                    let asset_name = args.get("asset_name").and_then(Value::as_str).unwrap_or("");
                    let os_username = args
                        .get("os_username")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let command = args.get("command").and_then(Value::as_str).unwrap_or("");
                    let rationale = args.get("rationale").and_then(Value::as_str).unwrap_or("");
                    let approval_id = match args.get("approval_id").and_then(Value::as_str) {
                        Some(raw) if !raw.trim().is_empty() => match Uuid::parse_str(raw.trim()) {
                            Ok(u) => Some(u),
                            Err(_) => {
                                return rpc_ok(
                                    id,
                                    tool_error_result("invalid approval_id UUID format"),
                                );
                            }
                        },
                        _ => None,
                    };
                    service
                        .ssh_exec_write(
                            auth,
                            crate::tools::SshWriteParams {
                                asset_name,
                                os_username,
                                command,
                                rationale,
                                approval_id,
                                client_ip,
                            },
                        )
                        .await
                        .map_err(|e| e.to_string())
                }
                other => Err(format!("unknown MCP tool '{other}'")),
            };

            match call_res {
                Ok(val) => {
                    let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into());
                    rpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": val,
                            "isError": false
                        }),
                    )
                }
                Err(msg) => rpc_ok(id, tool_error_result(&msg)),
            }
        }
        other => rpc_error(id, -32601, &format!("method '{other}' not found")),
    }
}

fn tool_error_result(msg: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true
    })
}

fn rpc_ok(id: Value, result: Value) -> Value {
    serde_json::to_value(JsonRpcSuccess {
        jsonrpc: "2.0",
        id,
        result,
    })
    .unwrap_or_else(|_| json!({ "jsonrpc": "2.0", "id": null, "result": {} }))
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    serde_json::to_value(JsonRpcErrorResp {
        jsonrpc: "2.0",
        id,
        error: JsonRpcErrorBody {
            code,
            message: message.to_owned(),
        },
    })
    .unwrap_or_else(
        |_| json!({ "jsonrpc": "2.0", "id": null, "error": { "code": code, "message": message } }),
    )
}
