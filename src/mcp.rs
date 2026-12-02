use std::io::{self, BufRead, BufReader, Write};

use serde_json::{json, Value};

use crate::engine::{inspect_ports, list_listening_filtered, outbound_report};
use crate::error::{Error, Result};
use crate::kill::free_port;
use crate::model::{
    parse_idle_duration, parse_port_spec, KillOpts, ListFilter, OutboundFilter, QueryOpts,
};
use crate::session;

const MAX_CONTENT_LENGTH: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct McpPolicy {
    allow_secrets: bool,
    allow_force: bool,
}

impl McpPolicy {
    fn from_env() -> Self {
        Self {
            allow_secrets: env_enabled("WHOSE_MCP_ALLOW_SECRETS"),
            allow_force: env_enabled("WHOSE_MCP_ALLOW_FORCE"),
        }
    }
}

fn env_enabled(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("yes")
        })
        .unwrap_or(false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    Lines,
    ContentLength,
}

pub fn run_stdio() -> Result<()> {
    let stdin = io::stdin();
    let mut input = BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut output = io::BufWriter::new(stdout.lock());
    let policy = McpPolicy::from_env();
    while let Some((framing, body)) = read_message(&mut input)? {
        if let Some(reply) = handle_message_with_policy(&body, policy) {
            write_message(&mut output, framing, &reply)?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub fn handle_message(text: &str) -> Option<String> {
    handle_message_with_policy(text, McpPolicy::from_env())
}

fn handle_message_with_policy(text: &str, policy: McpPolicy) -> Option<String> {
    let value: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(err) => {
            return Some(error_line(
                Value::Null,
                -32700,
                &format!("parse error: {err}"),
            ));
        }
    };
    if let Value::Array(items) = value {
        if items.is_empty() {
            return Some(error_line(Value::Null, -32600, "empty batch"));
        }
        let replies: Vec<Value> = items
            .into_iter()
            .filter_map(|item| handle_request_value(&item, policy))
            .collect();
        if replies.is_empty() {
            return None;
        }
        return Some(compact(&Value::Array(replies)));
    }
    handle_request_value(&value, policy).map(|reply| compact(&reply))
}

fn handle_request_value(value: &Value, policy: McpPolicy) -> Option<Value> {
    if is_notification(value) {
        return None;
    }
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let meta_version = requested_meta_version(value);
    if let Some(version) = meta_version {
        if !supported_versions().contains(&version) {
            return Some(error_value(
                id,
                -32602,
                &format!(
                    "unsupported protocolVersion {version}; supported: {}",
                    supported_versions().join(", ")
                ),
            ));
        }
    }
    let attach_modern_meta = meta_version == Some(LATEST_MODERN);

    let reply = match method {
        "initialize" => {
            let requested = value
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(LATEST_LEGACY);
            ok_value(
                id,
                json!({
                    "protocolVersion": negotiate_legacy(requested),
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "whose", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": instructions(policy)
                }),
            )
        }
        "server/discover" => ok_value(id, discover_result(policy)),
        "tools/list" => {
            let mut result = json!({
                "tools": tool_defs(policy),
                "resultType": "complete"
            });
            if attach_modern_meta {
                add_protocol_meta(&mut result, LATEST_MODERN);
            }
            ok_value(id, result)
        }
        "ping" => {
            let mut result = json!({ "resultType": "complete" });
            if attach_modern_meta {
                add_protocol_meta(&mut result, LATEST_MODERN);
            }
            ok_value(id, result)
        }
        "tools/call" => match call_tool(value.get("params"), policy) {
            Ok(mut payload) => {
                if attach_modern_meta {
                    add_protocol_meta(&mut payload, LATEST_MODERN);
                }
                ok_value(id, payload)
            }
            Err(err) => {
                let mut payload = json!({
                    "content": [{ "type": "text", "text": err }],
                    "isError": true
                });
                if attach_modern_meta {
                    add_protocol_meta(&mut payload, LATEST_MODERN);
                }
                ok_value(id, payload)
            }
        },
        _ => error_value(id, -32601, &format!("method not found: {method}")),
    };
    Some(reply)
}

fn requested_meta_version(value: &Value) -> Option<&str> {
    value
        .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
        .and_then(Value::as_str)
        .or_else(|| {
            value
                .pointer("/params/_meta/protocolVersion")
                .and_then(Value::as_str)
        })
}

fn add_protocol_meta(result: &mut Value, version: &str) {
    if let Some(obj) = result.as_object_mut() {
        let meta = obj.entry("_meta").or_insert_with(|| json!({}));
        if let Some(meta_obj) = meta.as_object_mut() {
            meta_obj.insert(
                "io.modelcontextprotocol/protocolVersion".to_string(),
                Value::String(version.to_string()),
            );
        }
    }
}

fn instructions(policy: McpPolicy) -> &'static str {
    if policy.allow_force {
        "whose_free_port does not signal unless arguments.yes is true. Supervised processes also need force."
    } else {
        "whose_free_port does not signal unless arguments.yes is true. Supervised or other-UID processes are refused unless WHOSE_MCP_ALLOW_FORCE=1 is set on the server."
    }
}

fn call_tool(params: Option<&Value>, policy: McpPolicy) -> std::result::Result<Value, String> {
    let params = params.ok_or_else(|| "missing params".to_string())?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing tool name".to_string())?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let requested_secrets = args
        .get("show_secrets")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if requested_secrets && !policy.allow_secrets {
        return Err(
            "show_secrets is disabled over MCP (set WHOSE_MCP_ALLOW_SECRETS=1 on the server to allow)"
                .to_string(),
        );
    }
    let opts = QueryOpts {
        show_secrets: requested_secrets && policy.allow_secrets,
    };
    let value = match name {
        "whose_port" => {
            let spec = port_from_args(&args)?;
            as_json(inspect_ports(spec, &opts))?
        }
        "whose_list_ports" => {
            let idle_min = args
                .get("idle")
                .and_then(Value::as_str)
                .map(|raw| parse_idle_duration(raw).map_err(|err| err.to_string()))
                .transpose()?;
            as_json(list_listening_filtered(&ListFilter { idle_min }, &opts))?
        }
        "whose_outbound_sockets" => {
            let filter = OutboundFilter {
                pid: args.get("pid").and_then(Value::as_u64).map(|v| v as u32),
                process: args
                    .get("process")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                include_inbound: args
                    .get("include_inbound")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
            as_json(outbound_report(&filter, &opts))?
        }
        "whose_free_port" => {
            let spec = port_from_args(&args)?;
            let requested_force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            if requested_force && !policy.allow_force {
                return Err(
                    "force is disabled over MCP (set WHOSE_MCP_ALLOW_FORCE=1 on the server to allow)"
                        .to_string(),
                );
            }
            let kill = KillOpts {
                yes: args.get("yes").and_then(Value::as_bool).unwrap_or(false),
                force: requested_force && policy.allow_force,
                grace_ms: args.get("grace_ms").and_then(Value::as_u64).unwrap_or(2000),
                interactive: false,
                dry_run: args
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                require_yes: true,
                tree: true,
                show_secrets: opts.show_secrets,
            };
            as_json(free_port(spec, kill))?
        }
        "whose_session" => match args.get("id").and_then(Value::as_str) {
            Some(id) if !id.trim().is_empty() => as_json(session::load_session(id.trim()))?,
            _ => as_json(session::list_sessions())?,
        },
        other => return Err(format!("unknown tool {other}")),
    };
    let text = serde_json::to_string_pretty(&value).map_err(|err| err.to_string())?;
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": value,
        "isError": false,
        "resultType": "complete"
    }))
}

fn as_json<T: serde::Serialize>(result: Result<T>) -> std::result::Result<Value, String> {
    let value = result.map_err(|err| err.to_string())?;
    serde_json::to_value(value).map_err(|err| err.to_string())
}

fn port_from_args(args: &Value) -> std::result::Result<crate::model::PortSpec, String> {
    if let Some(port) = args.get("port") {
        let text = match port {
            Value::Number(number) => number.to_string(),
            Value::String(text) => text.clone(),
            _ => return Err("port must be a number or string".to_string()),
        };
        return parse_port_spec(&text).map_err(|err| err.to_string());
    }
    if let Some(query) = args.get("query").and_then(Value::as_str) {
        return parse_port_spec(query).map_err(|err| err.to_string());
    }
    Err("missing port".to_string())
}

const LATEST_LEGACY: &str = "2025-11-25";
const LATEST_MODERN: &str = "2026-07-28";

fn supported_versions() -> &'static [&'static str] {
    &[
        "2024-11-05",
        "2025-03-26",
        "2025-06-18",
        LATEST_LEGACY,
        LATEST_MODERN,
    ]
}

fn negotiate_legacy(requested: &str) -> &'static str {
    supported_versions()
        .iter()
        .copied()
        .find(|version| *version == requested && *version != LATEST_MODERN)
        .unwrap_or(LATEST_LEGACY)
}

fn discover_result(policy: McpPolicy) -> Value {
    json!({
        "resultType": "complete",
        "supportedVersions": supported_versions(),
        "capabilities": { "tools": { "listChanged": false } },
        "instructions": instructions(policy),
        "ttlMs": 3600000,
        "cacheScope": "public",
        "_meta": {
            "io.modelcontextprotocol/serverInfo": {
                "name": "whose",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    })
}

fn port_param_schema(description: &str) -> Value {
    json!({
        "description": description,
        "oneOf": [
            { "type": "integer", "minimum": 1, "maximum": 65535 },
            { "type": "string", "pattern": "^:?([0-9]{1,5}(-[0-9]{1,5})?|.+:[0-9]{1,5})$" }
        ]
    })
}

fn read_only_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn tool_defs(policy: McpPolicy) -> Value {
    let mut port_props = serde_json::Map::new();
    port_props.insert(
        "port".to_string(),
        port_param_schema("Port number (1-65535), :port, or start-end range"),
    );
    let mut list_props = serde_json::Map::new();
    list_props.insert(
        "idle".to_string(),
        json!({ "type": "string", "description": "Optional minimum idle duration filter (e.g. 30m, 2h, 90s)" }),
    );
    let mut outbound_props = serde_json::Map::new();
    outbound_props.insert("pid".to_string(), json!({ "type": "integer" }));
    outbound_props.insert("process".to_string(), json!({ "type": "string" }));
    outbound_props.insert(
        "include_inbound".to_string(),
        json!({ "type": "boolean", "description": "Also include accepted inbound sockets on local listening ports" }),
    );
    let mut free_props = serde_json::Map::new();
    free_props.insert(
        "port".to_string(),
        port_param_schema("Port number (1-65535), :port, or start-end range"),
    );
    free_props.insert("yes".to_string(), json!({ "type": "boolean" }));
    free_props.insert("dry_run".to_string(), json!({ "type": "boolean" }));
    free_props.insert(
        "grace_ms".to_string(),
        json!({ "type": "integer", "minimum": 0 }),
    );

    if policy.allow_secrets {
        port_props.insert("show_secrets".to_string(), json!({ "type": "boolean" }));
        list_props.insert("show_secrets".to_string(), json!({ "type": "boolean" }));
        outbound_props.insert("show_secrets".to_string(), json!({ "type": "boolean" }));
        free_props.insert("show_secrets".to_string(), json!({ "type": "boolean" }));
    }
    if policy.allow_force {
        free_props.insert("force".to_string(), json!({ "type": "boolean" }));
    }

    json!([
        {
            "name": "whose_port",
            "description": "Who owns a localhost TCP or UDP port: process ancestry, git worktree, exposure, idle time, and tcp_info.",
            "annotations": read_only_annotations(),
            "inputSchema": {
                "type": "object",
                "properties": Value::Object(port_props),
                "required": ["port"]
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "socket_source": { "type": "string" },
                    "ports": { "type": "array", "items": { "type": "object" } }
                },
                "required": ["socket_source", "ports"]
            }
        },
        {
            "name": "whose_list_ports",
            "description": "Listening TCP and UDP sockets grouped by git worktree, with kernel idle_ms and optional --idle filtering.",
            "annotations": read_only_annotations(),
            "inputSchema": {
                "type": "object",
                "properties": Value::Object(list_props)
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "socket_source": { "type": "string" },
                    "groups": { "type": "array", "items": { "type": "object" } }
                },
                "required": ["socket_source", "groups"]
            }
        },
        {
            "name": "whose_outbound_sockets",
            "description": "Established, SYN_SENT, CLOSE_WAIT, and TIME_WAIT sockets with RTT, retransmits, bytes sent/acked/received, and idle time.",
            "annotations": read_only_annotations(),
            "inputSchema": {
                "type": "object",
                "properties": Value::Object(outbound_props)
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "socket_source": { "type": "string" },
                    "groups": { "type": "array", "items": { "type": "object" } },
                    "warnings": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["socket_source", "groups", "warnings"]
            }
        },
        {
            "name": "whose_free_port",
            "description": "Free a listening port by signaling the listener and its descendants, never its ancestors. Returns a dry-run plan unless yes is true. Supervised or other-UID processes are refused unless WHOSE_MCP_ALLOW_FORCE=1 is set on the server. Databases need yes.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": Value::Object(free_props),
                "required": ["port"]
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "ports": { "type": "array", "items": { "type": "integer" } },
                    "executed": { "type": "boolean" },
                    "freed": { "type": "boolean" },
                    "dry_run": { "type": "boolean" },
                    "pids": { "type": "array", "items": { "type": "integer" } },
                    "actions": { "type": "array", "items": { "type": "object" } },
                    "message": { "type": "string" }
                },
                "required": ["ports", "executed", "freed", "dry_run", "pids", "actions", "message"]
            }
        },
        {
            "name": "whose_session",
            "description": "List recorded `whose run` sessions or inspect one session (processes, ports held, remotes with byte counters, and leftovers). Pass id (or \"latest\"), or omit id to list.",
            "annotations": read_only_annotations(),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Session ID or \"latest\". Omit to list recorded sessions." }
                }
            },
            "outputSchema": {
                "type": "object",
                "oneOf": [
                    {
                        "properties": {
                            "state_dir": { "type": "string" },
                            "sessions": { "type": "array", "items": { "type": "object" } }
                        },
                        "required": ["state_dir", "sessions"]
                    },
                    {
                        "properties": {
                            "id": { "type": "string" },
                            "command": { "type": "array", "items": { "type": "string" } },
                            "processes": { "type": "array", "items": { "type": "object" } },
                            "ports": { "type": "array", "items": { "type": "object" } },
                            "remotes": { "type": "array", "items": { "type": "object" } },
                            "leftover_processes": { "type": "array", "items": { "type": "object" } },
                            "leftover_ports": { "type": "array", "items": { "type": "object" } }
                        },
                        "required": ["id", "command", "processes", "ports", "remotes", "leftover_processes", "leftover_ports"]
                    }
                ]
            }
        }
    ])
}

fn ok_value(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_value(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn error_line(id: Value, code: i32, message: &str) -> String {
    compact(&error_value(id, code, message))
}

fn compact(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"encode\"}}"
            .to_string()
    })
}

fn is_notification(value: &Value) -> bool {
    match value.get("id") {
        None | Some(Value::Null) => true,
        Some(_) => false,
    }
}

fn read_message(input: &mut impl BufRead) -> Result<Option<(Framing, String)>> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = input.read_line(&mut line)?;
        if read == 0 {
            return Ok(None);
        }
        if !line.trim().is_empty() {
            break;
        }
    }
    if looks_like_header(&line) {
        let mut content_length: Option<usize> = parse_content_length(&line)?;
        loop {
            line.clear();
            let read = input.read_line(&mut line)?;
            if read == 0 {
                return Ok(None);
            }
            if line == "\n" || line == "\r\n" {
                break;
            }
            if let Some(len) = parse_content_length(&line)? {
                content_length = Some(len);
            }
        }
        let len = content_length.ok_or_else(|| Error::new("missing Content-Length header"))?;
        if len > MAX_CONTENT_LENGTH {
            return Err(Error::new(format!(
                "Content-Length {len} exceeds maximum {MAX_CONTENT_LENGTH}"
            )));
        }
        let mut buf = vec![0u8; len];
        input.read_exact(&mut buf)?;
        let text = String::from_utf8_lossy(&buf).into_owned();
        return Ok(Some((Framing::ContentLength, text)));
    }
    Ok(Some((Framing::Lines, line)))
}

fn looks_like_header(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.starts_with("content-length:") || lower.starts_with("content-type:")
}

fn parse_content_length(line: &str) -> Result<Option<usize>> {
    if !line.to_ascii_lowercase().starts_with("content-length:") {
        return Ok(None);
    }
    let len = line
        .split_once(':')
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .ok_or_else(|| Error::new("invalid Content-Length"))?;
    Ok(Some(len))
}

fn write_message(output: &mut impl Write, framing: Framing, body: &str) -> Result<()> {
    match framing {
        Framing::Lines => writeln!(output, "{body}")?,
        Framing::ContentLength => {
            write!(output, "Content-Length: {}\r\n\r\n{body}", body.len())?;
        }
    }
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn initialize_list_and_call_round_trip() {
        let init = handle_message(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        )
        .unwrap();
        assert!(!init.contains('\n'));
        let init: Value = serde_json::from_str(&init).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "whose");
        assert_eq!(init["id"], 1);

        assert!(
            handle_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none()
        );

        let listed = handle_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        let listed: Value = serde_json::from_str(&listed).unwrap();
        let names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert!(names.contains(&"whose_port"));
        assert!(names.contains(&"whose_list_ports"));
        assert!(names.contains(&"whose_outbound_sockets"));
        assert!(names.contains(&"whose_free_port"));
        assert!(names.contains(&"whose_session"));

        let called = handle_message(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whose_list_ports","arguments":{}}}"#,
        )
        .unwrap();
        let called: Value = serde_json::from_str(&called).unwrap();
        assert_eq!(called["result"]["isError"], false);
        let text = called["result"]["content"][0]["text"].as_str().unwrap();
        let body: Value = serde_json::from_str(text).unwrap();
        assert!(body.get("groups").is_some());
    }

    #[test]
    fn negotiates_a_supported_protocol_version() {
        let echoed = handle_message(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        )
        .unwrap();
        let echoed: Value = serde_json::from_str(&echoed).unwrap();
        assert_eq!(echoed["result"]["protocolVersion"], "2024-11-05");

        let fallback = handle_message(
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        )
        .unwrap();
        let fallback: Value = serde_json::from_str(&fallback).unwrap();
        assert_eq!(fallback["result"]["protocolVersion"], "2025-11-25");
        assert_ne!(fallback["result"]["protocolVersion"], "1999-01-01");

        let discovered =
            handle_message(r#"{"jsonrpc":"2.0","id":3,"method":"server/discover"}"#).unwrap();
        let discovered: Value = serde_json::from_str(&discovered).unwrap();
        assert_eq!(discovered["result"]["resultType"], "complete");
        let versions = discovered["result"]["supportedVersions"]
            .as_array()
            .unwrap();
        assert!(versions.iter().any(|v| v == "2026-07-28"));
        assert!(versions.iter().any(|v| v == "2025-11-25"));
        assert_eq!(
            discovered["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "whose"
        );
    }

    #[test]
    fn gates_show_secrets_and_force_behind_policy() {
        let locked = McpPolicy {
            allow_secrets: false,
            allow_force: false,
        };
        let listed =
            handle_message_with_policy(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, locked)
                .unwrap();
        let listed: Value = serde_json::from_str(&listed).unwrap();
        let tools = listed["result"]["tools"].as_array().unwrap();
        for tool in tools {
            let props = tool["inputSchema"]["properties"].as_object().unwrap();
            assert!(
                !props.contains_key("show_secrets"),
                "show_secrets should not be advertised when locked: {tool}"
            );
            if tool["name"] == "whose_free_port" {
                assert!(!props.contains_key("force"));
                assert!(props.contains_key("dry_run"));
            }
            if tool["name"] == "whose_outbound_sockets" {
                assert!(props.contains_key("include_inbound"));
            }
        }

        let secret_err = handle_message_with_policy(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whose_list_ports","arguments":{"show_secrets":true}}}"#,
            locked,
        )
        .unwrap();
        let secret_err: Value = serde_json::from_str(&secret_err).unwrap();
        assert_eq!(secret_err["result"]["isError"], true);
        assert!(secret_err["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("WHOSE_MCP_ALLOW_SECRETS"));

        let force_err = handle_message_with_policy(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whose_free_port","arguments":{"port":65500,"yes":true,"force":true}}}"#,
            locked,
        )
        .unwrap();
        let force_err: Value = serde_json::from_str(&force_err).unwrap();
        assert_eq!(force_err["result"]["isError"], true);
        assert!(force_err["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("WHOSE_MCP_ALLOW_FORCE"));

        let unlocked = McpPolicy {
            allow_secrets: true,
            allow_force: true,
        };
        let listed_open = handle_message_with_policy(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
            unlocked,
        )
        .unwrap();
        let listed_open: Value = serde_json::from_str(&listed_open).unwrap();
        let free = listed_open["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "whose_free_port")
            .unwrap();
        assert!(free["inputSchema"]["properties"].get("force").is_some());
        assert!(free["inputSchema"]["properties"]
            .get("show_secrets")
            .is_some());
    }

    #[test]
    fn framing_skips_blank_lines_and_handles_content_type_header() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let framed = format!(
            "\n\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut reader = BufReader::new(framed.as_bytes());
        let (framing, got) = read_message(&mut reader).unwrap().unwrap();
        assert!(framing == Framing::ContentLength);
        assert_eq!(got, body);

        let huge = "Content-Length: 999999999\r\n\r\n";
        let mut reader = BufReader::new(huge.as_bytes());
        assert!(read_message(&mut reader).is_err());
    }

    #[test]
    fn mcp_2026_07_28_stateless_annotations_and_structured_content() {
        let policy = McpPolicy::default();
        // Stateless 2026-07-28 flow without calling `initialize`.
        let list = handle_message_with_policy(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
            policy,
        )
        .unwrap();
        let list: Value = serde_json::from_str(&list).unwrap();
        assert_eq!(
            list["result"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
            "2026-07-28"
        );
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 5);
        for tool in tools {
            assert!(
                tool["outputSchema"].is_object(),
                "missing outputSchema: {tool}"
            );
            let ann = &tool["annotations"];
            if tool["name"] == "whose_free_port" {
                assert_eq!(ann["destructiveHint"], true);
                assert_eq!(ann["idempotentHint"], false);
                assert_eq!(ann["readOnlyHint"], false);
                assert!(tool["inputSchema"]["properties"]["port"]["oneOf"].is_array());
            } else {
                assert_eq!(ann["readOnlyHint"], true, "{tool}");
                assert_eq!(ann["destructiveHint"], false, "{tool}");
                if tool["name"] == "whose_port" {
                    assert!(tool["inputSchema"]["properties"]["port"]["oneOf"].is_array());
                }
            }
        }

        // Stateless tools/call returns both text content and structuredContent.
        let call = handle_message_with_policy(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"name":"whose_list_ports","arguments":{}}}"#,
            policy,
        )
        .unwrap();
        let call: Value = serde_json::from_str(&call).unwrap();
        assert_eq!(call["result"]["isError"], false);
        assert_eq!(
            call["result"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
            "2026-07-28"
        );
        assert!(call["result"]["structuredContent"]["groups"].is_array());
        assert!(call["result"]["content"][0]["text"].is_string());

        // Unsupported per-request protocol version is rejected with -32602.
        let bad = handle_message_with_policy(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1999-01-01"}}}"#,
            policy,
        )
        .unwrap();
        let bad: Value = serde_json::from_str(&bad).unwrap();
        assert_eq!(bad["error"]["code"], -32602);

        // JSON-RPC batch request support.
        let batch = handle_message_with_policy(
            r#"[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":11,"method":"server/discover"}]"#,
            policy,
        )
        .unwrap();
        let batch: Value = serde_json::from_str(&batch).unwrap();
        let arr = batch.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 10);
        assert_eq!(arr[1]["id"], 11);
    }
}
