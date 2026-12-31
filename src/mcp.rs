//! MCP stdio 服务（给 AI agent 直接调用的工具层，里程碑 M5）。
//!
//! 传输：MCP stdio——stdin/stdout 上每行一条 JSON-RPC 2.0 消息。
//! 启动：`wxread --account <账号> mcp`
//! 工具：list_sessions / read_messages / get_new_messages / search_messages
//!
//! 注意：stdout 只能写协议消息；日志一律走 stderr。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, Write};
use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::account::app_dir;
use crate::cli::Cli;
use crate::output::MessageRecord;
use crate::read::{parse_time, resolve_chat, Ctx, SessionRow};

struct Env {
    ctx: Ctx,
    contacts: HashMap<String, crate::read::ContactInfo>,
    sessions: Vec<SessionRow>,
}

fn open_env(cli: &Cli) -> Result<Env> {
    let ctx = Ctx::open(cli)?;
    ctx.verify_schema()?;
    let contacts = ctx.load_contacts().unwrap_or_default();
    let sessions = ctx.sessions()?;
    Ok(Env {
        ctx,
        contacts,
        sessions,
    })
}

fn args_chats(args: &Value) -> Result<Vec<String>> {
    match args.get("chats") {
        Some(Value::String(s)) => Ok(s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()),
        Some(Value::Array(a)) => {
            let mut out = Vec::new();
            for x in a {
                let Some(s) = x.as_str() else {
                    bail!("chats 数组元素必须都是字符串");
                };
                out.push(s.trim().to_string());
            }
            out.retain(|s| !s.is_empty());
            Ok(out)
        }
        _ => bail!("缺参数 chats（会话名/备注/昵称/用户名，字符串或字符串数组）"),
    }
}

fn resolve_targets(env: &Env, args: &Value) -> Result<Vec<(String, String, bool)>> {
    let tokens = args_chats(args)?;
    if tokens.is_empty() {
        bail!("chats 不能为空");
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for t in &tokens {
        let r = resolve_chat(t, &env.sessions, &env.contacts)?;
        if seen.insert(r.0.clone()) {
            out.push(r);
        }
    }
    Ok(out)
}

fn opt_time(args: &Value, key: &str) -> Result<Option<i64>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => Ok(Some(
            n.as_i64().ok_or_else(|| anyhow!("{key} 不是整数时间戳"))?,
        )),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(parse_time(s)?)),
        _ => bail!("{key} 需要是时间字符串（2026-12-25 或 2026-12-25 12:00:00）或 Unix 秒"),
    }
}

// ---------------------------------------------------------------------------
// 工具 1：list_sessions
// ---------------------------------------------------------------------------

fn tool_list_sessions(cli: &Cli, args: &Value) -> Result<Value> {
    let env = open_env(cli)?;
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let group_only = args
        .get("group_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(50)
        .clamp(1, 500);
    let mut rows: Vec<&SessionRow> = env
        .sessions
        .iter()
        .filter(|s| {
            if group_only && !s.is_group {
                return false;
            }
            if query.is_empty() {
                return true;
            }
            s.name.to_lowercase().contains(&query) || s.username.to_lowercase().contains(&query)
        })
        .collect();
    let total = rows.len();
    rows.truncate(limit);
    Ok(json!({
        "total": total,
        "count": rows.len(),
        "sessions": rows,
    }))
}

// ---------------------------------------------------------------------------
// 工具 2：read_messages
// ---------------------------------------------------------------------------

fn tool_read_messages(cli: &Cli, args: &Value) -> Result<Value> {
    let env = open_env(cli)?;
    let targets = resolve_targets(&env, args)?;
    let since = opt_time(args, "since")?;
    let until = opt_time(args, "until")?;
    if let (Some(a), Some(b)) = (since, until) {
        if a >= b {
            bail!("since 必须早于 until");
        }
    }
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(200)
        .clamp(1, 5000);

    let mut all: Vec<MessageRecord> = Vec::new();
    for (u, n, g) in &targets {
        let msgs = env.ctx.messages(u, *g, since, until)?;
        for m in &msgs {
            all.push(env.ctx.to_record(u, n, *g, &env.contacts, m));
        }
    }
    all.sort_by(|a, b| (a.time, &a.chat_id, a.local_id).cmp(&(b.time, &b.chat_id, b.local_id)));
    let total = all.len();
    let truncated = total > limit;
    let skip = total.saturating_sub(limit);
    if skip > 0 {
        all.drain(..skip);
    }
    Ok(json!({
        "total": total,
        "returned": all.len(),
        "truncated": truncated,
        "messages": all,
    }))
}

// ---------------------------------------------------------------------------
// 工具 3：get_new_messages（增量，游标保存在本机）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
struct Cursor {
    last_time: i64,
    last_local_id: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct AgentState {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    accounts: BTreeMap<String, BTreeMap<String, Cursor>>,
}

fn agent_state_path() -> PathBuf {
    app_dir().join("agent").join("cursors.json")
}

fn load_agent_state() -> Result<AgentState> {
    let p = agent_state_path();
    match fs::read(&p) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)
            .map_err(|e| anyhow!("游标文件 {} 格式不对: {e}", p.display()))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AgentState {
            version: 1,
            accounts: BTreeMap::new(),
        }),
        Err(e) => Err(anyhow!("读游标文件 {} 失败: {e}", p.display())),
    }
}

fn save_agent_state(state: &AgentState) -> Result<()> {
    let p = agent_state_path();
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = {
        let mut s = p.as_os_str().to_os_string();
        s.push(".tmp");
        PathBuf::from(s)
    };
    fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

fn tool_get_new_messages(cli: &Cli, args: &Value) -> Result<Value> {
    let env = open_env(cli)?;
    let targets = resolve_targets(&env, args)?;
    let reset = args
        .get("reset")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut state = load_agent_state()?;
    if state.version == 0 {
        state.version = 1;
    }
    let account_id = env.ctx.account.id.clone();
    let mut all: Vec<MessageRecord> = Vec::new();
    let mut initialized: Vec<String> = Vec::new();

    // 先读游标，再查消息；每会话结束写回游标
    let existing = state.accounts.get(&account_id).cloned().unwrap_or_default();
    let mut new_cursors: BTreeMap<String, Cursor> = existing;

    for (u, n, g) in &targets {
        let (mut cur, fresh_baseline) = match new_cursors.get(u).copied() {
            Some(c) if !reset => (c, false),
            _ => {
                let (t, id) = env.ctx.latest_cursor(u)?;
                initialized.push(n.clone());
                (
                    Cursor {
                        last_time: t,
                        last_local_id: id,
                    },
                    true,
                )
            }
        };
        if !fresh_baseline || reset {
            let msgs = env.ctx.messages(u, *g, Some(cur.last_time), None)?;
            for m in &msgs {
                if (m.create_time, m.local_id) <= (cur.last_time, cur.last_local_id) {
                    continue;
                }
                all.push(env.ctx.to_record(u, n, *g, &env.contacts, m));
                cur = Cursor {
                    last_time: m.create_time,
                    last_local_id: m.local_id,
                };
            }
        }
        new_cursors.insert(u.clone(), cur);
    }

    state.accounts.insert(account_id, new_cursors);
    save_agent_state(&state)?;
    all.sort_by(|a, b| (a.time, &a.chat_id, a.local_id).cmp(&(b.time, &b.chat_id, b.local_id)));

    Ok(json!({
        "count": all.len(),
        "initialized": initialized,
        "messages": all,
    }))
}

// ---------------------------------------------------------------------------
// 工具 4：search_messages
// ---------------------------------------------------------------------------

fn tool_search_messages(cli: &Cli, args: &Value) -> Result<Value> {
    let env = open_env(cli)?;
    let targets = resolve_targets(&env, args)?;
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("缺参数 query（要搜的关键字）"))?;
    let q = query.to_lowercase();
    let sender = args
        .get("sender")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let since = opt_time(args, "since")?;
    let until = opt_time(args, "until")?;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(50)
        .clamp(1, 500);

    let mut hits: Vec<MessageRecord> = Vec::new();
    for (u, n, g) in &targets {
        for m in env.ctx.messages(u, *g, since, until)? {
            let rec = env.ctx.to_record(u, n, *g, &env.contacts, &m);
            if !rec.text.to_lowercase().contains(&q) {
                continue;
            }
            if let Some(s) = &sender {
                if !rec.sender_name.to_lowercase().contains(s)
                    && !rec.sender_id.to_lowercase().contains(s)
                {
                    continue;
                }
            }
            hits.push(rec);
        }
    }
    // 新→旧
    hits.sort_by(|a, b| (b.time, b.local_id).cmp(&(a.time, a.local_id)));
    let total = hits.len();
    hits.truncate(limit);
    Ok(json!({
        "total_matches": total,
        "returned": hits.len(),
        "matches": hits,
    }))
}

// ---------------------------------------------------------------------------
// MCP 协议处理
// ---------------------------------------------------------------------------

fn tool_defs() -> Value {
    let chats_schema = json!({
        "description": "会话名 / 备注 / 昵称 / 用户名；字符串（多个用英文逗号分隔）或字符串数组",
        "anyOf": [
            {"type": "string"},
            {"type": "array", "items": {"type": "string"}}
        ]
    });
    json!([
        {
            "name": "list_sessions",
            "description": "列出微信会话（群 + 单聊），按最近消息时间倒序。用来找要读的会话名字。只读。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "按会话名或用户名包含的关键词过滤（可选）"},
                    "group_only": {"type": "boolean", "description": "true 只看群聊（可选）"},
                    "limit": {"type": "integer", "description": "最多返回多少条，默认 50，最大 500", "default": 50}
                }
            }
        },
        {
            "name": "read_messages",
            "description": "按会话 + 时间范围读历史消息，返回统一格式的消息记录（id/chat/sender/time/type/text）。只读。",
            "inputSchema": {
                "type": "object",
                "required": ["chats"],
                "properties": {
                    "chats": chats_schema,
                    "since": {"type": "string", "description": "起始时间（含）：2026-12-25 或 2026-12-25 12:00:00 或 Unix 秒；不填=不限"},
                    "until": {"type": "string", "description": "截止时间（不含）：同上格式；不填=到现在"},
                    "limit": {"type": "integer", "description": "最多返回最近多少条，默认 200，最大 5000", "default": 200}
                }
            }
        },
        {
            "name": "get_new_messages",
            "description": "取指定会话自上次调用以来的新消息（增量，游标自动存本机）。首次对某会话调用只建基线（当前最新之后才开始算新消息），返回 initialized 列表。只读。",
            "inputSchema": {
                "type": "object",
                "required": ["chats"],
                "properties": {
                    "chats": chats_schema,
                    "reset": {"type": "boolean", "description": "true 时把指定会话游标重置为当前最新（丢弃未读差异）", "default": false}
                }
            }
        },
        {
            "name": "search_messages",
            "description": "在指定会话里按关键字（不区分大小写）搜消息，可按发送者过滤，结果从新到旧。只读。",
            "inputSchema": {
                "type": "object",
                "required": ["chats", "query"],
                "properties": {
                    "chats": chats_schema,
                    "query": {"type": "string", "description": "关键字（在消息正文里做包含匹配，不区分大小写）"},
                    "sender": {"type": "string", "description": "发送者名字或 id 包含的关键词（可选）"},
                    "since": {"type": "string", "description": "起始时间（含）；可选"},
                    "until": {"type": "string", "description": "截止时间（不含）；可选"},
                    "limit": {"type": "integer", "description": "最多返回多少条（新→旧），默认 50，最大 500", "default": 50}
                }
            }
        }
    ])
}

fn initialize_result(params: &Value) -> Value {
    let client_ver = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let supported = ["2025-06-18", "2025-03-26", "2024-11-05"];
    let version = if supported.contains(&client_ver) {
        client_ver
    } else {
        "2024-11-05"
    };
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "wxread", "version": env!("CARGO_PKG_VERSION")},
        "instructions": "微信 4.x 本地消息采集（只读，不发消息不改微信）。常用流程：① list_sessions 找会话名（可带 query 过滤）；② read_messages 按会话+时间范围读历史；③ 持续拿新消息用 get_new_messages——首次对某会话调用只建基线（末尾 initialized 会列出来），之后每次调用返回新增；④ search_messages 在指定会话里按关键字搜。会话参数写群名/备注/昵称/用户名都行；时间写 2026-12-25 或 2026-12-25 12:00:00 或 Unix 秒。"
    })
}

fn send(v: &Value) -> Result<()> {
    let line = serde_json::to_string(v)?;
    let mut out = std::io::stdout().lock();
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn handle_tool_call(cli: &Cli, id: Value, params: &Value) -> Result<()> {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let result = match name {
        "list_sessions" => tool_list_sessions(cli, &args),
        "read_messages" => tool_read_messages(cli, &args),
        "get_new_messages" => tool_get_new_messages(cli, &args),
        "search_messages" => tool_search_messages(cli, &args),
        other => Err(anyhow!("未知工具: {other}")),
    };
    let result_value = match result {
        Ok(v) => json!({
            "content": [{"type": "text", "text": v.to_string()}],
            "structuredContent": v,
            "isError": false
        }),
        Err(e) => json!({
            "content": [{"type": "text", "text": format!("错误: {e:#}")}],
            "isError": true
        }),
    };
    send(&json!({"jsonrpc": "2.0", "id": id, "result": result_value}))
}

pub fn serve(cli: &Cli) -> Result<()> {
    eprintln!(
        "[wxread mcp] 启动（账号: {}；stdio 每行一条 JSON-RPC）",
        cli.account.as_deref().unwrap_or("默认")
    );
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line?;
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[wxread mcp] 忽略无法解析的行: {e}");
                continue;
            }
        };
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "initialize" => {
                if let Some(id) = id {
                    send(&json!({"jsonrpc": "2.0", "id": id, "result": initialize_result(&params)}))?;
                }
            }
            "notifications/initialized" | "notifications/cancelled" => {}
            "ping" => {
                if let Some(id) = id {
                    send(&json!({"jsonrpc": "2.0", "id": id, "result": {}}))?;
                }
            }
            "tools/list" => {
                if let Some(id) = id {
                    send(&json!({"jsonrpc": "2.0", "id": id, "result": {"tools": tool_defs()}}))?;
                }
            }
            "tools/call" => {
                let Some(id) = id else { continue };
                handle_tool_call(cli, id, &params)?;
            }
            other => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32601, "message": format!("方法未实现: {other}")}
                    }))?;
                }
            }
        }
    }
    Ok(())
}
