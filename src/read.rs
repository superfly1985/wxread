//! 数据读取（里程碑 M2）：会话列表、联系人、按会话读消息。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

use crate::account::{app_dir, resolve_account, scan_db_files, Account, DbFile};
use crate::cli::Cli;
use crate::crypto::decrypt_db_with_wal;
use crate::key::KeyStore;
use crate::output::{self, MessageRecord};

// ---------------------------------------------------------------------------
// 上下文：账号 + 密钥 + 解密缓存
// ---------------------------------------------------------------------------

pub struct Ctx {
    pub account: Account,
    pub store: KeyStore,
    files: Vec<DbFile>,
}

impl Ctx {
    pub fn open(cli: &Cli) -> Result<Self> {
        crate::version::check_before_read()?;
        let account = resolve_account(cli)?;
        let store = KeyStore::load(&account.id);
        let files = scan_db_files(&account);
        Ok(Self {
            account,
            store,
            files,
        })
    }

    pub fn cache_dir(&self) -> PathBuf {
        app_dir().join("cache").join(&self.account.id)
    }

    fn db_file(&self, rel: &str) -> Result<&DbFile> {
        self.files
            .iter()
            .find(|d| d.rel_path == rel)
            .with_context(|| format!("找不到数据库 {rel}"))
    }

    /// 某库的明文 SQLite 路径（必要时解密写入缓存；合并 `-wal` 里已提交的新事务）。
    pub fn plain(&self, rel: &str) -> Result<PathBuf> {
        let db = self.db_file(rel)?;
        if db.is_plaintext {
            return Ok(db.abs_path.clone());
        }
        let cache = self.cache_dir().join(rel);
        let wal_path = wal_path_of(&db.abs_path);
        let newest_src = {
            let sm = fs::metadata(&db.abs_path).and_then(|m| m.modified()).ok();
            let wm = fs::metadata(&wal_path).and_then(|m| m.modified()).ok();
            match (sm, wm) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            }
        };
        if let Ok(meta) = fs::metadata(&cache) {
            if is_plain_header(&cache) {
                let fresh = match (newest_src, meta.modified()) {
                    (Some(ns), Ok(cm)) => cm >= ns,
                    _ => false,
                };
                if fresh {
                    return Ok(cache);
                }
            }
        }
        let key = self
            .store
            .valid_key(db)
            .with_context(|| format!("{rel} 没有可用密钥（先运行 wxread key sync）"))?;
        let raw = fs::read(&db.abs_path)?;
        let wal = fs::read(&wal_path).ok();
        let (plain, _applied) = decrypt_db_with_wal(&raw, wal.as_deref(), &key)?;
        if let Some(p) = cache.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&cache, &plain)?;
        Ok(cache)
    }

    fn open_ro(path: &Path) -> Result<Connection> {
        Ok(Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?)
    }
}

/// `<库文件>-wal` 路径。
pub fn wal_path_of(db_path: &Path) -> PathBuf {
    let mut s = db_path.as_os_str().to_os_string();
    s.push("-wal");
    PathBuf::from(s)
}

fn is_plain_header(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 20];
    if f.read_exact(&mut buf).is_err() {
        return false;
    }
    &buf[..16] == b"SQLite format 3\0" && buf[18] == 1 && buf[19] == 1
}

// ---------------------------------------------------------------------------
// 数据结构校验（FR-9 版本保护）
// ---------------------------------------------------------------------------

const SESSION_COLS: &[&str] = &[
    "username",
    "unread_count",
    "summary",
    "sort_timestamp",
    "last_timestamp",
];
const CONTACT_COLS: &[&str] = &["username", "remark", "nick_name", "alias"];
const MSG_COLS: &[&str] = &[
    "local_id",
    "server_id",
    "local_type",
    "create_time",
    "real_sender_id",
    "message_content",
    "WCDB_CT_message_content",
];

fn table_columns(conn: &Connection, table: &str) -> Vec<String> {
    let sql = format!("PRAGMA table_info(\"{}\")", table.replace('"', "\"\""));
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

fn schema_err(what: &str, missing: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "数据结构校验失败：{what} 缺少 {missing}。微信可能已升级（本工具实测微信 {}），需更新工具后再用",
        crate::version::TESTED_VERSION
    )
}

fn check_cols(conn: &Connection, table: &str, cols: &[&str], what: &str) -> Result<()> {
    let have = table_columns(conn, table);
    if have.is_empty() {
        return Err(schema_err(what, &format!("整张表 {table}")));
    }
    for c in cols {
        if !have.iter().any(|x| x == c) {
            return Err(schema_err(what, &format!("列 {c}（表 {table}）")));
        }
    }
    Ok(())
}

fn verify_msg_table(conn: &Connection, table: &str, shard: &str) -> Result<()> {
    let have = table_columns(conn, table);
    if have.is_empty() {
        return Err(schema_err(&format!("消息库 {shard}"), &format!("表 {table}")));
    }
    for c in MSG_COLS {
        if !have.iter().any(|x| x == c) {
            return Err(schema_err(
                &format!("消息库 {shard}"),
                &format!("列 {c}（表 {table}）"),
            ));
        }
    }
    let n2i = table_columns(conn, "Name2Id");
    if n2i.is_empty() || !n2i.iter().any(|x| x == "user_name") {
        return Err(schema_err(
            &format!("消息库 {shard}"),
            "Name2Id 表（或 user_name 列）",
        ));
    }
    Ok(())
}

impl Ctx {
    /// 校验会话库 / 联系人库的表结构是否仍是实测过的样子（FR-9）。
    pub fn verify_schema(&self) -> Result<()> {
        for db in &self.files {
            if db.rel_path == "session/session.db" {
                let p = self.plain(&db.rel_path)?;
                let conn = Self::open_ro(&p)?;
                check_cols(&conn, "SessionTable", SESSION_COLS, "会话库 session/session.db")?;
            }
            if db.rel_path == "contact/contact.db" {
                let p = self.plain(&db.rel_path)?;
                let conn = Self::open_ro(&p)?;
                check_cols(&conn, "contact", CONTACT_COLS, "联系人库 contact/contact.db")?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 联系人
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ContactInfo {
    pub remark: String,
    pub nick_name: String,
    pub alias: String,
}

pub fn display_name(contacts: &HashMap<String, ContactInfo>, username: &str) -> String {
    if let Some(c) = contacts.get(username) {
        let r = c.remark.trim();
        if !r.is_empty() {
            return r.to_string();
        }
        let n = c.nick_name.trim();
        if !n.is_empty() {
            return n.to_string();
        }
        let a = c.alias.trim();
        if !a.is_empty() {
            return a.to_string();
        }
    }
    username.to_string()
}

impl Ctx {
    pub fn load_contacts(&self) -> Result<HashMap<String, ContactInfo>> {
        let path = self.plain("contact/contact.db")?;
        let conn = Self::open_ro(&path)?;
        let mut stmt = conn.prepare("SELECT username, remark, nick_name, alias FROM contact")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                ContactInfo {
                    remark: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    nick_name: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    alias: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                },
            ))
        })?;
        let mut map = HashMap::new();
        for row in rows.flatten() {
            map.insert(row.0, row.1);
        }
        Ok(map)
    }
}

// ---------------------------------------------------------------------------
// 会话列表
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SessionRow {
    pub username: String,
    pub name: String,
    pub is_group: bool,
    pub unread: i64,
    pub time: i64,
    pub time_text: String,
    pub summary: String,
}

impl Ctx {
    pub fn sessions(&self) -> Result<Vec<SessionRow>> {
        let contacts = self.load_contacts().unwrap_or_default();
        let path = self.plain("session/session.db")?;
        let conn = Self::open_ro(&path)?;
        let mut stmt = conn.prepare(
            "SELECT username, COALESCE(unread_count,0), COALESCE(summary,''), \
             COALESCE(sort_timestamp, last_timestamp, 0) FROM SessionTable ORDER BY 4 DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let out = rows
            .into_iter()
            .map(|(username, unread, summary, ts)| {
                let is_group = username.ends_with("@chatroom");
                SessionRow {
                    name: display_name(&contacts, &username),
                    username,
                    is_group,
                    unread,
                    time: ts,
                    time_text: output::time_text(ts),
                    summary,
                }
            })
            .collect();
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 消息
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RawMsg {
    pub local_id: i64,
    pub server_id: i64,
    pub local_type: i64,
    pub create_time: i64,
    pub sender: String,
    pub body: String,
}

fn is_shard(rel: &str) -> bool {
    let Some(rest) = rel.strip_prefix("message/message_") else {
        return false;
    };
    let Some(num) = rest.strip_suffix(".db") else {
        return false;
    };
    !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
}

fn decode_content(v: Value, ct: i64) -> String {
    match v {
        Value::Text(s) => s,
        Value::Blob(b) => {
            let looks_zstd = b.len() >= 4 && b[..4] == [0x28, 0xb5, 0x2f, 0xfd];
            if ct == 4 || looks_zstd {
                match zstd::decode_all(&b[..]) {
                    Ok(d) => String::from_utf8_lossy(&d).into_owned(),
                    Err(_) => String::from_utf8_lossy(&b).into_owned(),
                }
            } else {
                String::from_utf8_lossy(&b).into_owned()
            }
        }
        Value::Null => String::new(),
        Value::Integer(i) => i.to_string(),
        Value::Real(f) => f.to_string(),
    }
}

/// 群消息正文前带 `发送者:\n` 前缀，拆出来。
fn split_group_prefix(content: &str, sender_from_map: &str) -> (String, String) {
    if let Some(pos) = content.find('\n') {
        let head = &content[..pos];
        let after = &content[pos + 1..];
        let ok = !head.is_empty()
            && head.len() <= 64
            && !head.chars().any(|c| c.is_whitespace())
            && !head.contains('<')
            && !head.contains('>');
        if ok {
            let sender = if !sender_from_map.is_empty() {
                sender_from_map.to_string()
            } else {
                head.to_string()
            };
            return (sender, after.to_string());
        }
    }
    (sender_from_map.to_string(), content.to_string())
}

impl Ctx {
    pub fn messages(
        &self,
        username: &str,
        is_group: bool,
        since: Option<i64>,
        until: Option<i64>,
    ) -> Result<Vec<RawMsg>> {
        let table = format!("Msg_{:x}", md5::compute(username.as_bytes()));
        let mut out: Vec<RawMsg> = Vec::new();
        for db in &self.files {
            if !is_shard(&db.rel_path) {
                continue;
            }
            let path = self.plain(&db.rel_path)?;
            let conn = Self::open_ro(&path)?;
            let exists: i64 = conn
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [&table],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if exists == 0 {
                continue;
            }
            verify_msg_table(&conn, &table, &db.rel_path)?;
            let mut id_map: HashMap<i64, String> = HashMap::new();
            if let Ok(mut s) = conn.prepare("SELECT rowid, user_name FROM Name2Id") {
                if let Ok(iter) =
                    s.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                {
                    for (id, name) in iter.flatten() {
                        id_map.insert(id, name);
                    }
                }
            }
            let sql = format!(
                "SELECT local_id, server_id, local_type, create_time, real_sender_id, \
                 message_content, WCDB_CT_message_content FROM \"{table}\" \
                 WHERE create_time >= ?1 AND create_time < ?2 ORDER BY create_time, local_id"
            );
            let mut stmt = conn.prepare(&sql)?;
            let start = since.unwrap_or(0);
            let end = until.unwrap_or(i64::MAX);
            let rows = stmt.query_map(rusqlite::params![start, end], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Value>(5)?,
                    r.get::<_, i64>(6).unwrap_or(0),
                ))
            })?;
            for row in rows.flatten() {
                let (local_id, server_id, local_type, create_time, real_sender_id, content_val, ct) =
                    row;
                let raw_text = decode_content(content_val, ct);
                let sender_from_map = id_map.get(&real_sender_id).cloned().unwrap_or_default();
                let (sender, body) = if is_group {
                    split_group_prefix(&raw_text, &sender_from_map)
                } else {
                    (sender_from_map, raw_text)
                };
                out.push(RawMsg {
                    local_id,
                    server_id,
                    local_type,
                    create_time,
                    sender,
                    body,
                });
            }
        }
        out.sort_by(|a, b| (a.create_time, a.local_id).cmp(&(b.create_time, b.local_id)));
        out.dedup_by(|a, b| a.create_time == b.create_time && a.local_id == b.local_id && a.server_id == b.server_id);
        Ok(out)
    }

    /// 某会话当前最新一条消息的游标 (create_time, local_id)；没有消息返回 (0, 0)。
    pub fn latest_cursor(&self, username: &str) -> Result<(i64, i64)> {
        let table = format!("Msg_{:x}", md5::compute(username.as_bytes()));
        let mut best: (i64, i64) = (0, 0);
        for db in &self.files {
            if !is_shard(&db.rel_path) {
                continue;
            }
            let path = self.plain(&db.rel_path)?;
            let conn = Self::open_ro(&path)?;
            let exists: i64 = conn
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [&table],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if exists == 0 {
                continue;
            }
            let sql = format!(
                "SELECT create_time, local_id FROM \"{table}\" ORDER BY create_time DESC, local_id DESC LIMIT 1"
            );
            if let Ok(row) = conn.query_row(&sql, [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            }) {
                let cur = (row.0, row.1);
                if cur > best {
                    best = cur;
                }
            }
        }
        Ok(best)
    }
}

// ---------------------------------------------------------------------------
// 消息类型 / 摘要
// ---------------------------------------------------------------------------

pub fn kind_of(local_type: i64) -> &'static str {
    let base = local_type & 0xffff_ffff;
    let sub = local_type >> 32;
    match base {
        1 => "text",
        3 => "image",
        34 => "voice",
        43 => "video",
        47 => "emoji",
        48 => "location",
        42 => "card",
        50 => "call",
        10000 => "system",
        49 => match sub {
            6 => "file",
            57 => "quote",
            5 => "link",
            33 | 36 => "miniprogram",
            2000 => "transfer",
            19 => "forward",
            62 => "poke",
            _ => "app",
        },
        _ => "other",
    }
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let i = xml.find(&open)?;
    let rest = &xml[i + open.len()..];
    let j = rest.find(&close)?;
    Some(xml_unescape(rest[..j].trim()))
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    xml_unescape(out.trim()).to_string()
}

pub fn summary_text(kind: &str, raw: &str) -> String {
    match kind {
        "text" => raw.to_string(),
        "image" => "[图片]".into(),
        "voice" => "[语音]".into(),
        "video" => "[视频]".into(),
        "emoji" => "[表情]".into(),
        "location" => "[位置]".into(),
        "card" => "[名片]".into(),
        "system" => {
            let t = extract_tag(raw, "content").unwrap_or_else(|| strip_tags(raw));
            if t.trim().is_empty() {
                "[系统消息]".into()
            } else {
                t.trim().to_string()
            }
        }
        _ => {
            if let Some(t) = extract_tag(raw, "title").filter(|s| !s.trim().is_empty()) {
                t.trim().to_string()
            } else if let Some(t) = extract_tag(raw, "des").filter(|s| !s.trim().is_empty()) {
                t.trim().to_string()
            } else {
                format!("[{kind}]")
            }
        }
    }
}

impl Ctx {
    pub fn to_record(
        &self,
        chat_id: &str,
        chat_name: &str,
        is_group: bool,
        contacts: &HashMap<String, ContactInfo>,
        m: &RawMsg,
    ) -> MessageRecord {
        let kind = kind_of(m.local_type);
        let text = summary_text(kind, &m.body);
        let sender_id = m.sender.clone();
        let sender_name = if sender_id.is_empty() {
            String::new()
        } else {
            display_name(contacts, &sender_id)
        };
        let id = if m.server_id != 0 {
            format!("{chat_id}:{}", m.server_id)
        } else {
            format!("{chat_id}:{}:{}", m.local_id, m.create_time)
        };
        MessageRecord {
            id,
            local_id: m.local_id,
            chat_id: chat_id.to_string(),
            chat_name: chat_name.to_string(),
            is_group,
            sender_id,
            sender_name,
            time: m.create_time,
            time_text: output::time_text(m.create_time),
            kind: kind.to_string(),
            text,
        }
    }
}

// ---------------------------------------------------------------------------
// 命令行：sessions / export
// ---------------------------------------------------------------------------

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        format!("{}…", s.chars().take(n).collect::<String>())
    } else {
        s.to_string()
    }
}

pub fn cmd_sessions(cli: &Cli, json: bool) -> Result<()> {
    let ctx = Ctx::open(cli)?;
    ctx.verify_schema()?;
    let sessions = ctx.sessions()?;
    if json {
        for s in &sessions {
            println!("{}", serde_json::to_string(s)?);
        }
        return Ok(());
    }
    println!("账号 {}：{} 条会话", ctx.account.id, sessions.len());
    for (i, s) in sessions.iter().enumerate() {
        let kind = if s.is_group { "群" } else { "单聊" };
        let short_time = s
            .time_text
            .get(5..16)
            .map(|x| x.to_string())
            .unwrap_or_else(|| s.time_text.clone());
        println!(
            "{:>3}  {:>4}  {:<11}  {:<2}  {:<26}  {:<28}  {}",
            i + 1,
            s.unread,
            short_time,
            kind,
            truncate(&s.name, 16),
            truncate(&s.username, 26),
            truncate(&s.summary.replace('\n', " "), 40)
        );
    }
    Ok(())
}

pub fn parse_time(s: &str) -> Result<i64> {
    use chrono::{Local, NaiveDate, NaiveDateTime, TimeZone};
    let s = s.trim();
    if let Ok(v) = s.parse::<i64>() {
        return Ok(v);
    }
    for fmt in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Ok(Local
                .from_local_datetime(&ndt)
                .single()
                .context("无效时间")?
                .timestamp());
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        let ndt = d.and_hms_opt(0, 0, 0).unwrap();
        return Ok(Local
            .from_local_datetime(&ndt)
            .single()
            .context("无效时间")?
            .timestamp());
    }
    bail!("时间格式无法识别: {s}（支持 2026-12-01 / 2026-12-01 12:00:00 / 秒级时间戳）")
}

/// 把一个会话名（群名 / 备注 / 昵称 / alias / 用户名）解析成 (username, 显示名, 是否群)。
pub fn resolve_chat(
    token: &str,
    sessions: &[SessionRow],
    contacts: &HashMap<String, ContactInfo>,
) -> Result<(String, String, bool)> {
    let token = token.trim();
    let mut hits: Vec<&SessionRow> = Vec::new();
    for s in sessions {
        let mut names: Vec<&str> = vec![s.username.as_str(), s.name.as_str()];
        if let Some(c) = contacts.get(&s.username) {
            names.push(c.remark.as_str());
            names.push(c.nick_name.as_str());
            names.push(c.alias.as_str());
        }
        if names.iter().any(|n| !n.is_empty() && *n == token) {
            hits.push(s);
        }
    }
    hits.sort_by(|a, b| a.username.cmp(&b.username));
    hits.dedup_by(|a, b| a.username == b.username);
    match hits.len() {
        0 => bail!("找不到会话：{token}（用 wxread sessions 或 list_sessions 看名字）"),
        1 => {
            let s = hits[0];
            Ok((s.username.clone(), s.name.clone(), s.is_group))
        }
        _ => {
            let list: Vec<String> = hits
                .iter()
                .map(|s| format!("{}（{}）", s.name, s.username))
                .collect();
            bail!("「{token}」匹配到多个会话，请写完整用户名：\n  {}", list.join("\n  "));
        }
    }
}

pub fn resolve_chats(
    chats: &str,
    sessions: &[SessionRow],
    contacts: &HashMap<String, ContactInfo>,
) -> Result<Vec<(String, String, bool)>> {
    let mut out: Vec<(String, String, bool)> = Vec::new();
    for token in chats.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(resolve_chat(token, sessions, contacts)?);
    }
    let mut seen = HashSet::new();
    out.retain(|x| seen.insert(x.0.clone()));
    Ok(out)
}

pub fn cmd_export(
    cli: &Cli,
    chats: &str,
    since: Option<&str>,
    until: Option<&str>,
    out: &Path,
) -> Result<()> {
    let ctx = Ctx::open(cli)?;
    ctx.verify_schema()?;
    let contacts = ctx.load_contacts().unwrap_or_default();
    let sessions = ctx.sessions()?;
    let targets = resolve_chats(chats, &sessions, &contacts)?;
    let since_ts = since.map(parse_time).transpose()?;
    let until_ts = until.map(parse_time).transpose()?;
    if let (Some(a), Some(b)) = (since_ts, until_ts) {
        if a >= b {
            bail!("--since 必须早于 --until");
        }
    }

    let mut all: Vec<MessageRecord> = Vec::new();
    let mut per_chat: Vec<(String, usize)> = Vec::new();
    for (username, name, is_group) in &targets {
        let msgs = ctx.messages(username, *is_group, since_ts, until_ts)?;
        per_chat.push((name.clone(), msgs.len()));
        for m in &msgs {
            all.push(ctx.to_record(username, name, *is_group, &contacts, m));
        }
    }
    all.sort_by(|a, b| (a.time, &a.chat_id, a.local_id).cmp(&(b.time, &b.chat_id, b.local_id)));
    output::write_jsonl(out, &all)?;
    println!(
        "账号 {}：{} 条消息 → {}",
        ctx.account.id,
        all.len(),
        out.display()
    );
    for (name, n) in per_chat {
        println!("  {}：{} 条", name, n);
    }
    Ok(())
}
