//! 增量监听（里程碑 M3 实现）。
//! 轮询指定会话的数据库变化（WAL 合并后的明文副本），
//! 用持久化游标去重，新消息追加写入输出文件。

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::cli::Cli;
use crate::output::{self, MessageRecord};
use crate::read::{resolve_chats, Ctx};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
struct Cursor {
    last_time: i64,
    last_local_id: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct WatchState {
    version: u32,
    account: String,
    /// key = 会话 username
    chats: BTreeMap<String, Cursor>,
}

fn state_path_of(out: &Path) -> PathBuf {
    let mut s = out.as_os_str().to_os_string();
    s.push(".state.json");
    PathBuf::from(s)
}

fn save_state(path: &Path, state: &WatchState) -> Result<()> {
    if let Some(p) = path.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p)?;
        }
    }
    let tmp = {
        let mut s = path.as_os_str().to_os_string();
        s.push(".tmp");
        PathBuf::from(s)
    };
    fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn preview(text: &str, max_chars: usize) -> String {
    let one: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let one = one.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > max_chars {
        let mut s: String = one.chars().take(max_chars).collect();
        s.push('…');
        s
    } else {
        one
    }
}

pub fn cmd_watch(cli: &Cli, chats: &str, out: &Path, interval_ms: u64) -> Result<()> {
    let ctx = Ctx::open(cli)?;
    ctx.verify_schema()?;
    let contacts = ctx.load_contacts().unwrap_or_default();
    let sessions = ctx.sessions()?;
    let targets = resolve_chats(chats, &sessions, &contacts)?;
    if targets.is_empty() {
        bail!("没有指定要监听的会话（--chats）");
    }
    let interval = Duration::from_millis(interval_ms.clamp(100, 60_000));

    let state_path = state_path_of(out);
    let mut state = match fs::read(&state_path) {
        Ok(bytes) => serde_json::from_slice::<WatchState>(&bytes)
            .with_context(|| format!("游标文件格式不对：{}", state_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => WatchState {
            version: 1,
            account: ctx.account.id.clone(),
            chats: BTreeMap::new(),
        },
        Err(e) => {
            return Err(e).with_context(|| format!("读游标文件失败：{}", state_path.display()))
        }
    };
    if state.account != ctx.account.id {
        bail!(
            "游标文件属于账号 {}，与当前账号 {} 不一致（换一个 --out，或删掉游标文件重来）",
            state.account,
            ctx.account.id
        );
    }

    // 首次看到的会话：从它当前最新一条消息之后开始
    let mut initialized = false;
    for (username, name, _) in &targets {
        if !state.chats.contains_key(username) {
            let (t, id) = ctx.latest_cursor(username)?;
            state.chats.insert(
                username.clone(),
                Cursor {
                    last_time: t,
                    last_local_id: id,
                },
            );
            initialized = true;
            if t > 0 {
                println!(
                    "首次监听「{}」：只收这之后的新消息（当前最新：{} 之后）",
                    name,
                    output::time_text(t)
                );
            } else {
                println!("首次监听「{}」：当前没有消息", name);
            }
        }
    }
    if initialized {
        save_state(&state_path, &state)?;
    }

    println!(
        "账号 {} · 正在监听 {} 个会话 · 每 {} ms 轮询",
        ctx.account.id,
        targets.len(),
        interval.as_millis()
    );
    for (u, n, g) in &targets {
        println!("  [{}] {}（{}）", if *g { "群" } else { "人" }, n, u);
    }
    println!("输出: {}", out.display());
    println!("游标: {}", state_path.display());
    println!("按 Ctrl+C 退出");

    loop {
        let mut pending: Vec<(String, Cursor)> = Vec::new();
        let mut batch: Vec<MessageRecord> = Vec::new();

        for (username, name, is_group) in &targets {
            let cur = state.chats.get(username).copied().unwrap_or_default();
            let msgs = match ctx.messages(username, *is_group, Some(cur.last_time), None) {
                Ok(m) => m,
                Err(e) => {
                    let now = output::time_text(chrono::Local::now().timestamp());
                    eprintln!("[{now}] 「{name}」读取失败，下一轮重试: {e:#}");
                    continue;
                }
            };
            let mut last = cur;
            for m in &msgs {
                if (m.create_time, m.local_id) <= (cur.last_time, cur.last_local_id) {
                    continue;
                }
                batch.push(ctx.to_record(username, name, *is_group, &contacts, m));
                last = Cursor {
                    last_time: m.create_time,
                    last_local_id: m.local_id,
                };
            }
            if last != cur {
                pending.push((username.clone(), last));
            }
        }

        if !pending.is_empty() {
            batch.sort_by(|a, b| {
                (a.time, &a.chat_id, a.local_id).cmp(&(b.time, &b.chat_id, b.local_id))
            });
            match output::append_jsonl(out, &batch) {
                Ok(()) => {
                    for (u, c) in &pending {
                        state.chats.insert(u.clone(), *c);
                    }
                    if let Err(e) = save_state(&state_path, &state) {
                        eprintln!("保存游标失败（内存里已前进；下次写成功会补齐）: {e:#}");
                    }
                    for r in &batch {
                        println!(
                            "[{}] {} / {}: {}",
                            r.time_text,
                            r.chat_name,
                            r.sender_name,
                            preview(&r.text, 100)
                        );
                    }
                    let _ = std::io::stdout().flush();
                }
                Err(e) => eprintln!("写输出文件失败，下一轮重试: {e:#}"),
            }
        }

        thread::sleep(interval);
    }
}
