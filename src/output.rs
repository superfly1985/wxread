//! 统一输出（里程碑 M2）：一条消息一行 JSONL。
//!
//! 字段见《设计需求文档.md》第 9 节。

use std::fs;
use std::io::{BufWriter, Write};
use std::path::Path;

use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct MessageRecord {
    /// 全局唯一去重 id：有 server_id 用 `chat:server_id`，否则 `chat:local_id`
    pub id: String,
    pub local_id: i64,
    pub chat_id: String,
    pub chat_name: String,
    pub is_group: bool,
    pub sender_id: String,
    pub sender_name: String,
    pub time: i64,
    pub time_text: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

pub fn time_text(ts: i64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_opt(ts, 0).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => ts.to_string(),
    }
}

pub fn write_jsonl(path: &Path, records: &[MessageRecord]) -> Result<()> {
    if let Some(p) = path.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p)?;
        }
    }
    let mut w = BufWriter::new(fs::File::create(path)?);
    for r in records {
        serde_json::to_writer(&mut w, r)?;
        w.write_all(b"\n")?;
    }
    w.flush()?;
    Ok(())
}

/// 追加写 JSONL（watch 用）；文件不存在则创建。
pub fn append_jsonl(path: &Path, records: &[MessageRecord]) -> Result<()> {
    if let Some(p) = path.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p)?;
        }
    }
    let mut w = BufWriter::new(
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?,
    );
    for r in records {
        serde_json::to_writer(&mut w, r)?;
        w.write_all(b"\n")?;
    }
    w.flush()?;
    Ok(())
}
