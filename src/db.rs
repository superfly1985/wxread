//! 数据库读取（里程碑 M1 先做「解密 + 看表结构」）。

use std::fs;

use anyhow::{bail, Context, Result};

use crate::account::{app_dir, human_bytes, resolve_account, scan_db_files};
use crate::cli::{Cli, DbCmd};
use crate::crypto::decrypt_db;
use crate::key::{db_status, KeyStatus, KeyStore};

pub fn cmd_db(cli: &Cli, cmd: &DbCmd) -> Result<()> {
    match cmd {
        DbCmd::List => cmd_list(cli),
        DbCmd::Schema { db } => cmd_schema(cli, db),
    }
}

fn cmd_list(cli: &Cli) -> Result<()> {
    let acc = resolve_account(cli)?;
    let store = KeyStore::load(&acc.id);
    let dbs = scan_db_files(&acc);
    println!("账号 {}（{} 个 .db）", acc.id, dbs.len());
    for db in &dbs {
        let mark = match db_status(&store, db) {
            KeyStatus::Valid => "可解密",
            KeyStatus::Stale => "密钥过期",
            KeyStatus::Missing => "缺密钥",
            KeyStatus::Plaintext => "明文",
        };
        println!(
            "  {:<44} {:>8}  {}",
            db.rel_path,
            human_bytes(db.size),
            mark
        );
    }
    Ok(())
}

fn cmd_schema(cli: &Cli, rel: &str) -> Result<()> {
    let acc = resolve_account(cli)?;
    let store = KeyStore::load(&acc.id);
    let db = scan_db_files(&acc)
        .into_iter()
        .find(|d| d.rel_path == rel)
        .with_context(|| format!("找不到数据库 {rel}"))?;
    if db.is_plaintext {
        bail!("{rel} 是明文库，无需解密");
    }
    let key = store
        .valid_key(&db)
        .with_context(|| format!("{rel} 没有可用密钥（先运行 wxread key sync）"))?;

    let raw = fs::read(&db.abs_path)?;
    let plain = decrypt_db(&raw, &key)?;

    let cache = app_dir().join("cache").join(&acc.id).join(rel);
    if let Some(p) = cache.parent() {
        fs::create_dir_all(p)?;
    }
    fs::write(&cache, &plain)?;
    println!("已解密 {rel} → {}", cache.display());

    let conn = rusqlite::Connection::open(&cache)?;
    let mut stmt =
        conn.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")?;
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(|r| r.ok())
        .collect();
    println!("表（{} 个）:", tables.len());
    for t in &tables {
        println!("  {t}");
    }
    Ok(())
}
