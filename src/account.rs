use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::cli::Cli;
use crate::crypto::{HEADER, PAGE_SIZE};

/// 数据目录：--data-dir > 环境变量 WXREAD_DATA_DIR > %USERPROFILE%\Documents\xwechat_files
pub fn data_dir(cli: &Cli) -> PathBuf {
    if let Some(d) = &cli.data_dir {
        return d.clone();
    }
    if let Ok(v) = std::env::var("WXREAD_DATA_DIR") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    let home = std::env::var("USERPROFILE").unwrap_or_default();
    Path::new(&home).join("Documents").join("xwechat_files")
}

/// 工具自己的数据目录（密钥缓存等）：%APPDATA%\wxread
pub fn app_dir() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    base.join("wxread")
}

#[derive(Debug, Clone)]
pub struct Account {
    pub id: String,
    pub dir: PathBuf,
    pub db_files: usize,
    pub db_bytes: u64,
}

impl Account {
    pub fn db_storage(&self) -> PathBuf {
        self.dir.join("db_storage")
    }
}

/// 数据目录下的单个 .db 文件。
#[derive(Debug, Clone)]
pub struct DbFile {
    /// 相对 db_storage 的路径，`/` 分隔（如 `message/message_0.db`）
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub size: u64,
    /// 文件头已是明文 SQLite（未加密）
    pub is_plaintext: bool,
    /// 文件前 16 字节（加密库的 salt）
    pub salt: [u8; 16],
}

/// 扫描数据目录：只认「下面有 db_storage 目录」的子目录。
pub fn scan_accounts(root: &Path) -> Vec<Account> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return out;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let db_storage = p.join("db_storage");
        if !db_storage.is_dir() {
            continue;
        }
        let (db_files, db_bytes) = count_dbs(&db_storage);
        out.push(Account {
            id: ent.file_name().to_string_lossy().into_owned(),
            dir: p,
            db_files,
            db_bytes,
        });
    }
    out.sort_by(|a, b| b.db_bytes.cmp(&a.db_bytes));
    out
}

/// 递归统计 .db 文件数量与字节数（不读内容）。
fn count_dbs(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for ent in rd.flatten() {
            let Ok(meta) = ent.metadata() else { continue };
            if meta.is_dir() {
                stack.push(ent.path());
            } else if ent
                .path()
                .extension()
                .map(|e| e.eq_ignore_ascii_case("db"))
                .unwrap_or(false)
            {
                files += 1;
                bytes += meta.len();
            }
        }
    }
    (files, bytes)
}

/// 详细扫描某账号下的 .db 文件（相对路径、大小、是否明文、salt）。
pub fn scan_db_files(acc: &Account) -> Vec<DbFile> {
    let storage = acc.db_storage();
    let mut out = Vec::new();
    let mut stack = vec![storage.clone()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = ent.metadata() else { continue };
            if meta.is_dir() {
                stack.push(p);
                continue;
            }
            if p.extension().map(|e| !e.eq_ignore_ascii_case("db")).unwrap_or(true) {
                continue;
            }
            let Ok(rel) = p.strip_prefix(&storage) else { continue };
            let rel_path = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let mut head = [0u8; 16];
            let is_plaintext = fs::File::open(&p)
                .and_then(|mut f| f.read_exact(&mut head).map(|_| ()))
                .map(|_| &head == HEADER)
                .unwrap_or(false);
            out.push(DbFile {
                rel_path,
                abs_path: p,
                size: meta.len(),
                is_plaintext,
                salt: head,
            });
        }
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    out
}

/// 读某 db 文件的第 1 页（4096 字节）。
pub fn read_page1(path: &Path) -> Option<[u8; PAGE_SIZE]> {
    let mut f = fs::File::open(path).ok()?;
    let mut buf = [0u8; PAGE_SIZE];
    f.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// 取一个账号：--account 指定；否则仅当只有一个账号时用它，多个时报错。
pub fn resolve_account(cli: &Cli) -> Result<Account> {
    let root = data_dir(cli);
    let accounts = scan_accounts(&root);
    if let Some(id) = &cli.account {
        return accounts
            .into_iter()
            .find(|a| &a.id == id)
            .ok_or_else(|| anyhow::anyhow!("找不到账号 {id}（数据目录 {}）", root.display()));
    }
    match accounts.len() {
        0 => bail!("没有找到账号目录: {}", root.display()),
        1 => Ok(accounts.into_iter().next().unwrap()),
        _ => bail!(
            "本机有 {} 个账号，请用 --account 指定: {}",
            accounts.len(),
            accounts
                .iter()
                .map(|a| a.id.as_str())
                .collect::<Vec<_>>()
                .join(" / ")
        ),
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

pub fn cmd_accounts(cli: &Cli) -> Result<()> {
    let root = data_dir(cli);
    println!("数据目录: {}", root.display());
    if !root.is_dir() {
        println!("目录不存在");
        return Ok(());
    }
    let accounts = scan_accounts(&root);
    if accounts.is_empty() {
        println!("没有找到账号目录（需包含 db_storage）");
        return Ok(());
    }
    println!("找到 {} 个账号:", accounts.len());
    for (i, a) in accounts.iter().enumerate() {
        println!(
            "  {:>2}. {:<28} {:>3} 个库  {:>8}",
            i + 1,
            a.id,
            a.db_files,
            human_bytes(a.db_bytes)
        );
    }
    Ok(())
}
