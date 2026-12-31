use crate::account::{data_dir, human_bytes, scan_accounts, scan_db_files};
use crate::cli::Cli;
use crate::key::{self, KeyStatus, KeyStore};

pub fn cmd_doctor(cli: &Cli) -> anyhow::Result<()> {
    let root = data_dir(cli);
    println!("[1] 数据目录: {}", root.display());
    if root.is_dir() {
        println!("    存在 ✓");
    } else {
        println!("    不存在 ✗（微信 4.x 未安装或路径不对，可用 --data-dir 指定）");
        return Ok(());
    }

    let accounts = scan_accounts(&root);
    println!("[2] 账号: {} 个", accounts.len());
    for a in &accounts {
        println!(
            "    - {}（{} 个库，{}）",
            a.id,
            a.db_files,
            human_bytes(a.db_bytes)
        );
    }

    let pids = key::find_weixin_pids();
    if pids.is_empty() {
        println!("[3] 微信进程: 未运行（取密钥需要微信处于登录状态）");
    } else {
        println!(
            "[3] 微信进程: 运行中（{} 个 Weixin 进程，PID: {}）",
            pids.len(),
            pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
        );
    }
    match crate::version::weixin_version() {
        Some(v) => println!(
            "    微信版本: {v}（{}；本工具实测 {}）",
            crate::version::compat(&v).label(),
            crate::version::TESTED_VERSION
        ),
        None => println!("    微信版本: 未检测到（找不到 Weixin.exe 版本信息）"),
    }

    println!("[4] 密钥:");
    for a in &accounts {
        let store = KeyStore::load(&a.id);
        let dbs = scan_db_files(a);
        let valid = dbs
            .iter()
            .filter(|d| key::db_status(&store, d) == KeyStatus::Valid)
            .count();
        let total = dbs.iter().filter(|d| !d.is_plaintext).count();
        println!("    - {}: {}/{} 个加密库有有效密钥{}", a.id, valid, total, if valid == 0 { "（运行 wxread key sync 采集）" } else { "" });
    }

    println!("[5] 会话与消息:");
    match crate::read::Ctx::open(cli) {
        Ok(ctx) => {
            match ctx.verify_schema() {
                Ok(()) => println!("    - 数据结构校验通过（与实测版本结构一致）"),
                Err(e) => println!("    - 数据结构校验失败: {e:#}"),
            }
            match ctx.sessions() {
                Ok(s) => println!("    - 会话 {} 个；sessions / export / watch 可用", s.len()),
                Err(e) => println!("    - 会话读取失败: {e:#}"),
            }
        }
        Err(e) => println!("    - 未检查（{}）", format!("{e:#}").lines().next().unwrap_or("")),
    }
    Ok(())
}
