use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "wxread", version, about = "微信 4.x 本地消息采集层（只读）")]
pub struct Cli {
    /// 指定账号目录名（数据目录下的账号文件夹名；只有一个账号时可不填）
    #[arg(long, global = true)]
    pub account: Option<String>,

    /// 微信数据目录（默认 %USERPROFILE%\Documents\xwechat_files）
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// 列出本机微信账号与数据目录
    Accounts,
    /// 列出会话（群 / 单聊）
    Sessions {
        #[arg(long)]
        json: bool,
    },
    /// 密钥状态 / 从运行中的微信进程取密钥
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// 数据库：列表 / 解密看表结构
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    /// 导出指定会话的历史消息到 JSONL
    Export {
        /// 逗号分隔的群名 / 人名 / 会话 id
        #[arg(long)]
        chats: String,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// 常驻监听指定会话的新消息，追加到输出文件
    Watch {
        #[arg(long)]
        chats: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
    },
    /// 环境体检
    Doctor,
    /// 启动 MCP stdio 服务（给 AI agent 当工具用）
    Mcp,
}

#[derive(Debug, Subcommand)]
pub enum KeyCmd {
    /// 查看密钥缓存状态
    Status,
    /// 从运行中的微信进程取密钥
    Sync {
        #[arg(long, default_value_t = 180)]
        timeout_secs: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum DbCmd {
    /// 列出账号下的数据库文件及密钥状态
    List,
    /// 解密指定数据库到缓存并列出表名（如 contact/contact.db）
    Schema { db: String },
}
