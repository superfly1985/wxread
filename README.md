# wxread

微信 4.x 本地消息采集层（只读）。把本机微信里指定群、指定人的消息读成一条条结构化记录（JSONL），也可以常驻监听新消息，或者通过 MCP 服务让 AI 助手直接读。

- **只读**：不发送消息、不注入微信进程、不改微信目录；只读本机文件和微信进程内存。
- **历史导出**：`export` 按会话 + 时间范围输出 JSONL。
- **增量监听**：`watch` 常驻轮询，新消息秒级到达（实测从微信写盘到输出 0.8–1.5 秒）；断点续跑、不重复不漏。
- **给 AI 用的 MCP**：`mcp` 起一个 MCP stdio 服务，提供 `list_sessions` / `read_messages` / `get_new_messages` / `search_messages` 四个工具。
- **单一可执行文件**：Rust 编写，`wxread.exe` 无运行时依赖，不需要安装。

## 下载

从 GitHub Releases 下载：<https://github.com/superfly1985/wxread/releases/latest>

发布页（产品介绍）：<https://meta-qa.cn/product/wxread.html>

Windows 10/11 x64，微信 4.x 桌面版（实测 4.2.2.13）。

## 快速开始

```powershell
# 1. 看本机有哪些微信账号（数据目录默认 %USERPROFILE%\Documents\xwechat_files）
wxread accounts

# 2. 体检：账号 / 微信进程与版本 / 密钥是否就绪
wxread doctor --account <账号目录名>

# 3. 第一次用：从运行中的微信进程取密钥（只读扫描内存，约 1-2 分钟；微信要开着）
wxread key sync --account <账号目录名>

# 4. 看会话列表（群 / 单聊，按最近消息倒序）
wxread sessions --account <账号目录名>

# 5. 导出最近几天的消息到 JSONL
wxread export --account <账号目录名> --chats "群A,联系人B" --since 2026-12-25 --out out.jsonl

# 6. 常驻监听新消息（追加写 live.jsonl，同时打印到屏幕）
wxread watch --account <账号目录名> --chats "群A,联系人B" --out live.jsonl

# 7. MCP 服务（给 AI 助手 / agent 用）
wxread --account <账号目录名> mcp
```

`--chats` 写群名 / 备注 / 昵称 / 用户名都行；重名会列候选让你写完整用户名。

## 输出格式（JSONL，一行一条消息）

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | string | 全局唯一 id：`会话:server_id`（没有 server_id 时 `会话:local_id:create_time`） |
| `local_id` | int | 会话内序号 |
| `chat_id` | string | 会话标识（群 / 联系人 id） |
| `chat_name` | string | 会话显示名 |
| `is_group` | bool | 是否群聊 |
| `sender_id` | string | 发送者 id |
| `sender_name` | string | 发送者显示名 |
| `time` | int | Unix 秒 |
| `time_text` | string | 本地时间 `YYYY-MM-DD HH:MM:SS` |
| `type` | string | `text` `image` `voice` `video` `emoji` `location` `card` `call` `file` `quote` `link` `miniprogram` `transfer` `forward` `poke` `app` `system` `other` |
| `text` | string | 正文；非文本给摘要（`[图片]`、文件/链接/引用取标题、系统消息→提示语） |

命令行全局参数：`--account <账号目录名>`（多账号时必填）、`--data-dir <路径>`。

完整命令清单、参数说明和 MCP 工具用法见 [说明.txt](说明.txt)；设计规格与验收结果见 [设计需求文档.md](设计需求文档.md)。

## 接入 AI 助手（MCP）

`wxread --account <账号目录名> mcp` 启动一个 MCP stdio 服务。以 ZCode 为例，在 MCP 配置里加一段：

```json
{
  "mcpServers": {
    "wxread": {
      "type": "stdio",
      "command": "C:\\path\\to\\wxread.exe",
      "args": ["--account", "<账号目录名>", "mcp"],
      "timeoutMs": 60000
    }
  }
}
```

提供的工具（全部只读）：

| 工具 | 说明 |
|---|---|
| `list_sessions` | 会话列表（可按关键词过滤），用来找会话名 |
| `read_messages` | 按会话 + 时间范围读历史消息 |
| `get_new_messages` | 增量：首次调用建基线，之后每次返回新消息（游标存本机） |
| `search_messages` | 在指定会话里按关键字搜索 |

## 从源码构建

```powershell
cargo build --release    # 产物：target\release\wxread.exe
cargo test
```

需要 Rust 1.88+（edition 2021，Windows MSVC 工具链）。依赖见 `Cargo.toml`，没有第三方服务端。

## 原理（简述）

1. **取密钥**：只读扫描运行中的 `Weixin.exe` 进程内存，找到 WCDB 的加密配置（主密钥），用数据库第 1 页的 HMAC-SHA512 校验候选密钥。不注入、不修改进程。
2. **解密**：微信 4.x 用 SQLCipher 4（4096 字节页、AES-256-CBC、页尾 HMAC-SHA512）。解密后的明文只写进工具自己的缓存目录 `%APPDATA%\wxread\`，绝不写回微信目录。
3. **WAL 合并**：微信新消息先写到 `message_*.db-wal`，主库要过一阵才落盘。工具按 SQLite WAL 帧的校验链把已提交事务合并进来，所以能秒级看到新消息。
4. **读表**：消息按会话分表 `Msg_<md5(用户名)>`，分散在 `message_0..8` 分片里，跨分片合并去重；正文可能是 zstd 压缩；发送者 id 通过每个分片的 `Name2Id` 映射回 wxid。
5. **版本保护**：启动时检测微信版本（实测 4.2.2.13）并校验会话 / 联系人 / 消息表结构，微信升级不匹配时明确报错，不输出错误数据。

## 边界与风险

- 仅限读取**本人已登录账号**在本机已同步的聊天记录；手机上更早的记录需先在微信里「聊天记录迁移 → 迁移到电脑」。
- 只能在本机运行：密钥在运行中的微信进程内存里，微信必须登录并处于运行状态。
- 读取进程内存属于安全软件敏感动作，可能被杀软拦截或误报；工具本身只读、不注入、不发任何消息。
- 微信升级小版本可能改密钥布局或表结构，届时需要更新工具（会明确报错，不会悄悄读错）。
- 参考了开源项目 [liusheng22/wxkit](https://github.com/liusheng22/wxkit)（MIT）与 [fanyuantaier/wechatauto-replica](https://github.com/fanyuantaier/wechatauto-replica)（Apache-2.0）的思路；WAL 回放部分移植自 wxkit（MIT）。

## 许可

[MIT](LICENSE)
