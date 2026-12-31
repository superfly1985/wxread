# Changelog

## v0.1.0 — 2026-12-31

首个公开版本。

### 功能

- `accounts` / `doctor`：账号发现、环境体检（微信进程与版本、密钥、数据结构、会话数）
- `key status` / `key sync`：从运行中的微信进程只读取密钥（4.2.2.13 实测 29/30 个库），缓存到 `%APPDATA%\wxread`
- `db list` / `db schema`：数据库与表结构查看
- `sessions`：会话列表（群 / 单聊）
- `export`：按会话 + 时间范围导出 JSONL（支持群名/备注/昵称/用户名，跨 9 个消息分片合并去重，zstd 正文解压）
- `watch`：常驻增量监听，新消息追加写 JSONL + 终端打印；游标持久化、断点续跑、不重复不漏
- WAL 合并：合并 `-wal` 中已提交事务，新消息秒级可见
- `mcp`：MCP stdio 服务，4 个工具 —— `list_sessions` / `read_messages` / `get_new_messages` / `search_messages`
- 版本保护：检测微信版本 + 校验表结构（会话 / 联系人 / 消息 / Name2Id），不匹配明确报错

### 实测

- 微信 4.2.2.13 桌面版，Windows 11 x64
- 2 群 + 2 联系人近 7 天导出 7,285 条，与解密库独立 SQL 统计逐会话一致
- 24,284 条导出 0.28 秒（缓存就绪）
- `watch` 从微信写盘到输出 0.8–1.5 秒
