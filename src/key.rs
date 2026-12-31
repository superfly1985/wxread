//! 密钥获取（里程碑 M1）。
//!
//! 微信 4.x 每个数据库一把 32 字节密钥，放在 Weixin.exe 进程内存的
//! `com.Tencent.WCDB.Config.Cipher` 配置对象里（`x'<64位hex密钥><32位hex盐>'`
//! 文本，用固定 32 字节掩码 XOR 混淆）。
//!
//! 流程（只读：不注入、不写微信目录）：
//! 1. 枚举 Weixin.exe 进程；
//! 2. 扫进程可读内存，找 `com.Tencent.WCDB.Config.Cipher` 字符串与引用它的对象；
//! 3. 从对象里取 XOR 混淆的 blob，解出 x'...' 候选密钥；
//! 4. 用数据库首页 HMAC-SHA512 校验候选密钥，通过即确认；
//! 5. 缓存到 `%APPDATA%\wxread\accounts\<账号>\keys.json`。
//!
//! 算法参考：liusheng22/wxkit（MIT）、fanyuantaier/wechatauto-replica（Apache-2.0）。

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::account::{self, data_dir, read_page1, scan_accounts, scan_db_files, Account, DbFile};
use crate::cli::Cli;
use crate::crypto::{verify_page, PAGE_SIZE};

pub const CONFIG_CIPHER_NAME: &[u8] = b"com.Tencent.WCDB.Config.Cipher";
pub const CONFIG_XOR_MASK: [u8; 32] = [
    0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48, 0x8b,
    0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48, 0x89, 0x44, 0x25, 0x40, 0x48, 0x58, 0x4c, 0x24,
];
const CONFIG_BLOB_MAX: usize = 1024;

// ---------------------------------------------------------------------------
// 进程枚举
// ---------------------------------------------------------------------------

/// 列出当前运行中的 Weixin.exe 进程号。
pub fn find_weixin_pids() -> Vec<u32> {
    win::find_pids("Weixin.exe")
}

mod win {
    use std::mem::size_of;

    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    pub fn find_pids(exe: &str) -> Vec<u32> {
        let mut pids = Vec::new();
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return pids;
            };
            let mut pe = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut pe).is_ok() {
                loop {
                    let raw = String::from_utf16_lossy(&pe.szExeFile);
                    let name = raw.trim_end_matches('\0');
                    if name.eq_ignore_ascii_case(exe) {
                        pids.push(pe.th32ProcessID);
                    }
                    if Process32NextW(snap, &mut pe).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        pids
    }
}

// ---------------------------------------------------------------------------
// 密钥库（缓存）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredKey {
    pub key_hex: String,
    pub salt_hex: String,
    pub verified_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyStore {
    pub version: u32,
    pub account: String,
    pub updated_at: u64,
    pub keys: BTreeMap<String, StoredKey>,
}

pub fn keys_path(account: &str) -> PathBuf {
    account::app_dir().join("accounts").join(account).join("keys.json")
}

impl KeyStore {
    pub fn empty(account: &str) -> Self {
        Self {
            version: 1,
            account: account.to_string(),
            updated_at: 0,
            keys: BTreeMap::new(),
        }
    }

    pub fn load(account: &str) -> Self {
        match fs::read(keys_path(account))
            .ok()
            .and_then(|b| serde_json::from_slice::<KeyStore>(&b).ok())
        {
            Some(s) => s,
            None => Self::empty(account),
        }
    }

    pub fn save(&self) -> Result<()> {
        let p = keys_path(&self.account);
        if let Some(d) = p.parent() {
            fs::create_dir_all(d)?;
        }
        fs::write(&p, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    /// 某数据库的可用密钥（salt 对得上且 HMAC 校验通过）。
    pub fn valid_key(&self, db: &DbFile) -> Option<[u8; 32]> {
        let stored = self.keys.get(&db.rel_path)?;
        if stored.salt_hex != hex::encode(db.salt) {
            return None;
        }
        let bytes = hex::decode(&stored.key_hex).ok()?;
        let key: [u8; 32] = bytes.try_into().ok()?;
        let page1 = read_page1(&db.abs_path)?;
        verify_page(&page1, &key).then_some(key)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    Plaintext,
    Valid,
    Stale,
    Missing,
}

pub fn db_status(store: &KeyStore, db: &DbFile) -> KeyStatus {
    if db.is_plaintext {
        return KeyStatus::Plaintext;
    }
    let Some(stored) = store.keys.get(&db.rel_path) else {
        return KeyStatus::Missing;
    };
    if stored.salt_hex != hex::encode(db.salt) {
        return KeyStatus::Stale;
    }
    match store.valid_key(db) {
        Some(_) => KeyStatus::Valid,
        None => KeyStatus::Stale,
    }
}

// ---------------------------------------------------------------------------
// 内存扫描
// ---------------------------------------------------------------------------

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Target {
    account: String,
    rel_path: String,
    page1: [u8; PAGE_SIZE],
    key: Option<[u8; 32]>,
}

impl Target {
    fn salt(&self) -> [u8; 16] {
        self.page1[..16].try_into().unwrap()
    }
}

struct Capturer {
    targets: Vec<Target>,
}

impl Capturer {
    fn remaining(&self) -> bool {
        self.targets.iter().any(|t| t.key.is_none())
    }

    fn try_key(&mut self, key: &[u8; 32]) -> usize {
        let mut n = 0;
        for t in self.targets.iter_mut() {
            if t.key.is_some() {
                continue;
            }
            if verify_page(&t.page1, key) {
                t.key = Some(*key);
                n += 1;
            }
        }
        n
    }
}

#[derive(Default)]
struct ScanStats {
    bytes: u64,
    needles: usize,
    refs: usize,
    objects: usize,
    blobs: usize,
    candidates: usize,
    matched: usize,
}

/// 微信 4.1+ 的候选密钥提取：解码 XOR 混淆后的文本里的 x'<hex>'。
fn extract_candidates(data: &[u8]) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        if (data[i] == b'x' || data[i] == b'X') && data[i + 1] == b'\'' {
            let start = i + 2;
            let limit = (start + 193).min(data.len());
            if let Some(rel) = data[start..limit].iter().position(|&b| b == b'\'') {
                let val = &data[start..start + rel];
                if val.len() >= 64
                    && val.len() <= 192
                    && val.len() % 2 == 0
                    && val.iter().all(|b| b.is_ascii_hexdigit())
                {
                    let mut starts = vec![0usize];
                    if val.len() > 96 {
                        let mut s = 32usize;
                        while s + 64 <= val.len() {
                            starts.push(s);
                            s += 32;
                        }
                        let tail = val.len() - 64;
                        if !starts.contains(&tail) {
                            starts.push(tail);
                        }
                    }
                    for s in starts {
                        if let Ok(bytes) = hex::decode(&val[s..s + 64]) {
                            let key: [u8; 32] = bytes.try_into().unwrap();
                            if probable_key(&key) && seen.insert(key) {
                                out.push(key);
                            }
                        }
                    }
                }
                i = start + rel + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn probable_key(b: &[u8; 32]) -> bool {
    let distinct: HashSet<u8> = b.iter().copied().collect();
    distinct.len() >= 15 && !b.iter().all(|x| *x == 0) && !b.iter().all(|x| *x == 0xff)
}

fn read_config_blob(
    proc: &ProcMem,
    qaddr: usize,
    needles: &HashSet<u64>,
    stats: &mut ScanStats,
) -> Option<Vec<u8>> {
    let node = proc.read(qaddr.checked_sub(0x10)?, 0x50)?;
    if node.len() < 0x50 {
        return None;
    }
    let p = u64::from_le_bytes(node[0x10..0x18].try_into().unwrap());
    if !needles.contains(&p) {
        return None;
    }
    let l = u64::from_le_bytes(node[0x18..0x20].try_into().unwrap());
    if l != CONFIG_CIPHER_NAME.len() as u64 {
        return None;
    }
    stats.objects += 1;
    let config_ptr = u64::from_le_bytes(node[0x28..0x30].try_into().unwrap()) as usize;
    if !(0x10000..0x0000_8000_0000_0000usize).contains(&config_ptr) {
        return None;
    }
    let obj = proc.read(config_ptr + 0x88, 0x28)?;
    if obj.len() < 0x18 {
        return None;
    }
    let data_ptr = u64::from_le_bytes(obj[0x8..0x10].try_into().unwrap()) as usize;
    let data_len = u64::from_le_bytes(obj[0x10..0x18].try_into().unwrap()) as usize;
    if data_len == 0
        || data_len > CONFIG_BLOB_MAX
        || !(0x10000..0x0000_8000_0000_0000usize).contains(&data_ptr)
    {
        return None;
    }
    let blob = proc.read(data_ptr, data_len)?;
    if blob.len() != data_len {
        return None;
    }
    Some(blob)
}

fn scan_process(pid: u32, cap: &mut Capturer, deadline: Instant) -> Result<ScanStats> {
    let proc = ProcMem::open(pid)?;
    let regions = proc.regions();
    let mut stats = ScanStats {
        bytes: regions.iter().map(|(_, s)| *s as u64).sum(),
        ..Default::default()
    };

    // 第一遍：找 `com.Tencent.WCDB.Config.Cipher` 字符串所在的地址
    let mut needles: HashSet<u64> = HashSet::new();
    for &(base, size) in &regions {
        if Instant::now() >= deadline {
            break;
        }
        for_each_window(&proc, base, size, 64, |wbase, data| {
            let mut start = 0usize;
            while start + CONFIG_CIPHER_NAME.len() <= data.len() {
                match memchr::memmem::find(&data[start..], CONFIG_CIPHER_NAME) {
                    Some(pos) => {
                        needles.insert((wbase + start + pos) as u64);
                        start += pos + 1;
                    }
                    None => break,
                }
            }
        });
    }
    stats.needles = needles.len();
    if needles.is_empty() || !cap.remaining() {
        return Ok(stats);
    }

    // 第二遍：找引用该字符串的对象 → 取 XOR 混淆的 blob → 解出候选密钥
    let mut seen_refs: HashSet<u64> = HashSet::new();
    for &(base, size) in &regions {
        if Instant::now() >= deadline || !cap.remaining() {
            break;
        }
        for_each_window(&proc, base, size, 64, |wbase, data| {
            if data.len() < 16 {
                return;
            }
            for off in 0..=data.len() - 16 {
                let ptr = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                if !needles.contains(&ptr) {
                    continue;
                }
                let len = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
                if len != CONFIG_CIPHER_NAME.len() as u64 {
                    continue;
                }
                let qaddr = (wbase + off) as u64;
                if !seen_refs.insert(qaddr) {
                    continue;
                }
                stats.refs += 1;
                if let Some(blob) = read_config_blob(&proc, qaddr as usize, &needles, &mut stats) {
                    stats.blobs += 1;
                    let decoded: Vec<u8> = blob
                        .iter()
                        .enumerate()
                        .map(|(i, b)| b ^ CONFIG_XOR_MASK[i % CONFIG_XOR_MASK.len()])
                        .collect();
                    for cand in extract_candidates(&decoded) {
                        stats.candidates += 1;
                        stats.matched += cap.try_key(&cand);
                    }
                }
            }
        });
    }

    // 兜底：直接在内存里找 x'...' 形式的密钥文本
    if cap.remaining() && Instant::now() < deadline {
        for &(base, size) in &regions {
            if Instant::now() >= deadline || !cap.remaining() {
                break;
            }
            for_each_window(&proc, base, size, 64, |_wbase, data| {
                for cand in extract_candidates(data) {
                    stats.candidates += 1;
                    stats.matched += cap.try_key(&cand);
                }
            });
        }
    }
    Ok(stats)
}

/// 按 1 MB 分块顺序读一个内存区域，块间保留 `keep` 字节重叠，回调里给出
/// 「窗口在进程内存中的起始地址 + 窗口内容」。
fn for_each_window(
    proc: &ProcMem,
    base: usize,
    size: usize,
    keep: usize,
    mut f: impl FnMut(usize, &[u8]),
) {
    const CHUNK: usize = 1 << 20;
    let end = base.saturating_add(size);
    let mut addr = base;
    let mut tail: Vec<u8> = Vec::new();
    let mut tail_base = base;
    while addr < end {
        let want = (end - addr).min(CHUNK);
        match proc.read(addr, want) {
            Some(buf) if buf.len() == want => {
                let mut data = Vec::with_capacity(tail.len() + buf.len());
                data.extend_from_slice(&tail);
                data.extend_from_slice(&buf);
                f(tail_base, &data);
                if data.len() > keep {
                    let drop = data.len() - keep;
                    tail_base += drop;
                    tail = data[drop..].to_vec();
                } else {
                    tail = data;
                }
                addr += want;
            }
            _ => {
                tail.clear();
                addr += want;
                tail_base = addr;
            }
        }
    }
}

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

struct ProcMem {
    handle: HANDLE,
}

impl ProcMem {
    fn open(pid: u32) -> Result<Self> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
                .or_else(|_| {
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, pid)
                });
            match h {
                Ok(handle) => Ok(Self { handle }),
                Err(e) => bail!("OpenProcess 失败（pid={pid}）: {e}"),
            }
        }
    }

    fn read(&self, addr: usize, size: usize) -> Option<Vec<u8>> {
        if size == 0 || size > (1 << 30) {
            return None;
        }
        let mut buf = vec![0u8; size];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                self.handle,
                addr as *const core::ffi::c_void,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                size,
                Some(&mut read),
            )
        };
        if ok.is_err() || read != size {
            return None;
        }
        Some(buf)
    }

    fn regions(&self) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut addr: usize = 0;
        const MAX_USER: usize = 0x0000_7FFF_FFFF_FFFF;
        loop {
            if addr > MAX_USER {
                break;
            }
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let r = unsafe {
                VirtualQueryEx(
                    self.handle,
                    Some(addr as *const core::ffi::c_void),
                    &mut info,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if r == 0 {
                break;
            }
            let base = info.BaseAddress as usize;
            let size = info.RegionSize;
            if size == 0 {
                break;
            }
            let next = base.saturating_add(size);
            if info.State == MEM_COMMIT
                && is_readable_protect(info.Protect.0)
                && size <= (1usize << 30)
            {
                out.push((base, size));
            }
            if next <= addr {
                break;
            }
            addr = next;
        }
        out
    }
}

impl Drop for ProcMem {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

fn is_readable_protect(protect: u32) -> bool {
    if protect & PAGE_GUARD.0 != 0 {
        return false;
    }
    let page = protect & 0xFF;
    page == PAGE_READONLY.0
        || page == PAGE_READWRITE.0
        || page == PAGE_WRITECOPY.0
        || page == PAGE_EXECUTE_READ.0
        || page == PAGE_EXECUTE_READWRITE.0
        || page == PAGE_EXECUTE_WRITECOPY.0
}

// ---------------------------------------------------------------------------
// 命令
// ---------------------------------------------------------------------------

fn filtered_accounts(cli: &Cli, root: &Path) -> Vec<Account> {
    let all = scan_accounts(root);
    match &cli.account {
        Some(id) => all.into_iter().filter(|a| &a.id == id).collect(),
        None => all,
    }
}

pub fn cmd_status(cli: &Cli) -> Result<()> {
    let root = data_dir(cli);
    let accounts = filtered_accounts(cli, &root);
    if accounts.is_empty() {
        bail!("没有找到账号目录: {}", root.display());
    }
    for acc in &accounts {
        let store = KeyStore::load(&acc.id);
        let dbs = scan_db_files(acc);
        let (mut valid, mut stale, mut missing, mut plain) = (0, 0, 0, 0);
        for db in &dbs {
            match db_status(&store, db) {
                KeyStatus::Valid => valid += 1,
                KeyStatus::Stale => stale += 1,
                KeyStatus::Missing => missing += 1,
                KeyStatus::Plaintext => plain += 1,
            }
        }
        println!(
            "{}: 有效 {} / 过期 {} / 缺密钥 {} / 明文 {}",
            acc.id, valid, stale, missing, plain
        );
    }
    println!("密钥缓存: {}", account::app_dir().join("accounts").display());
    Ok(())
}

pub fn cmd_sync(cli: &Cli, timeout_secs: u64) -> Result<()> {
    if let Some(v) = crate::version::weixin_version() {
        println!("微信版本: {v}（{}）", crate::version::compat(&v).label());
    }
    let root = data_dir(cli);
    let accounts = filtered_accounts(cli, &root);
    if accounts.is_empty() {
        bail!("没有找到账号目录: {}", root.display());
    }

    let mut targets: Vec<Target> = Vec::new();
    for acc in &accounts {
        for db in scan_db_files(acc) {
            if db.size < PAGE_SIZE as u64 || db.is_plaintext {
                continue;
            }
            let Some(page1) = read_page1(&db.abs_path) else { continue };
            targets.push(Target {
                account: acc.id.clone(),
                rel_path: db.rel_path.clone(),
                page1,
                key: None,
            });
        }
    }
    if targets.is_empty() {
        bail!("没有可解密的加密数据库（数据目录 {}）", root.display());
    }

    let pids = find_weixin_pids();
    if pids.is_empty() {
        bail!("未检测到运行中的微信（Weixin.exe）。取密钥需要微信已登录并保持运行。");
    }
    println!(
        "检测到 {} 个 Weixin 进程: {}",
        pids.len(),
        pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
    );
    println!("待匹配 {} 个数据库的密钥，开始只读扫描内存……", targets.len());

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(5));
    let mut cap = Capturer { targets };

    for pid in &pids {
        if !cap.remaining() || Instant::now() >= deadline {
            break;
        }
        match scan_process(*pid, &mut cap, deadline) {
            Ok(st) => println!(
                "  进程 {pid}: 扫描 {} MB，特征 {} 个，引用 {} 个，对象 {} 个，blob {} 个，候选密钥 {} 个，匹配 {} 个",
                st.bytes / (1024 * 1024),
                st.needles,
                st.refs,
                st.objects,
                st.blobs,
                st.candidates,
                st.matched
            ),
            Err(e) => println!("  进程 {pid}: 跳过（{e}）"),
        }
    }

    let now = unix_now();
    let mut stores: BTreeMap<String, KeyStore> = BTreeMap::new();
    let mut summary: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for t in &cap.targets {
        let e = summary.entry(t.account.clone()).or_default();
        e.1 += 1;
        if let Some(key) = t.key {
            e.0 += 1;
            let store = stores
                .entry(t.account.clone())
                .or_insert_with(|| KeyStore::load(&t.account));
            store.keys.insert(
                t.rel_path.clone(),
                StoredKey {
                    key_hex: hex::encode(key),
                    salt_hex: hex::encode(t.salt()),
                    verified_at: now,
                },
            );
            store.updated_at = now;
        }
    }

    let mut captured = 0usize;
    for acc in &accounts {
        let (c, t) = summary.get(&acc.id).copied().unwrap_or((0, 0));
        captured += c;
        println!("{}: 捕获 {c}/{t}", acc.id);
    }

    for (_, store) in &stores {
        store.save()?;
    }
    if !stores.is_empty() {
        println!(
            "密钥已写入: {}",
            account::app_dir().join("accounts").display()
        );
    }
    if Instant::now() >= deadline {
        println!("（已到 {} 秒超时，可加 --timeout 重试）", timeout_secs);
    }
    if captured == 0 {
        bail!("没有捕获到任何密钥：可能微信未登录、版本不兼容，或需要以管理员身份运行。");
    }
    Ok(())
}
