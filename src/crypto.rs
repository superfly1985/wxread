//! SQLCipher 4 页面解密（里程碑 M1）。
//!
//! 微信 4.x 的数据库页面格式（参考 liusheng22/wxkit、fanyuantaier/wechatauto-replica）：
//! - 每页 4096 字节；文件前 16 字节是 salt；
//! - 页尾 80 字节 = IV(16) + HMAC-SHA512(64)；
//! - HMAC 覆盖 `页内容(页 1 从偏移 16 开始) + 页号(u32 小端)`；
//! - 页内容用 AES-256-CBC 解密，IV 是页尾那 16 字节；
//! - mac_key = PBKDF2-HMAC-SHA512(key, salt ^ 0x3a, 2 轮)。

use aes::Aes256;
use anyhow::{anyhow, ensure, Result};
use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac_array;
use sha2::Sha512;

/// SQLCipher 4 的页大小（字节）。
pub const PAGE_SIZE: usize = 4096;
/// SQLCipher 4 默认 KDF 迭代次数（主密钥派生用，本工具直接拿 32 字节库密钥，暂不用）。
pub const KDF_ITER: u32 = 256_000;
/// 每页末尾 HMAC-SHA512 的长度。
pub const HMAC_SIZE: usize = 64;
/// 解密后 SQLite 文件头。
pub const HEADER: &[u8; 16] = b"SQLite format 3\0";

const IV_OFFSET: usize = PAGE_SIZE - 80;
const MAC_OFFSET: usize = PAGE_SIZE - HMAC_SIZE;

pub struct PageCipher {
    key: [u8; 32],
    mac_key: [u8; 32],
}

impl PageCipher {
    pub fn new(key: &[u8; 32], salt: &[u8; 16]) -> Self {
        let mut mac_salt = *salt;
        for b in mac_salt.iter_mut() {
            *b ^= 0x3a;
        }
        let mac_key = pbkdf2_hmac_array::<Sha512, 32>(key, &mac_salt, 2);
        Self { key: *key, mac_key }
    }

    /// 校验一页的 HMAC。
    pub fn authenticates(&self, image: &[u8], page_no: u32) -> bool {
        if image.len() != PAGE_SIZE {
            return false;
        }
        let offset = if page_no == 1 { 16 } else { 0 };
        let mut mac = Hmac::<Sha512>::new_from_slice(&self.mac_key).unwrap();
        mac.update(&image[offset..MAC_OFFSET]);
        mac.update(&page_no.to_le_bytes());
        mac.verify_slice(&image[MAC_OFFSET..]).is_ok()
    }

    /// 解密一页（先校验 HMAC，不通过则报错）。
    pub fn decrypt_page(&self, image: &[u8], page_no: u32) -> Result<Vec<u8>> {
        ensure!(
            self.authenticates(image, page_no),
            "第 {page_no} 页 HMAC 校验失败"
        );
        let mut out = image.to_vec();
        let offset = if page_no == 1 {
            out[..16].copy_from_slice(HEADER);
            16
        } else {
            0
        };
        let iv = &image[IV_OFFSET..MAC_OFFSET];
        cbc::Decryptor::<Aes256>::new_from_slices(&self.key, iv)
            .map_err(|e| anyhow!("AES 初始化失败: {e}"))?
            .decrypt_padded_mut::<NoPadding>(&mut out[offset..IV_OFFSET])
            .map_err(|_| anyhow!("第 {page_no} 页解密失败"))?;
        out[IV_OFFSET..].fill(0);
        Ok(out)
    }
}

/// 用 32 字节裸密钥校验一页（页 1）。HMAC 通过返回 true。
pub fn verify_page(page: &[u8], key: &[u8; 32]) -> bool {
    if page.len() != PAGE_SIZE || page.starts_with(HEADER) {
        return false;
    }
    let salt: [u8; 16] = page[..16].try_into().unwrap();
    PageCipher::new(key, &salt).authenticates(page, 1)
}

/// 解密整个数据库字节（不含 WAL）。
pub fn decrypt_db(source: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    ensure!(
        source.len() >= PAGE_SIZE && source.len() % PAGE_SIZE == 0,
        "加密数据库长度无效（{} 字节）",
        source.len()
    );
    let salt: [u8; 16] = source[..16].try_into().unwrap();
    let cipher = PageCipher::new(key, &salt);
    let pages = source.len() / PAGE_SIZE;
    let mut out = Vec::with_capacity(source.len());
    for i in 0..pages {
        let page = &source[i * PAGE_SIZE..(i + 1) * PAGE_SIZE];
        out.extend_from_slice(&cipher.decrypt_page(page, (i + 1) as u32)?);
    }
    ensure!(out.starts_with(HEADER), "解密结果不是 SQLite 文件");
    // 令只读连接不需要 -wal / -shm：文件头里的读写版本改成 1（回滚日志模式）
    out[18] = 1;
    out[19] = 1;
    Ok(out)
}

// ---------------------------------------------------------------------------
// WAL 回放（移植自 liusheng22/wxkit 的 MIT 实现）
// ---------------------------------------------------------------------------

fn word(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().unwrap())
}

fn wal_checksum(data: &[u8], mut a: u32, mut b: u32, big: bool) -> (u32, u32) {
    let read = |bytes: &[u8]| {
        let value: [u8; 4] = bytes.try_into().unwrap();
        if big {
            u32::from_be_bytes(value)
        } else {
            u32::from_le_bytes(value)
        }
    };
    for pair in data.chunks_exact(8) {
        a = a.wrapping_add(read(&pair[..4])).wrapping_add(b);
        b = b.wrapping_add(read(&pair[4..])).wrapping_add(a);
    }
    (a, b)
}

struct WalTx<'a> {
    db_size_after: u32,
    pages: Vec<(u32, &'a [u8])>,
}

fn collect_wal_transactions(wal: &[u8], page_size: usize) -> Vec<WalTx<'_>> {
    let mut transactions = Vec::new();
    if wal.len() < 32 {
        return transactions;
    }
    let big = match word(wal) {
        0x377f0682 => false,
        0x377f0683 => true,
        _ => return transactions,
    };
    // magic 仅决定输入字的端序，头部和帧中存储的校验和恒为大端。
    let mut chain = wal_checksum(&wal[..24], 0, 0, big);
    if word(&wal[4..]) != 3007000
        || word(&wal[8..]) as usize != page_size
        || chain != (word(&wal[24..]), word(&wal[28..]))
    {
        return transactions;
    }
    let mut pending: Vec<(u32, &[u8])> = Vec::new();
    for frame in wal[32..].chunks_exact(24 + page_size) {
        let page_no = word(frame);
        let commit_size = word(&frame[4..]);
        if page_no == 0 || frame[8..16] != wal[16..24] {
            break;
        }
        let mid = wal_checksum(&frame[..8], chain.0, chain.1, big);
        chain = wal_checksum(&frame[24..], mid.0, mid.1, big);
        if chain != (word(&frame[16..]), word(&frame[20..])) {
            break;
        }
        pending.push((page_no, &frame[24..]));
        if commit_size != 0 {
            transactions.push(WalTx {
                db_size_after: commit_size,
                pages: std::mem::take(&mut pending),
            });
        }
    }
    transactions
}

/// 把 WAL 中已提交的事务应用到明文数据库。
/// 返回成功应用的事务数；遇到不完整 / 校验失败的帧就停在那里（其余忽略）。
pub fn apply_wal(db: &mut Vec<u8>, wal: &[u8], cipher: &PageCipher) -> usize {
    let mut applied = 0usize;
    for tx in collect_wal_transactions(wal, PAGE_SIZE) {
        let count = tx.db_size_after as usize;
        let Some(length) = count.checked_mul(PAGE_SIZE) else {
            break;
        };
        let base_pages = db.len() / PAGE_SIZE;
        if count > base_pages + tx.pages.len() + 1 {
            break;
        }
        let mut decoded: Vec<(usize, Vec<u8>)> = Vec::with_capacity(tx.pages.len());
        let mut ok = true;
        for (page_no, image) in &tx.pages {
            if *page_no == 0 || *page_no > tx.db_size_after {
                ok = false;
                break;
            }
            match cipher.decrypt_page(image, *page_no) {
                Ok(bytes) => decoded.push(((*page_no as usize - 1) * PAGE_SIZE, bytes)),
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            break;
        }
        db.resize(length, 0);
        for (offset, bytes) in decoded {
            db[offset..offset + PAGE_SIZE].copy_from_slice(&bytes);
        }
        applied += 1;
    }
    applied
}

/// 解密整个数据库并合并 `-wal` 里已提交的事务。返回（明文, 应用的 WAL 事务数）。
pub fn decrypt_db_with_wal(
    source: &[u8],
    wal: Option<&[u8]>,
    key: &[u8; 32],
) -> Result<(Vec<u8>, usize)> {
    ensure!(
        source.len() >= PAGE_SIZE && source.len() % PAGE_SIZE == 0,
        "加密数据库长度无效（{} 字节）",
        source.len()
    );
    let salt: [u8; 16] = source[..16].try_into().unwrap();
    let cipher = PageCipher::new(key, &salt);
    let pages = source.len() / PAGE_SIZE;
    let mut out = Vec::with_capacity(source.len());
    for i in 0..pages {
        let page = &source[i * PAGE_SIZE..(i + 1) * PAGE_SIZE];
        out.extend_from_slice(&cipher.decrypt_page(page, (i + 1) as u32)?);
    }
    ensure!(out.starts_with(HEADER), "解密结果不是 SQLite 文件");
    let applied = match wal {
        Some(w) if w.len() > 32 => apply_wal(&mut out, w, &cipher),
        _ => 0,
    };
    ensure!(out.starts_with(HEADER), "合并 WAL 后不是 SQLite 文件");
    out[18] = 1;
    out[19] = 1;
    Ok((out, applied))
}
