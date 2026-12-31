//! 微信版本检测与兼容性判定（FR-9 版本保护）。
//!
//! 数据格式（表结构 / 密钥布局）跟微信小版本走。本工具只实测过 `TESTED_VERSION`；
//! 检测到别的版本时：4.x 同系列给提示，其他版本明确拒绝，避免把错数据当成对的输出。

use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::key::find_weixin_pids;

/// 本工具实测通过的微信版本。
pub const TESTED_VERSION: &str = "4.2.2.13";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compat {
    /// 与实测版本一致。
    Tested,
    /// 同一小版本系列（4.2.2.*）——结构一般相同，视为可用。
    SameSeries,
    /// 其他 4.x——未实测，结构可能已变。
    Other4x,
    /// 非 4.x——不支持。
    Unsupported,
}

impl Compat {
    pub fn label(&self) -> &'static str {
        match self {
            Compat::Tested => "已实测版本",
            Compat::SameSeries => "同系列小版本（未单独实测）",
            Compat::Other4x => "4.x 其他版本（未实测，可能不兼容）",
            Compat::Unsupported => "不支持（只支持微信 4.x）",
        }
    }
}

pub fn compat(version: &str) -> Compat {
    let nums: Vec<u32> = version
        .split('.')
        .map(|s| s.trim().parse::<u32>().unwrap_or(u32::MAX))
        .collect();
    if nums.len() < 3 || nums[0] == u32::MAX {
        return Compat::Unsupported;
    }
    if nums[0] != 4 {
        return Compat::Unsupported;
    }
    if nums[1] == 2 && nums[2] == 2 {
        if version == TESTED_VERSION {
            Compat::Tested
        } else {
            Compat::SameSeries
        }
    } else {
        Compat::Other4x
    }
}

fn wide(s: &Path) -> Vec<u16> {
    s.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn process_image_path(pid: u32) -> Option<PathBuf> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        ok.ok()?;
        Some(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
    }
}

/// 正在运行的微信主程序路径；微信没运行就找默认安装路径。
pub fn weixin_exe_path() -> Option<PathBuf> {
    for pid in find_weixin_pids() {
        if let Some(p) = process_image_path(pid) {
            if p.exists() {
                return Some(p);
            }
        }
    }
    let default = PathBuf::from(r"C:\Program Files\Tencent\Weixin\Weixin.exe");
    if default.exists() {
        return Some(default);
    }
    None
}

/// 读 PE 文件版本资源里的 FileVersion（如 "4.2.2.13"）。
pub fn file_version(path: &Path) -> Option<String> {
    let path_w = wide(path);
    unsafe {
        let mut handle: u32 = 0;
        let size = GetFileVersionInfoSizeW(PCWSTR(path_w.as_ptr()), Some(&mut handle));
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        GetFileVersionInfoW(
            PCWSTR(path_w.as_ptr()),
            Some(handle),
            size,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
        )
        .ok()?;
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len: u32 = 0;
        let root: Vec<u16> = "\\".encode_utf16().chain(Some(0)).collect();
        let ok = VerQueryValueW(
            buf.as_ptr() as *const core::ffi::c_void,
            PCWSTR(root.as_ptr()),
            &mut ptr,
            &mut len,
        );
        if !ok.as_bool() || ptr.is_null() || (len as usize) < size_of::<u32>() * 4 {
            return None;
        }
        // VS_FIXEDFILEINFO：前 4 个 DWORD = 签名、结构版本、FileVersionMS、FileVersionLS
        let d = ptr as *const u32;
        let ms = *d.add(2);
        let ls = *d.add(3);
        Some(format!(
            "{}.{}.{}.{}",
            (ms >> 16) & 0xffff,
            ms & 0xffff,
            (ls >> 16) & 0xffff,
            ls & 0xffff
        ))
    }
}

/// 当前微信版本字符串；取不到返回 None。
pub fn weixin_version() -> Option<String> {
    let p = weixin_exe_path()?;
    file_version(&p)
}

/// 读数据前的版本检查：不支持的版本直接返回 Err；未实测版本打印一行提示放行。
/// 返回检测到的版本（取不到就没有）。
pub fn check_before_read() -> anyhow::Result<Option<String>> {
    let Some(ver) = weixin_version() else {
        return Ok(None);
    };
    match compat(&ver) {
        Compat::Tested | Compat::SameSeries => Ok(Some(ver)),
        Compat::Other4x => {
            eprintln!(
                "提示: 检测到微信 {ver}，本工具只实测过 {TESTED_VERSION}；数据结构可能已变，结果请自行核对"
            );
            Ok(Some(ver))
        }
        Compat::Unsupported => anyhow::bail!(
            "检测到微信版本 {ver}，本工具只支持微信 4.x（实测 {TESTED_VERSION}），请确认数据格式后再用"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compat_cases() {
        assert_eq!(compat("4.2.2.13"), Compat::Tested);
        assert_eq!(compat("4.2.2.16"), Compat::SameSeries);
        assert_eq!(compat("4.2.1.57"), Compat::Other4x);
        assert_eq!(compat("3.9.12.51"), Compat::Unsupported);
        assert_eq!(compat("garbage"), Compat::Unsupported);
    }
}
