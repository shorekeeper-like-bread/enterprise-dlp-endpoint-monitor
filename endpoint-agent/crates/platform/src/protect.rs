//! Quyền trên tiến trình và service. Người có quyền quản trị vẫn gỡ được agent; các quyền này chỉ chặn tài khoản thường.

use anyhow::{Context, Result};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        Security::{
            ACL,
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_KERNEL_OBJECT, SE_OBJECT_TYPE, SE_SERVICE, SetNamedSecurityInfoW, SetSecurityInfo},
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OBJECT_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        },
        System::Threading::GetCurrentProcess,
    },
    core::HSTRING,
};

/// Administrators chỉ xem được, muốn dừng phải đi qua Service Control Manager.
const PROCESS: &str = "D:P(A;;GA;;;SY)(A;;0x121400;;;BA)";
/// Mặc định của Windows cho service: người dùng thường xem được, không dừng, đổi hay xóa được. Đặt lại phòng khi có ai nới ra.
const SERVICE: &str = "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

fn with_dacl(sddl: &str, apply: impl FnOnce(*const ACL, OBJECT_SECURITY_INFORMATION) -> windows::core::Result<()>) -> Result<()> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None)?;
        let (mut present, mut defaulted, mut acl) = (Default::default(), Default::default(), std::ptr::null_mut());
        let done = GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted).and_then(|()| apply(acl, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION));
        LocalFree(Some(HLOCAL(sd.0)));
        done.context("đặt quyền")
    }
}

fn set(handle: HANDLE, kind: SE_OBJECT_TYPE, sddl: &str) -> Result<()> {
    with_dacl(sddl, |acl, what| unsafe { SetSecurityInfo(handle, kind, what, None, None, Some(acl), None) }.ok())
}

pub fn this_process() -> Result<()> {
    set(unsafe { GetCurrentProcess() }, SE_KERNEL_OBJECT, PROCESS)
}

pub fn service(name: &str) -> Result<()> {
    with_dacl(SERVICE, |acl, what| unsafe { SetNamedSecurityInfoW(&HSTRING::from(name), SE_SERVICE, what, None, None, Some(acl), None) }.ok())
}
