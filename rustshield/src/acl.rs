// acl.rs — Windows permissions for the quarantine folder.
//
// Quarantined files are already stored encoded, so they can't run as they are.
// The folder's permissions add a second barrier:
//
// - It no longer inherits the permissions of %ProgramData%, which let every
//   user on the PC read its contents. Only SYSTEM, Administrators and the
//   account running RustShield can open it.
// - Every file in it denies "run" and "change contents" to everyone,
//   including its owner, so a quarantined file can't be executed or altered
//   even if it is renamed to .exe.
//
// Deleting files (for restore and permanent delete) is still allowed.
// Restore writes a fresh copy at the original location, which takes that
// folder's normal permissions, so a restored file carries none of these rules.

use std::io;
use std::path::Path;

/// Access denied to everyone on files inside the quarantine folder:
/// FILE_EXECUTE | FILE_WRITE_DATA | FILE_APPEND_DATA.
#[cfg(windows)]
const DENIED_ON_FILES: u32 = 0x20 | 0x2 | 0x4;

/// The folder's permissions in SDDL form, for the given user SID.
#[cfg(windows)]
fn folder_sddl(user_sid: &str) -> String {
    // D:P        protected DACL (don't inherit from %ProgramData%)
    // D;OIIO     deny, inherited by files only (not the folder itself)
    // A;OICI;FA  full access, inherited by files and subfolders
    // WD = Everyone, SY = SYSTEM, BA = Administrators
    format!(
        "D:P(D;OIIO;0x{DENIED_ON_FILES:x};;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user_sid})"
    )
}

/// Apply the quarantine permissions to `dir` and everything already in it.
#[cfg(windows)]
pub fn harden_quarantine_dir(dir: &Path) -> io::Result<()> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::{LocalFree, BOOL, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };

    let sddl = HSTRING::from(folder_sddl(&current_user_sid()?));
    let path = HSTRING::from(dir.as_os_str());
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(io::Error::other)?;

        let mut present = BOOL(0);
        let mut defaulted = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let got = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);

        let result = got.map_err(io::Error::other).and_then(|_| {
            let err = SetNamedSecurityInfoW(
                PCWSTR(path.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                PSID::default(),
                PSID::default(),
                Some(dacl),
                None,
            );
            if err.0 == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(err.0 as i32))
            }
        });
        let _ = LocalFree(HLOCAL(sd.0));
        result
    }
}

/// The SID of the account this process runs as, e.g. "S-1-5-21-…".
#[cfg(windows)]
fn current_user_sid() -> io::Result<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(io::Error::other)?;

        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let info = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        );
        let _ = CloseHandle(token);
        info.map_err(io::Error::other)?;

        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut s).map_err(io::Error::other)?;
        let sid = s.to_string().map_err(io::Error::other);
        let _ = LocalFree(HLOCAL(s.0.cast()));
        sid
    }
}

#[cfg(not(windows))]
pub fn harden_quarantine_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn sddl_denies_before_allowing() {
        let s = folder_sddl("S-1-5-21-1");
        assert!(s.starts_with("D:P(D;OIIO;0x26;;;WD)"));
        assert!(s.ends_with("(A;OICI;FA;;;S-1-5-21-1)"));
    }

    #[test]
    fn current_user_sid_looks_like_a_sid() {
        assert!(current_user_sid().unwrap().starts_with("S-1-"));
    }
}
