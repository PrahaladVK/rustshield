// The executables of running processes, for the quick scan. A program that
// was started from a folder RustShield doesn't watch still gets checked.

/// Every running process's executable, without duplicates. Skips the System
/// Idle Process (PID 0) and System (PID 4), which have no executable file.
#[cfg(target_os = "windows")]
pub fn get_running_executables() -> Vec<String> {
    use std::collections::HashSet;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    // SAFETY: the snapshot handle is checked before use and closed once.
    let snapshot = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        Ok(handle) if !handle.is_invalid() => handle,
        _ => {
            log::warn!("CreateToolhelp32Snapshot failed — skipping process scan");
            return Vec::new();
        }
    };

    let mut paths = HashSet::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `entry.dwSize` is set as the API requires.
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
    while more {
        if entry.th32ProcessID > 4 {
            if let Some(path) = executable_of(entry.th32ProcessID) {
                paths.insert(path);
            }
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot, &mut entry) }.is_ok();
    }
    // SAFETY: opened above and not used after this.
    let _ = unsafe { CloseHandle(snapshot) };

    log::info!(
        "Process scan: {} unique running executables found",
        paths.len()
    );
    paths.into_iter().collect()
}

/// The full path of a process's executable, if we may read it and it exists.
#[cfg(target_os = "windows")]
fn executable_of(pid: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, BOOL};
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // SAFETY: the handle is closed before returning; the buffer outlives the call.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, BOOL(0), pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let found = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(process);

        let path = String::from_utf16_lossy(&buf[..len as usize]);
        (found && std::path::Path::new(&path).is_file()).then_some(path)
    }
}

#[cfg(not(target_os = "windows"))]
pub fn get_running_executables() -> Vec<String> {
    Vec::new()
}
