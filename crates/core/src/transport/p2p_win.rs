//! Native Windows Wi-Fi Direct GC (SoftAP client) joiner for inbound MiShare transfers.
//!
//! HyperOS (CN) phones insist on upgrading `pcmanager:miLyraShareTransfer` to `MEDIUM_P2P` (32):
//! the phone starts a regular 5 GHz WPA2-PSK SoftAP (`DIRECT-...`) and sends credentials in
//! `LinkUpgradeFrame::ServerAvailable`. On Windows PCs with a Wi-Fi adapter, this module joins
//! that SoftAP temporarily via native `wlanapi.dll` (with hidden `netsh wlan` fallback), runs the
//! secondary KCP link pinned to the `192.168.49.x` interface (never dropping wired Ethernet), and
//! removes the profile + restores the previous WLAN SSID once the direct link ends.

use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

static P2P_ACTIVE_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_os = "windows")]
static JOIN_IN_PROGRESS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(any(target_os = "windows", target_os = "linux", test))]
const P2P_SETTLE_GRACE: Duration = Duration::from_secs(9);

/// Decides whether the post-join P2P watcher should exit, clean up the temporary WLAN profile,
/// and release `JOIN_IN_PROGRESS`. Waits up to `grace` when `Direct` has not been observed yet
/// so a phone cancelling before the watcher's first poll still triggers cleanup instead of leaking.
#[cfg(any(target_os = "windows", target_os = "linux", test))]
fn should_exit_p2p_watch(
    is_closed: bool,
    current_kind: Option<crate::session::LinkKind>,
    observed_direct: &mut bool,
    elapsed: Duration,
    grace: Duration,
) -> bool {
    if is_closed {
        return true;
    }
    if current_kind == Some(crate::session::LinkKind::Direct) {
        *observed_direct = true;
        return false;
    }
    *observed_direct || elapsed >= grace
}

/// Returns `true` while an inbound P2P SoftAP join, active direct transfer, or
/// WLAN profile restore is in progress so network-change handlers do not tear down sessions.
pub fn is_p2p_busy() -> bool {
    P2P_ACTIVE_COUNT.load(Ordering::Acquire) > 0
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
struct P2pBusyGuard;

#[cfg(any(target_os = "windows", target_os = "linux"))]
impl P2pBusyGuard {
    #[cfg(target_os = "windows")]
    fn enter() -> Self {
        P2P_ACTIVE_COUNT.fetch_add(1, Ordering::AcqRel);
        Self
    }

    #[cfg(target_os = "linux")]
    fn try_enter() -> Option<Self> {
        P2P_ACTIVE_COUNT
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
impl Drop for P2pBusyGuard {
    fn drop(&mut self) {
        P2P_ACTIVE_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Debug)]
pub struct WlanAdapterInfo {
    pub interface_name: String,
    pub mac_address: String,
    pub connected_ssid: Option<String>,
}

#[cfg(target_os = "windows")]
mod imp {
    use super::WlanAdapterInfo;
    use crate::{
        Result,
        common::write_private_file_sync,
        protocol::messages::upgrade::{self, UpgradeOffer},
        session::{LinkKind, Session, SessionEvent, SessionState, UpgradePhysicalParams},
        transport::{lan::PhysicalIo, link::MEDIUM_P2P, net_bypass},
    };
    use anyhow::{Context, bail, ensure};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        os::windows::process::CommandExt,
        path::PathBuf,
        process::Command,
        sync::Arc,
        time::{Duration, Instant},
    };
    use tokio::sync::broadcast;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const JOIN_TIMEOUT: Duration = Duration::from_secs(14);
    const WLAN_PROFILE_USER: u32 = 2;
    const WLAN_INTF_OPCODE_CURRENT_CONNECTION: u32 = 7;
    const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;
    const WLAN_CONNECTION_MODE_PROFILE: u32 = 0;
    const DOT11_BSS_TYPE_INFRASTRUCTURE: u32 = 1;
    const P2P_PROFILE_PREFIX: &str = "MiHC-P2P-";
    const TEMP_XML_PREFIX: &str = "mi-p2p-";
    const TEMP_XML_MAX_AGE: Duration = Duration::from_secs(300);

    #[derive(serde::Serialize, serde::Deserialize)]
    struct P2pRestoreState {
        profile_name: String,
        prev_profile_name: Option<String>,
        iface: String,
        #[serde(default)]
        owner_pid: u32,
        #[serde(default)]
        owner_start_time: u64,
    }

    pub(super) fn should_skip_restore_cleanup(
        owner_pid: Option<u32>,
        owner_start_time: Option<u64>,
        self_pid: u32,
        is_alive: impl Fn(u32, Option<u64>) -> bool,
    ) -> bool {
        matches!(
            owner_pid,
            Some(pid) if pid != 0 && pid != self_pid && is_alive(pid, owner_start_time)
        )
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn as_u64(self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }

    fn query_handle_creation_time(handle: isize) -> Option<u64> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetProcessTimes(
                process: isize,
                creation_time: *mut FileTime,
                exit_time: *mut FileTime,
                kernel_time: *mut FileTime,
                user_time: *mut FileTime,
            ) -> i32;
        }
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: `handle` is an open process handle and all out-pointers are valid stack locals.
        let ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        (ok != 0).then_some(creation.as_u64())
    }

    pub(super) fn process_creation_time(pid: u32) -> Option<u64> {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
            fn CloseHandle(h_object: isize) -> i32;
        }
        if pid == 0 {
            return None;
        }
        // SAFETY: `OpenProcess` takes plain scalars; any returned handle is closed below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 {
            return None;
        }
        let created = query_handle_creation_time(handle);
        // SAFETY: `handle` was acquired above and is closed once.
        unsafe {
            let _ = CloseHandle(handle);
        }
        created
    }

    pub(super) fn is_process_alive(pid: u32, expected_start_time: Option<u64>) -> bool {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        const ERROR_ACCESS_DENIED: u32 = 5;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
            fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
            fn GetLastError() -> u32;
            fn CloseHandle(h_object: isize) -> i32;
        }

        if pid == 0 {
            return false;
        }
        // SAFETY: `OpenProcess` takes plain scalars; any returned handle is closed below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 {
            // Conservatively treat access-denied PIDs as alive to avoid interrupting another process.
            // SAFETY: `GetLastError` reads the calling thread's error slot with no preconditions.
            return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        // SAFETY: `handle` is open and `exit_code` points to valid writable stack storage.
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        let actual_start = query_handle_creation_time(handle);
        // SAFETY: `handle` was acquired above and is closed once.
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok == 0 || exit_code != STILL_ACTIVE {
            return false;
        }
        // Reject reused PIDs when the saved creation timestamp does not match the live process.
        if let (Some(expected), Some(actual)) = (expected_start_time, actual_start)
            && expected != 0
            && actual != expected
        {
            return false;
        }
        true
    }

    fn restore_state_path() -> PathBuf {
        crate::paths::data_dir().join("p2p_restore.json")
    }

    fn p2p_profile_name(ssid: &str) -> String {
        format!("{P2P_PROFILE_PREFIX}{ssid}")
    }

    fn save_restore_state(state: &P2pRestoreState) {
        if let Ok(json) = serde_json::to_vec(state) {
            crate::warn_on_err!(
                write_private_file_sync(&restore_state_path(), &json),
                "[p2p] save restore state failed"
            );
        }
    }

    fn clear_restore_state() {
        let path = restore_state_path();
        if path.exists()
            && let Err(err) = std::fs::remove_file(&path)
        {
            tracing::debug!("[p2p] remove restore state {}: {err}", path.display());
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanInterfaceInfo {
        guid: Guid,
        description: [u16; 256],
        state: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanInterfaceInfoList {
        num_items: u32,
        index: u32,
        items: [WlanInterfaceInfo; 1],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanProfileInfo {
        profile_name: [u16; 256],
        flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanProfileInfoList {
        num_items: u32,
        index: u32,
        items: [WlanProfileInfo; 1],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanConnectionParameters {
        mode: u32,
        profile: *const u16,
        dot11_ssid: *const core::ffi::c_void,
        desired_bssid_list: *const core::ffi::c_void,
        bss_type: u32,
        flags: u32,
    }

    #[link(name = "wlanapi")]
    unsafe extern "system" {
        fn WlanOpenHandle(
            client_version: u32,
            reserved: *mut core::ffi::c_void,
            negotiated_version: *mut u32,
            client_handle: *mut isize,
        ) -> u32;
        fn WlanCloseHandle(client_handle: isize, reserved: *mut core::ffi::c_void) -> u32;
        fn WlanEnumInterfaces(
            client_handle: isize,
            reserved: *mut core::ffi::c_void,
            interface_list: *mut *mut WlanInterfaceInfoList,
        ) -> u32;
        fn WlanGetProfileList(
            client_handle: isize,
            interface_guid: *const Guid,
            reserved: *mut core::ffi::c_void,
            profile_list: *mut *mut WlanProfileInfoList,
        ) -> u32;
        fn WlanFreeMemory(memory: *mut core::ffi::c_void);
        fn WlanSetProfile(
            client_handle: isize,
            interface_guid: *const Guid,
            flags: u32,
            profile_xml: *const u16,
            all_user_profile_security: *const u16,
            overwrite: i32,
            reserved: *mut core::ffi::c_void,
            reason_code: *mut u32,
        ) -> u32;
        fn WlanConnect(
            client_handle: isize,
            interface_guid: *const Guid,
            params: *const WlanConnectionParameters,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
        fn WlanDisconnect(
            client_handle: isize,
            interface_guid: *const Guid,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
        fn WlanDeleteProfile(
            client_handle: isize,
            interface_guid: *const Guid,
            profile_name: *const u16,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
        fn WlanQueryInterface(
            client_handle: isize,
            interface_guid: *const Guid,
            op_code: u32,
            reserved: *mut core::ffi::c_void,
            data_size: *mut u32,
            data: *mut *mut u8,
            value_type: *mut u32,
        ) -> u32;
    }

    fn wide(s: &str) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    struct WlanSession {
        handle: isize,
        guid: Guid,
    }

    impl WlanSession {
        fn open_primary() -> Option<Self> {
            let mut negotiated = 0u32;
            let mut handle = 0isize;
            // SAFETY: Out-pointers reference valid writable locals; `reserved` is null per Win32 spec.
            let rc =
                unsafe { WlanOpenHandle(2, core::ptr::null_mut(), &mut negotiated, &mut handle) };
            if rc != 0 || handle == 0 {
                return None;
            }
            let mut list_ptr: *mut WlanInterfaceInfoList = core::ptr::null_mut();
            // SAFETY: `handle` is live from `WlanOpenHandle`; `list_ptr` receives a wlanapi buffer.
            let rc = unsafe { WlanEnumInterfaces(handle, core::ptr::null_mut(), &mut list_ptr) };
            if rc != 0 || list_ptr.is_null() {
                // SAFETY: `handle` is owned by this function on error return.
                unsafe {
                    let _ = WlanCloseHandle(handle, core::ptr::null_mut());
                }
                return None;
            }
            // SAFETY: `WlanEnumInterfaces` returned success with non-null `list_ptr` containing
            // `num_items` contiguous `WlanInterfaceInfo` entries; freed via `WlanFreeMemory` below.
            let guid = unsafe {
                let count = (*list_ptr).num_items as usize;
                let base = (*list_ptr).items.as_ptr();
                let mut chosen: Option<Guid> = None;
                for idx in 0..count {
                    let item = &*base.add(idx);
                    if item.state == WLAN_INTERFACE_STATE_CONNECTED {
                        chosen = Some(item.guid);
                        break;
                    }
                    if chosen.is_none() {
                        chosen = Some(item.guid);
                    }
                }
                WlanFreeMemory(list_ptr.cast());
                chosen
            };
            let Some(guid) = guid else {
                // SAFETY: `handle` is owned by this function on error return.
                unsafe {
                    let _ = WlanCloseHandle(handle, core::ptr::null_mut());
                }
                return None;
            };
            Some(Self { handle, guid })
        }

        fn list_profiles(&self) -> Vec<String> {
            let mut list_ptr: *mut WlanProfileInfoList = core::ptr::null_mut();
            // SAFETY: `self.handle` and `self.guid` are valid; `list_ptr` receives a wlanapi buffer.
            let rc = unsafe {
                WlanGetProfileList(
                    self.handle,
                    &self.guid,
                    core::ptr::null_mut(),
                    &mut list_ptr,
                )
            };
            if rc != 0 || list_ptr.is_null() {
                return Vec::new();
            }
            // SAFETY: `list_ptr` holds `num_items` contiguous `WlanProfileInfo` structs and is
            // released via `WlanFreeMemory` before returning.
            unsafe {
                let count = (*list_ptr).num_items as usize;
                let base = (*list_ptr).items.as_ptr();
                let mut names = Vec::with_capacity(count);
                for idx in 0..count {
                    let item = &*base.add(idx);
                    let name = utf16_z_to_string(&item.profile_name);
                    if !name.is_empty() {
                        names.push(name);
                    }
                }
                WlanFreeMemory(list_ptr.cast());
                names
            }
        }

        fn current_profile_name(&self) -> Option<String> {
            let mut size = 0u32;
            let mut data: *mut u8 = core::ptr::null_mut();
            let mut vtype = 0u32;
            // SAFETY: Valid handle, guid pointer, and writable out-parameters.
            let rc = unsafe {
                WlanQueryInterface(
                    self.handle,
                    &self.guid,
                    WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                    core::ptr::null_mut(),
                    &mut size,
                    &mut data,
                    &mut vtype,
                )
            };
            if rc != 0 || data.is_null() || (size as usize) < 8 + 512 {
                if !data.is_null() {
                    // SAFETY: `data` was allocated by `WlanQueryInterface`.
                    unsafe { WlanFreeMemory(data.cast()) };
                }
                return None;
            }
            // SAFETY: Checked `size >= 8 + 512`; `WLAN_CONNECTION_ATTRIBUTES` begins with
            // `WLAN_INTERFACE_STATE` (u32 at offset 0) and `strProfileName[256]` (u16 at offset 8).
            unsafe {
                let is_state = core::ptr::read_unaligned(data.cast::<u32>());
                let out = if is_state == WLAN_INTERFACE_STATE_CONNECTED {
                    let mut buf = [0u16; 256];
                    core::ptr::copy_nonoverlapping(
                        data.add(8),
                        buf.as_mut_ptr().cast::<u8>(),
                        buf.len() * 2,
                    );
                    let s = utf16_z_to_string(&buf);
                    (!s.is_empty()).then_some(s)
                } else {
                    None
                };
                WlanFreeMemory(data.cast());
                out
            }
        }

        fn set_profile(&self, xml: &str) -> std::result::Result<(), (u32, u32)> {
            let wxml = wide(xml);
            let mut reason = 0u32;
            // SAFETY: `wxml` is NUL-terminated UTF-16 and lives across the call; `reason` is writable.
            let rc = unsafe {
                WlanSetProfile(
                    self.handle,
                    &self.guid,
                    WLAN_PROFILE_USER,
                    wxml.as_ptr(),
                    core::ptr::null(),
                    1,
                    core::ptr::null_mut(),
                    &mut reason,
                )
            };
            if rc == 0 { Ok(()) } else { Err((rc, reason)) }
        }

        fn connect_profile(&self, name: &str) -> u32 {
            let wname = wide(name);
            let params = WlanConnectionParameters {
                mode: WLAN_CONNECTION_MODE_PROFILE,
                profile: wname.as_ptr(),
                dot11_ssid: core::ptr::null(),
                desired_bssid_list: core::ptr::null(),
                bss_type: DOT11_BSS_TYPE_INFRASTRUCTURE,
                flags: 0,
            };
            // SAFETY: `params` and the referenced `wname` live for the duration of `WlanConnect`.
            unsafe { WlanConnect(self.handle, &self.guid, &params, core::ptr::null_mut()) }
        }

        fn disconnect(&self) -> u32 {
            // SAFETY: `self.handle` and `self.guid` remain valid while `&self` is borrowed.
            unsafe { WlanDisconnect(self.handle, &self.guid, core::ptr::null_mut()) }
        }

        fn delete_profile(&self, name: &str) -> u32 {
            let wname = wide(name);
            // SAFETY: `wname` is NUL-terminated UTF-16 and lives across the call.
            unsafe {
                WlanDeleteProfile(
                    self.handle,
                    &self.guid,
                    wname.as_ptr(),
                    core::ptr::null_mut(),
                )
            }
        }
    }

    impl Drop for WlanSession {
        fn drop(&mut self) {
            // SAFETY: `self.handle` was returned by `WlanOpenHandle` and is closed exactly once.
            unsafe {
                let _ = WlanCloseHandle(self.handle, core::ptr::null_mut());
            }
        }
    }

    #[cfg(test)]
    pub(super) fn check_wlan_struct_sizes() {
        assert_eq!(core::mem::size_of::<Guid>(), 16);
        assert_eq!(core::mem::size_of::<WlanInterfaceInfo>(), 532);
        assert_eq!(core::mem::size_of::<WlanInterfaceInfoList>(), 540);
        assert_eq!(core::mem::size_of::<WlanProfileInfo>(), 516);
        assert_eq!(core::mem::size_of::<WlanProfileInfoList>(), 524);
        assert_eq!(core::mem::size_of::<WlanConnectionParameters>(), 40);
    }

    fn system32_exe(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join(name)
    }

    fn hidden_cmd(program: &std::path::Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

    fn spawn_pipe_reader(
        mut pipe: impl std::io::Read + Send + 'static,
    ) -> std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut retained = Vec::new();
            let mut scratch = [0u8; 8192];
            let res = loop {
                match std::io::Read::read(&mut pipe, &mut scratch) {
                    Ok(0) => break Ok(retained),
                    Ok(n) => {
                        let room = MAX_SUBPROCESS_OUTPUT_BYTES.saturating_sub(retained.len());
                        if room > 0 {
                            retained.extend_from_slice(&scratch[..n.min(room)]);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => break Err(err),
                }
            };
            let _ = tx.send(res);
        });
        rx
    }

    fn output_with_timeout(
        mut cmd: Command,
        timeout: Duration,
    ) -> std::io::Result<std::process::Output> {
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .stdin(std::process::Stdio::null());
        let mut child = cmd.spawn()?;
        let stdout_rx = child.stdout.take().map(spawn_pipe_reader);
        let stderr_rx = child.stderr.take().map(spawn_pipe_reader);
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "subprocess timed out",
                    ));
                }
                None => std::thread::sleep(Duration::from_millis(25)),
            }
        };
        let collect = |rx: Option<std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>,
                       label: &str|
         -> std::io::Result<Vec<u8>> {
            let Some(rx) = rx else {
                return Ok(Vec::new());
            };
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("timed out draining subprocess {label}"),
                )),
            }
        };
        let stdout = collect(stdout_rx, "stdout")?;
        let stderr = collect(stderr_rx, "stderr")?;
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    }

    fn run_netsh(args: &[&str]) -> std::io::Result<std::process::Output> {
        let mut cmd = hidden_cmd(&system32_exe("netsh.exe"));
        cmd.args(args);
        output_with_timeout(cmd, Duration::from_secs(10))
    }

    fn read_interfaces_utf8() -> Option<String> {
        let netsh = system32_exe("netsh.exe");
        let netsh_str = netsh.to_str()?;
        if netsh_str.contains(['"', '\r', '\n', '%']) {
            return None;
        }
        let mut cmd = hidden_cmd(&system32_exe("cmd.exe"));
        cmd.raw_arg(format!(
            "/d /s /c \"chcp 65001 >nul && \"{netsh_str}\" wlan show interfaces\""
        ));
        let out = output_with_timeout(cmd, Duration::from_secs(8)).ok()?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn parse_wlan_interfaces(text: &str) -> Option<WlanAdapterInfo> {
        let mut iface: Option<String> = None;
        let mut mac: Option<String> = None;
        let mut connected = false;
        let mut ssid: Option<String> = None;
        let mut radio_hw_off = false;
        let mut radio_sw_off = false;

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if (key == "name" || key == "名称") && iface.is_none() && !val.is_empty() {
                iface = Some(val.to_string());
            } else if (key == "physical address" || key == "物理地址")
                && mac.is_none()
                && val.len() >= 17
            {
                mac = Some(val.to_ascii_lowercase());
            } else if key == "state" || key == "状态" {
                let lv = val.to_ascii_lowercase();
                if lv == "connected" || lv == "已连接" {
                    connected = true;
                }
            } else if (key == "ssid") && !val.is_empty() && connected && ssid.is_none() {
                ssid = Some(val.to_string());
            } else if (key == "hardware" || key == "硬件")
                && (val.eq_ignore_ascii_case("off") || val == "关")
            {
                radio_hw_off = true;
            } else if (key == "software" || key == "软件")
                && (val.eq_ignore_ascii_case("off") || val == "关")
            {
                radio_sw_off = true;
            }
        }

        if radio_hw_off || radio_sw_off {
            return None;
        }
        Some(WlanAdapterInfo {
            interface_name: iface?,
            mac_address: mac?,
            connected_ssid: ssid,
        })
    }

    pub fn detect_windows_wlan() -> Option<WlanAdapterInfo> {
        let text = read_interfaces_utf8()?;
        parse_wlan_interfaces(&text)
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    pub(super) fn build_wpa2_profile_xml(profile_name: &str, ssid: &str, password: &str) -> String {
        let escaped_profile = xml_escape(profile_name);
        let escaped_ssid = xml_escape(ssid);
        let escaped_pw = xml_escape(password);
        let hex_ssid = hex::encode_upper(ssid.as_bytes());
        format!(
            r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{escaped_profile}</name>
  <SSIDConfig>
    <SSID>
      <hex>{hex_ssid}</hex>
      <name>{escaped_ssid}</name>
    </SSID>
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM>
    <security>
      <authEncryption>
        <authentication>WPA2PSK</authentication>
        <encryption>AES</encryption>
        <useOneX>false</useOneX>
      </authEncryption>
      <sharedKey>
        <keyType>passPhrase</keyType>
        <protected>false</protected>
        <keyMaterial>{escaped_pw}</keyMaterial>
      </sharedKey>
    </security>
  </MSM>
</WLANProfile>
"#
        )
    }

    /// Removes leftover `mi-p2p-*.xml` temp files (older than 5 min) and any orphaned
    /// `MiHC-P2P-*` WLAN profiles left behind after a crash or forced termination, restoring
    /// the prior profile only when disconnected or still attached to a `MiHC-P2P-*` profile.
    ///
    /// Must only run from the primary daemon instance (after `single_instance::acquire_daemon()`).
    /// Also skips destructive cleanup if `p2p_restore.json` records a different still-live PID.
    pub fn cleanup_stale_p2p_state() {
        let now = std::time::SystemTime::now();
        if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with(TEMP_XML_PREFIX) && name_str.ends_with(".xml") {
                    let path = entry.path();
                    let age = std::fs::metadata(&path)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| now.duration_since(t).ok())
                        .unwrap_or_default();
                    if age < TEMP_XML_MAX_AGE {
                        continue;
                    }
                    match std::fs::remove_file(&path) {
                        Ok(()) => {
                            tracing::info!("[p2p] removed stale temp XML: {}", path.display())
                        }
                        Err(err) => tracing::warn!(
                            "[p2p] failed to remove stale temp XML {}: {err}",
                            path.display()
                        ),
                    }
                }
            }
        }

        let restore = std::fs::read(restore_state_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<P2pRestoreState>(&bytes).ok());
        if should_skip_restore_cleanup(
            restore.as_ref().map(|r| r.owner_pid),
            restore.as_ref().map(|r| r.owner_start_time),
            std::process::id(),
            is_process_alive,
        ) {
            tracing::warn!(
                "[p2p] skipping stale P2P cleanup because owner PID {:?} is still alive",
                restore.as_ref().map(|r| r.owner_pid)
            );
            return;
        }
        clear_restore_state();

        let Some(wlan) = WlanSession::open_primary() else {
            return;
        };
        let current = wlan.current_profile_name();
        let on_stale_p2p = current
            .as_deref()
            .is_some_and(|name| name.starts_with(P2P_PROFILE_PREFIX));
        if on_stale_p2p {
            let rc = wlan.disconnect();
            tracing::info!("[p2p] disconnected from stale P2P profile {current:?} (rc={rc})");
        }
        let mut removed = 0usize;
        for name in wlan.list_profiles() {
            if name.starts_with(P2P_PROFILE_PREFIX) {
                let rc = wlan.delete_profile(&name);
                if rc == 0 {
                    removed += 1;
                    tracing::info!("[p2p] deleted stale P2P WLAN profile: {name}");
                } else {
                    tracing::warn!("[p2p] failed to delete stale profile {name} (rc={rc})");
                }
            }
        }
        if (current.is_none() || on_stale_p2p)
            && let Some(prev) = restore
                .and_then(|r| r.prev_profile_name)
                .filter(|s| !s.starts_with(P2P_PROFILE_PREFIX))
        {
            let rc = wlan.connect_profile(&prev);
            tracing::info!(
                "[p2p] restored previous WLAN profile after crash recovery: {prev} (rc={rc})"
            );
        } else if removed > 0 {
            tracing::info!("[p2p] startup cleanup removed {removed} stale P2P WLAN profile(s)");
        }
    }

    struct P2pProfileGuard {
        iface: String,
        profile_name: String,
        prev_ssid: Option<String>,
        cleaned: bool,
    }

    impl P2pProfileGuard {
        fn cleanup(&mut self) {
            if self.cleaned {
                return;
            }
            self.cleaned = true;
            if let Some(wlan) = WlanSession::open_primary() {
                let d_rc = wlan.disconnect();
                let del_rc = wlan.delete_profile(&self.profile_name);
                if d_rc != 0 {
                    tracing::debug!("[p2p] WlanDisconnect rc={d_rc}");
                }
                if del_rc != 0 {
                    tracing::debug!("[p2p] WlanDeleteProfile({}) rc={del_rc}", self.profile_name);
                }
                if let Some(ref prev) = self.prev_ssid {
                    tracing::info!(
                        "[p2p] restoring previous WLAN profile on interface={} (profile={prev})",
                        self.iface
                    );
                    let c_rc = wlan.connect_profile(prev);
                    if c_rc != 0 {
                        tracing::warn!("[p2p] WlanConnect({prev}) failed rc={c_rc}");
                    }
                } else {
                    tracing::info!(
                        "[p2p] removed temporary P2P WLAN profile on interface={}",
                        self.iface
                    );
                }
                clear_restore_state();
                return;
            }
            crate::warn_on_err!(
                run_netsh(&["wlan", "disconnect", &format!("interface={}", self.iface),]),
                "[p2p] netsh wlan disconnect failed"
            );
            crate::warn_on_err!(
                run_netsh(&[
                    "wlan",
                    "delete",
                    "profile",
                    &format!("name={}", self.profile_name),
                    &format!("interface={}", self.iface),
                ]),
                "[p2p] netsh wlan delete profile failed"
            );
            if let Some(ref prev) = self.prev_ssid {
                tracing::info!(
                    "[p2p] restoring previous WLAN profile on interface={} (profile={prev})",
                    self.iface
                );
                crate::warn_on_err!(
                    run_netsh(&[
                        "wlan",
                        "connect",
                        &format!("name={prev}"),
                        &format!("interface={}", self.iface),
                    ]),
                    "[p2p] netsh wlan connect restore failed"
                );
            } else {
                tracing::info!(
                    "[p2p] removed temporary P2P WLAN profile on interface={}",
                    self.iface
                );
            }
            clear_restore_state();
        }
    }

    impl Drop for P2pProfileGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    fn is_virtual_p2p_adapter_name(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower.contains("wi-fi direct")
            || lower.contains("wifi direct")
            || lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|tok| matches!(tok, "p2p" | "wfd"))
    }

    fn is_non_p2p_adapter_name(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower.contains("ethernet")
            || lower.contains("vethernet")
            || lower.contains("docker")
            || lower.contains("vmware")
            || lower.contains("virtualbox")
            || lower.contains("wintun")
            || lower.contains("tailscale")
            || lower.contains("wireguard")
            || lower.contains("tun")
            || lower.contains("tap")
            || lower.contains("vpn")
    }

    fn find_p2p_local_ip(
        iface: &str,
        kcp_ip: Ipv4Addr,
        client_ip: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        let ifaces = if_addrs::get_if_addrs().ok()?;
        let is_p2p_subnet = kcp_ip.octets()[..3] == [192, 168, 49];
        if let Some(exact) = client_ip {
            let exact_is_p2p_subnet = exact.octets()[..3] == [192, 168, 49];
            if exact_is_p2p_subnet {
                for i in &ifaces {
                    if let std::net::IpAddr::V4(v4) = i.ip()
                        && v4 == exact
                        && !v4.is_loopback()
                        && !v4.is_unspecified()
                        && !is_non_p2p_adapter_name(&i.name)
                    {
                        return Some(v4);
                    }
                }
            } else if exact.octets()[..3] == kcp_ip.octets()[..3] {
                // Outside 192.168.49.0/24, only accept `exact` on the joined Wi-Fi interface or a
                // Wi-Fi Direct virtual adapter so crafted offers cannot match wired Ethernet/VPN.
                for i in &ifaces {
                    if let std::net::IpAddr::V4(v4) = i.ip()
                        && v4 == exact
                        && !v4.is_loopback()
                        && !v4.is_unspecified()
                        && (i.name.eq_ignore_ascii_case(iface)
                            || is_virtual_p2p_adapter_name(&i.name))
                        && !is_non_p2p_adapter_name(&i.name)
                    {
                        return Some(v4);
                    }
                }
            }
        }
        // Only fall back to subnet matching inside the standard Wi-Fi Direct SoftAP /24
        // so a forged offer cannot trick us into treating an existing LAN adapter as joined.
        if !is_p2p_subnet {
            return None;
        }
        let prefix = kcp_ip.octets();
        for i in &ifaces {
            if let std::net::IpAddr::V4(v4) = i.ip()
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && !is_non_p2p_adapter_name(&i.name)
                && v4.octets()[..3] == prefix[..3]
            {
                return Some(v4);
            }
        }
        None
    }

    fn validate_p2p_offer(offer: &UpgradeOffer) -> Result<()> {
        ensure!(
            !offer.wifi.ssid.is_empty()
                && offer.wifi.ssid.len() <= 32
                && !offer.wifi.ssid.chars().any(char::is_control),
            "invalid P2P offer SSID"
        );
        ensure!(!offer.wifi.password.is_empty(), "empty P2P passphrase");
        ensure!(
            offer.wifi.kcp_port != 0
                && !offer.wifi.kcp_ip.is_unspecified()
                && !offer.wifi.kcp_ip.is_loopback()
                && !offer.wifi.kcp_ip.is_multicast(),
            "invalid P2P KCP endpoint {}:{}",
            offer.wifi.kcp_ip,
            offer.wifi.kcp_port
        );
        Ok(())
    }

    pub(super) fn is_addr_not_ready(err: &std::io::Error) -> bool {
        err.kind() == std::io::ErrorKind::AddrNotAvailable
            || matches!(err.raw_os_error(), Some(10049 | 10051))
    }

    fn probe_p2p_udp_ready(local_ip: Ipv4Addr, peer: SocketAddr) -> std::io::Result<()> {
        if crate::transport::net_bypass::interface_index_for_ipv4(local_ip).is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "interface index not yet registered in IP table",
            ));
        }
        let sock = std::net::UdpSocket::bind((local_ip, 0))?;
        sock.connect(peer)?;
        Ok(())
    }

    async fn bind_and_connect_p2p_socket(
        local_ip: Ipv4Addr,
        peer: SocketAddr,
        deadline: Instant,
    ) -> Result<Arc<tokio::net::UdpSocket>> {
        let retry_deadline = deadline.min(Instant::now() + Duration::from_secs(3));
        let mut logged_retry = false;
        loop {
            let err = if net_bypass::interface_index_for_ipv4(local_ip).is_none() {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "interface index not yet registered in IP table",
                )
            } else {
                match net_bypass::bind_udp_to_local(local_ip).await {
                    Ok(sock) => match sock.connect(peer).await {
                        Ok(()) => return Ok(Arc::new(sock)),
                        Err(e) => e,
                    },
                    Err(e) => e,
                }
            };
            if is_addr_not_ready(&err) && Instant::now() < retry_deadline {
                if !logged_retry {
                    tracing::debug!(
                        "[p2p] local IP {local_ip} not yet bindable/routable ({err}); retrying"
                    );
                    logged_retry = true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            return Err(anyhow::Error::from(err).context("bind secondary P2P UDP socket"));
        }
    }

    fn join_softap_blocking(
        iface: &str,
        ssid: &str,
        password: &str,
        kcp_ip: Ipv4Addr,
        kcp_port: u16,
        client_ip: Option<Ipv4Addr>,
        deadline: Instant,
    ) -> Result<(Ipv4Addr, P2pProfileGuard)> {
        ensure!(
            !ssid.is_empty() && ssid.len() <= 32,
            "invalid P2P SSID length"
        );
        ensure!(!password.is_empty(), "empty P2P passphrase");

        let peer_kcp = SocketAddr::from((kcp_ip, kcp_port));
        let profile_name = p2p_profile_name(ssid);
        let xml = build_wpa2_profile_xml(&profile_name, ssid, password);

        // Fast native path via wlanapi.dll: zero subprocess spawns, WPA2 passphrase never touches disk!
        if let Some(wlan) = WlanSession::open_primary() {
            let prev_ssid = wlan
                .current_profile_name()
                .filter(|s| s != ssid && !s.starts_with(P2P_PROFILE_PREFIX));
            save_restore_state(&P2pRestoreState {
                profile_name: profile_name.clone(),
                prev_profile_name: prev_ssid.clone(),
                iface: iface.to_string(),
                owner_pid: std::process::id(),
                owner_start_time: process_creation_time(std::process::id()).unwrap_or(0),
            });
            match wlan.set_profile(&xml) {
                Ok(()) => {
                    let mut guard = P2pProfileGuard {
                        iface: iface.to_string(),
                        profile_name: profile_name.clone(),
                        prev_ssid,
                        cleaned: false,
                    };
                    let mut connected_issued = false;
                    let mut last_connect_try = Instant::now() - Duration::from_secs(5);
                    let mut logged_settle = false;
                    let is_standard_p2p = kcp_ip.octets()[..3] == [192, 168, 49];
                    while Instant::now() < deadline {
                        let candidate_ip = if is_standard_p2p || connected_issued {
                            find_p2p_local_ip(iface, kcp_ip, client_ip)
                        } else {
                            None
                        };
                        if let Some(local_ip) = candidate_ip {
                            match probe_p2p_udp_ready(local_ip, peer_kcp) {
                                Ok(()) => {
                                    tracing::info!(
                                        "[p2p] joined phone GO subnet via wlanapi interface={iface} local_ip={local_ip} peer_kcp={kcp_ip}"
                                    );
                                    return Ok((local_ip, guard));
                                }
                                Err(err) if is_addr_not_ready(&err) => {
                                    if !logged_settle {
                                        tracing::debug!(
                                            "[p2p] waiting for P2P local IP {local_ip} on {iface} to settle: {err}"
                                        );
                                        logged_settle = true;
                                    }
                                    std::thread::sleep(Duration::from_millis(30));
                                    continue;
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        "[p2p] probe UDP on {local_ip} failed unexpectedly: {err}"
                                    );
                                }
                            }
                        }
                        let retry_after = if connected_issued {
                            Duration::from_millis(2500)
                        } else {
                            Duration::from_millis(200)
                        };
                        if !connected_issued || last_connect_try.elapsed() >= retry_after {
                            let rc = wlan.connect_profile(&profile_name);
                            last_connect_try = Instant::now();
                            if rc == 0 {
                                connected_issued = true;
                            }
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    guard.cleanup();
                    bail!(
                        "timed out waiting for DHCP address in P2P subnet {kcp_ip}/24 on {iface}"
                    );
                }
                Err((rc, reason)) => {
                    clear_restore_state();
                    tracing::warn!(
                        "[p2p] WlanSetProfile failed (code={rc} reason={reason}); falling back to netsh"
                    );
                }
            }
        }

        // Fallback if wlanapi handle could not be opened.
        let ssid_owned = ssid.to_string();
        let prev_handle = std::thread::spawn(move || {
            detect_windows_wlan()
                .and_then(|info| info.connected_ssid)
                .filter(|s| s != &ssid_owned && !s.starts_with(P2P_PROFILE_PREFIX))
        });

        let xml_path: PathBuf = std::env::temp_dir().join(format!(
            "{TEMP_XML_PREFIX}{}.xml",
            uuid::Uuid::new_v4().simple()
        ));
        write_private_file_sync(&xml_path, xml.as_bytes())
            .context("write temporary WLAN profile XML")?;

        let add_res = run_netsh(&[
            "wlan",
            "add",
            "profile",
            &format!("filename={}", xml_path.display()),
            &format!("interface={iface}"),
            "user=current",
        ]);
        let _ = std::fs::remove_file(&xml_path);
        let prev_ssid = prev_handle.join().ok().flatten();

        let add_out = add_res.context("invoke netsh wlan add profile")?;
        if !add_out.status.success() {
            bail!(
                "netsh wlan add profile failed: status={:?}",
                add_out.status.code()
            );
        }

        save_restore_state(&P2pRestoreState {
            profile_name: profile_name.clone(),
            prev_profile_name: prev_ssid.clone(),
            iface: iface.to_string(),
            owner_pid: std::process::id(),
            owner_start_time: process_creation_time(std::process::id()).unwrap_or(0),
        });

        let mut guard = P2pProfileGuard {
            iface: iface.to_string(),
            profile_name: profile_name.clone(),
            prev_ssid,
            cleaned: false,
        };

        let mut connected_issued = false;
        let mut last_connect_try = Instant::now() - Duration::from_secs(5);
        let mut logged_settle = false;
        let is_standard_p2p = kcp_ip.octets()[..3] == [192, 168, 49];
        while Instant::now() < deadline {
            let candidate_ip = if is_standard_p2p || connected_issued {
                find_p2p_local_ip(iface, kcp_ip, client_ip)
            } else {
                None
            };
            if let Some(local_ip) = candidate_ip {
                match probe_p2p_udp_ready(local_ip, peer_kcp) {
                    Ok(()) => {
                        tracing::info!(
                            "[p2p] joined phone GO subnet on interface={iface} local_ip={local_ip} peer_kcp={kcp_ip}"
                        );
                        return Ok((local_ip, guard));
                    }
                    Err(err) if is_addr_not_ready(&err) => {
                        if !logged_settle {
                            tracing::debug!(
                                "[p2p] waiting for P2P local IP {local_ip} on {iface} to settle: {err}"
                            );
                            logged_settle = true;
                        }
                        std::thread::sleep(Duration::from_millis(40));
                        continue;
                    }
                    Err(err) => {
                        tracing::debug!("[p2p] probe UDP on {local_ip} failed unexpectedly: {err}");
                    }
                }
            }
            let retry_after = if connected_issued {
                Duration::from_millis(2500)
            } else {
                Duration::from_millis(350)
            };
            if !connected_issued || last_connect_try.elapsed() >= retry_after {
                let conn = run_netsh(&[
                    "wlan",
                    "connect",
                    &format!("name={profile_name}"),
                    &format!("interface={iface}"),
                ]);
                last_connect_try = Instant::now();
                if let Ok(out) = conn
                    && out.status.success()
                {
                    connected_issued = true;
                }
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        guard.cleanup();
        bail!("timed out waiting for DHCP address in P2P subnet {kcp_ip}/24 on {iface}");
    }

    async fn handle_offer(
        session: &Session,
        full: u32,
        offer: UpgradeOffer,
        iface: String,
        own_mac: String,
        timeout: Duration,
    ) -> Result<()> {
        if !offer.medium.is_p2p() {
            return Ok(());
        }
        validate_p2p_offer(&offer)?;
        if super::JOIN_IN_PROGRESS
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            bail!("another P2P SoftAP join is already in progress");
        }
        struct JoinSlotGuard;
        impl Drop for JoinSlotGuard {
            fn drop(&mut self) {
                super::JOIN_IN_PROGRESS.store(false, std::sync::atomic::Ordering::Release);
            }
        }
        struct P2pJoinLease {
            guard: P2pProfileGuard,
            _busy: super::P2pBusyGuard,
            _slot: JoinSlotGuard,
        }
        let join_slot = JoinSlotGuard;
        let busy_guard = super::P2pBusyGuard::enter();
        let deadline = Instant::now() + timeout;
        let ssid = offer.wifi.ssid.clone();
        let password = offer.wifi.password.clone();
        let kcp_ip = offer.wifi.kcp_ip;
        let kcp_port = offer.wifi.kcp_port;
        let client_ip = offer.wifi.client_ip;
        let server_id = offer.server_id.clone();

        tracing::info!(
            "[p2p] joining phone GO ch={} via interface={iface}",
            offer.wifi.channel
        );
        tracing::debug!("[p2p] joining phone GO details ssid={ssid} kcp={kcp_ip}:{kcp_port}");

        // Move `busy_guard` and `join_slot` into the blocking task so cancelling `handle_offer`
        // cannot release `JOIN_IN_PROGRESS` while `join_softap_blocking` is still executing.
        let (local_ip, mut lease) = tokio::task::spawn_blocking(move || {
            let res = join_softap_blocking(
                &iface, &ssid, &password, kcp_ip, kcp_port, client_ip, deadline,
            );
            res.map(|(ip, guard)| {
                (
                    ip,
                    P2pJoinLease {
                        guard,
                        _busy: busy_guard,
                        _slot: join_slot,
                    },
                )
            })
        })
        .await
        .context("P2P join worker panicked")??;

        let peer_addr = SocketAddr::from((kcp_ip, kcp_port));
        let socket = match bind_and_connect_p2p_socket(local_ip, peer_addr, deadline).await {
            Ok(sock) => sock,
            Err(e) => {
                let _ = tokio::task::spawn_blocking(move || {
                    lease.guard.cleanup();
                    drop(lease);
                })
                .await;
                return Err(e);
            }
        };
        let tunnel_port = socket.local_addr().ok().map(|a| a.port());
        let introduction = upgrade::introduction(
            session.account().short_id().as_bytes(),
            &server_id,
            &own_mac,
            offer.medium,
        );
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(4));

        if let Err(e) = session
            .upgrade_physical(UpgradePhysicalParams {
                io: PhysicalIo {
                    socket,
                    peer: SocketAddr::from((kcp_ip, kcp_port)),
                    incoming: None,
                },
                medium: MEDIUM_P2P,
                full,
                introduction,
                tunnel_port,
                local: local_ip,
                peer: kcp_ip,
                timeout: remaining,
            })
            .await
        {
            let _ = session.cancel_link_upgrade(full).await;
            let _ = tokio::task::spawn_blocking(move || {
                lease.guard.cleanup();
                drop(lease);
            })
            .await;
            return Err(e.context("attach secondary P2P physical link"));
        }

        tracing::info!(
            "[p2p] session={} secondary P2P link active",
            session.log_id()
        );
        tracing::debug!(
            "[p2p] session={} secondary P2P link endpoints: {local_ip} -> {kcp_ip}:{kcp_port}",
            session.log_id()
        );

        // Keep temporary WLAN association alive while secondary Direct link is active;
        // clean up and restore previous Wi-Fi once the phone tears down P2P, session closes,
        // or the settling grace expires without ever observing `LinkKind::Direct`.
        let sess_watch = session.clone();
        let mut events = session.events();
        tokio::spawn(async move {
            let watch_started = Instant::now();
            let mut observed_direct = sess_watch.link_kind() == Some(LinkKind::Direct);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        if super::should_exit_p2p_watch(
                            sess_watch.is_closed(),
                            sess_watch.link_kind(),
                            &mut observed_direct,
                            watch_started.elapsed(),
                            super::P2P_SETTLE_GRACE,
                        ) {
                            break;
                        }
                    }
                    ev = events.recv() => match ev {
                        Ok(SessionEvent::State(SessionState::Active { kind })) => {
                            if super::should_exit_p2p_watch(
                                false,
                                Some(kind),
                                &mut observed_direct,
                                watch_started.elapsed(),
                                super::P2P_SETTLE_GRACE,
                            ) {
                                break;
                            }
                        }
                        Ok(SessionEvent::Disconnected(_))
                        | Err(broadcast::error::RecvError::Closed) => break,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        _ => {}
                    }
                }
            }
            let _ = tokio::task::spawn_blocking(move || {
                lease.guard.cleanup();
                drop(lease);
            })
            .await;
        });

        Ok(())
    }

    pub fn spawn_inbound_p2p_handler(
        session: Session,
        wlan_iface: String,
        own_mac: String,
    ) -> tokio::task::JoinHandle<()> {
        let mut events = session.events();
        tokio::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(SessionEvent::LinkUpgrade {
                        full,
                        outgoing: false,
                        frame,
                        ..
                    }) => match UpgradeOffer::decode(&frame) {
                        Ok(Some(offer)) if offer.medium.is_p2p() => {
                            if let Err(err) = handle_offer(
                                &session,
                                full,
                                offer,
                                wlan_iface.clone(),
                                own_mac.clone(),
                                JOIN_TIMEOUT,
                            )
                            .await
                            {
                                tracing::warn!(
                                    "[p2p] session={} inbound P2P upgrade failed full={full}: {err:#}",
                                    session.log_id()
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(
                                "[p2p] session={} failed to decode LinkUpgrade offer full={full}: {err:#}",
                                session.log_id()
                            );
                            let _ = session.cancel_link_upgrade(full).await;
                        }
                    },
                    Ok(SessionEvent::Disconnected(_))
                    | Err(broadcast::error::RecvError::Closed) => break,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    _ => {}
                }
            }
        })
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{P2P_SETTLE_GRACE, WlanAdapterInfo, should_exit_p2p_watch};
    use crate::{
        Result,
        protocol::messages::upgrade::{self, UpgradeOffer},
        session::{LinkKind, Session, SessionEvent, SessionState, UpgradePhysicalParams},
        transport::{lan::PhysicalIo, link::MEDIUM_P2P, net_bypass},
    };
    use anyhow::{Context, bail, ensure};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        process::{Command, Output},
        sync::Arc,
        time::{Duration, Instant},
    };
    use tokio::sync::broadcast;

    const JOIN_TIMEOUT: Duration = Duration::from_secs(14);

    fn run_nmcli(args: &[&str]) -> std::io::Result<Output> {
        Command::new("nmcli").env("LC_ALL", "C").args(args).output()
    }

    pub(super) fn split_nmcli_terse_fields(line: &str) -> Vec<String> {
        let mut fields = Vec::new();
        let mut cur = String::new();
        let mut escaped = false;
        for ch in line.chars() {
            if escaped {
                cur.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == ':' {
                fields.push(std::mem::take(&mut cur));
            } else {
                cur.push(ch);
            }
        }
        fields.push(cur);
        fields
    }

    pub(super) fn parse_nmcli_wifi_device(output: &str) -> Option<String> {
        let mut fallback: Option<String> = None;
        for line in output.lines() {
            let fields = split_nmcli_terse_fields(line.trim());
            if fields.len() < 3 {
                continue;
            }
            let dev = fields[0].trim();
            let dev_type = fields[1].trim();
            let state = fields[2].trim();
            if dev.is_empty() || dev_type != "wifi" {
                continue;
            }
            if state == "unavailable" || state == "unmanaged" {
                continue;
            }
            if state == "connected" {
                return Some(dev.to_string());
            }
            if fallback.is_none() {
                fallback = Some(dev.to_string());
            }
        }
        fallback
    }

    pub(super) fn parse_nmcli_active_wifi_uuid(output: &str, iface: &str) -> Option<String> {
        for line in output.lines() {
            let fields = split_nmcli_terse_fields(line.trim());
            if fields.len() < 3 {
                continue;
            }
            let uuid = fields[0].trim();
            let conn_type = fields[1].trim();
            let dev = fields[2].trim();
            if !uuid.is_empty() && conn_type == "802-11-wireless" && dev == iface {
                return Some(uuid.to_string());
            }
        }
        None
    }

    fn read_iface_mac(iface: &str) -> Option<String> {
        let path = format!("/sys/class/net/{iface}/address");
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let mac = raw.trim().to_ascii_lowercase();
            if mac.len() == 17 && mac != "00:00:00:00:00:00" {
                return Some(mac);
            }
        }
        let out = run_nmcli(&["-g", "GENERAL.HWADDR", "device", "show", iface]).ok()?;
        if !out.status.success() {
            return None;
        }
        let mac = String::from_utf8_lossy(&out.stdout)
            .trim()
            .replace("\\:", ":")
            .to_ascii_lowercase();
        if mac.len() == 17 && mac != "00:00:00:00:00:00" {
            Some(mac)
        } else {
            None
        }
    }

    fn current_wifi_connection_uuid(iface: &str) -> Option<String> {
        let out = run_nmcli(&[
            "-t",
            "-f",
            "UUID,TYPE,DEVICE",
            "connection",
            "show",
            "--active",
        ])
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        parse_nmcli_active_wifi_uuid(&text, iface)
    }

    pub fn cleanup_stale_p2p_state() {
        let Ok(out) = run_nmcli(&["-t", "-f", "UUID,NAME", "connection", "show"]) else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let fields = split_nmcli_terse_fields(line.trim());
            if fields.len() >= 2 && fields[1].starts_with("mi-p2p-") {
                tracing::info!("[p2p] removing stale NetworkManager profile={}", fields[1]);
                let _ = run_nmcli(&["connection", "delete", "uuid", &fields[0]]);
            }
        }
    }

    pub fn detect_windows_wlan() -> Option<WlanAdapterInfo> {
        static CLEANED_STALE: std::sync::Once = std::sync::Once::new();
        CLEANED_STALE.call_once(cleanup_stale_p2p_state);
        let out = run_nmcli(&["-t", "-f", "DEVICE,TYPE,STATE", "device"]).ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let iface = parse_nmcli_wifi_device(&text)?;
        let mac = read_iface_mac(&iface)?;
        let connected_ssid = current_wifi_connection_uuid(&iface);
        Some(WlanAdapterInfo {
            interface_name: iface,
            mac_address: mac,
            connected_ssid,
        })
    }

    struct LinuxP2pProfileGuard {
        iface: String,
        temp_conn_name: String,
        prev_conn_uuid: Option<String>,
        cleaned: bool,
    }

    impl LinuxP2pProfileGuard {
        fn cleanup(&mut self) {
            if self.cleaned {
                return;
            }
            self.cleaned = true;
            tracing::info!(
                "[p2p] cleaning up temporary NetworkManager profile={} iface={} restore_uuid={:?}",
                self.temp_conn_name,
                self.iface,
                self.prev_conn_uuid
            );
            let _ = run_nmcli(&["connection", "delete", "id", &self.temp_conn_name]);
            if let Some(ref prev_uuid) = self.prev_conn_uuid {
                let res = run_nmcli(&[
                    "-w",
                    "15",
                    "connection",
                    "up",
                    "uuid",
                    prev_uuid,
                    "ifname",
                    &self.iface,
                ]);
                match res {
                    Ok(out) if out.status.success() => {
                        tracing::info!("[p2p] restored previous Wi-Fi connection uuid={prev_uuid}");
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        tracing::warn!(
                            "[p2p] failed to restore previous Wi-Fi connection uuid={prev_uuid}: {}",
                            stderr.trim()
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            "[p2p] failed to invoke nmcli to restore Wi-Fi uuid={prev_uuid}: {e}"
                        );
                    }
                }
            }
        }
    }

    impl Drop for LinuxP2pProfileGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    fn find_p2p_local_ip(
        iface: &str,
        kcp_ip: Ipv4Addr,
        client_ip: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        let ifaces = if_addrs::get_if_addrs().ok()?;
        let prefix = kcp_ip.octets();
        if let Some(exact) = client_ip {
            for i in &ifaces {
                if i.name == iface
                    && let std::net::IpAddr::V4(v4) = i.ip()
                    && v4 == exact
                {
                    return Some(v4);
                }
            }
        }
        for i in &ifaces {
            if i.name == iface
                && let std::net::IpAddr::V4(v4) = i.ip()
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && v4.octets()[..3] == prefix[..3]
            {
                return Some(v4);
            }
        }
        None
    }

    fn join_softap_blocking(
        iface: &str,
        ssid: &str,
        password: &str,
        kcp_ip: Ipv4Addr,
        client_ip: Option<Ipv4Addr>,
        deadline: Instant,
    ) -> Result<(Ipv4Addr, LinuxP2pProfileGuard)> {
        ensure!(
            !ssid.is_empty() && ssid.len() <= 32,
            "invalid P2P SSID length"
        );
        ensure!(!password.is_empty(), "empty P2P passphrase");

        let prev_conn_uuid = current_wifi_connection_uuid(iface);
        let temp_conn_name = format!("mi-p2p-{}", uuid::Uuid::new_v4().simple());

        if let Ok(out) = run_nmcli(&["device", "wifi", "rescan", "ifname", iface, "ssid", ssid])
            && !out.status.success()
        {
            let _ = run_nmcli(&["device", "wifi", "rescan", "ifname", iface]);
        }

        let add_out = run_nmcli(&[
            "connection",
            "add",
            "type",
            "wifi",
            "con-name",
            &temp_conn_name,
            "ifname",
            iface,
            "ssid",
            ssid,
            "--",
            "connection.autoconnect",
            "no",
            "wifi-sec.key-mgmt",
            "wpa-psk",
            "wifi-sec.psk",
            password,
            "ipv4.method",
            "auto",
            "ipv4.never-default",
            "yes",
            "ipv6.method",
            "ignore",
        ])
        .context("invoke nmcli connection add")?;

        if !add_out.status.success() {
            let stderr = String::from_utf8_lossy(&add_out.stderr);
            bail!(
                "nmcli connection add failed (status={:?}): {}",
                add_out.status.code(),
                stderr.trim()
            );
        }

        let mut guard = LinuxP2pProfileGuard {
            iface: iface.to_string(),
            temp_conn_name: temp_conn_name.clone(),
            prev_conn_uuid,
            cleaned: false,
        };

        let mut last_err = String::new();
        let mut last_rescan = Instant::now();
        let mut issued_connect = false;
        while Instant::now() < deadline {
            if issued_connect && let Some(local_ip) = find_p2p_local_ip(iface, kcp_ip, client_ip) {
                tracing::info!(
                    "[p2p] joined phone GO subnet via nmcli interface={iface} local_ip={local_ip} peer_kcp={kcp_ip}"
                );
                return Ok((local_ip, guard));
            }
            let wait_secs = deadline
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1)
                .to_string();
            issued_connect = true;
            match run_nmcli(&[
                "-w",
                &wait_secs,
                "connection",
                "up",
                "id",
                &temp_conn_name,
                "ifname",
                iface,
            ]) {
                Ok(out) if out.status.success() => {
                    for _ in 0..20 {
                        if let Some(local_ip) = find_p2p_local_ip(iface, kcp_ip, client_ip) {
                            tracing::info!(
                                "[p2p] joined phone GO subnet via nmcli interface={iface} local_ip={local_ip} peer_kcp={kcp_ip}"
                            );
                            return Ok((local_ip, guard));
                        }
                        if Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
                Ok(out) => {
                    last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if last_rescan.elapsed() >= Duration::from_secs(3) {
                        let _ =
                            run_nmcli(&["device", "wifi", "rescan", "ifname", iface, "ssid", ssid]);
                        last_rescan = Instant::now();
                    }
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }

        guard.cleanup();
        if last_err.is_empty() {
            bail!("timed out waiting for DHCP address in P2P subnet {kcp_ip}/24 on {iface}");
        } else {
            bail!("timed out joining P2P SoftAP on {iface} (subnet {kcp_ip}/24): {last_err}");
        }
    }

    async fn handle_offer(
        session: &Session,
        full: u32,
        offer: UpgradeOffer,
        iface: String,
        own_mac: String,
        timeout: Duration,
    ) -> Result<()> {
        if !offer.medium.is_p2p() {
            return Ok(());
        }
        // Serialize WLAN SoftAP join/restore across concurrent sessions so one phone
        // cannot capture another phone's temporary `mi-p2p-*` profile as `prev_conn_uuid`.
        let Some(busy_guard) = super::P2pBusyGuard::try_enter() else {
            tracing::info!(
                "[p2p] session={} ignoring overlapping P2P offer full={full}: WLAN adapter busy",
                session.log_id()
            );
            let _ = session.cancel_link_upgrade(full).await;
            return Ok(());
        };
        let deadline = Instant::now() + timeout;
        let ssid = offer.wifi.ssid.clone();
        let password = offer.wifi.password.clone();
        let kcp_ip = offer.wifi.kcp_ip;
        let kcp_port = offer.wifi.kcp_port;
        let client_ip = offer.wifi.client_ip;
        let server_id = offer.server_id.clone();

        tracing::info!(
            "[p2p] joining phone GO ssid={ssid} ch={} kcp={kcp_ip}:{kcp_port} via interface={iface}",
            offer.wifi.channel
        );

        let (local_ip, mut guard) = tokio::task::spawn_blocking(move || {
            join_softap_blocking(&iface, &ssid, &password, kcp_ip, client_ip, deadline)
        })
        .await
        .context("P2P join worker panicked")??;

        let socket = match net_bypass::bind_udp_to_local(local_ip).await {
            Ok(sock) => Arc::new(sock),
            Err(e) => {
                let _ = tokio::task::spawn_blocking(move || guard.cleanup()).await;
                return Err(anyhow::Error::from(e).context("bind secondary P2P UDP socket"));
            }
        };
        let tunnel_port = socket.local_addr().ok().map(|a| a.port());
        let introduction = upgrade::introduction(
            session.account().short_id().as_bytes(),
            &server_id,
            &own_mac,
            offer.medium,
        );
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(4));

        if let Err(e) = session
            .upgrade_physical(UpgradePhysicalParams {
                io: PhysicalIo {
                    socket,
                    peer: SocketAddr::from((kcp_ip, kcp_port)),
                    incoming: None,
                },
                medium: MEDIUM_P2P,
                full,
                introduction,
                tunnel_port,
                local: local_ip,
                peer: kcp_ip,
                timeout: remaining,
            })
            .await
        {
            let _ = session.cancel_link_upgrade(full).await;
            let _ = tokio::task::spawn_blocking(move || guard.cleanup()).await;
            return Err(e.context("attach secondary P2P physical link"));
        }

        tracing::info!(
            "[p2p] session={} secondary P2P link active: {local_ip} -> {kcp_ip}:{kcp_port}",
            session.log_id()
        );

        let sess_watch = session.clone();
        let mut events = session.events();
        tokio::spawn(async move {
            let started = Instant::now();
            let mut observed_direct = sess_watch.link_kind() == Some(LinkKind::Direct);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        if should_exit_p2p_watch(
                            sess_watch.is_closed(),
                            sess_watch.link_kind(),
                            &mut observed_direct,
                            started.elapsed(),
                            P2P_SETTLE_GRACE,
                        ) {
                            break;
                        }
                    }
                    ev = events.recv() => match ev {
                        Ok(SessionEvent::State(SessionState::Active { kind })) => {
                            if should_exit_p2p_watch(
                                false,
                                Some(kind),
                                &mut observed_direct,
                                started.elapsed(),
                                P2P_SETTLE_GRACE,
                            ) {
                                break;
                            }
                        }
                        Ok(SessionEvent::Disconnected(_))
                        | Err(broadcast::error::RecvError::Closed) => break,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        _ => {}
                    }
                }
            }
            let _ = tokio::task::spawn_blocking(move || guard.cleanup()).await;
            drop(busy_guard);
        });

        Ok(())
    }

    pub fn spawn_inbound_p2p_handler(
        session: Session,
        wlan_iface: String,
        own_mac: String,
    ) -> tokio::task::JoinHandle<()> {
        let mut events = session.events();
        tokio::spawn(async move {
            loop {
                match events.recv().await {
                    // Intentionally handle both inbound (`outgoing: false`) and Linux
                    // outbound GC-only (`outgoing: true`) `ServerAvailable` offers.
                    Ok(SessionEvent::LinkUpgrade { full, frame, .. }) => {
                        match UpgradeOffer::decode(&frame) {
                            Ok(Some(offer)) if offer.medium.is_p2p() => {
                                if let Err(err) = handle_offer(
                                    &session,
                                    full,
                                    offer,
                                    wlan_iface.clone(),
                                    own_mac.clone(),
                                    JOIN_TIMEOUT,
                                )
                                .await
                                {
                                    tracing::warn!(
                                        "[p2p] session={} P2P upgrade failed full={full}: {err:#}",
                                        session.log_id()
                                    );
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                tracing::warn!(
                                    "[p2p] session={} failed to decode LinkUpgrade offer full={full}: {err:#}",
                                    session.log_id()
                                );
                                let _ = session.cancel_link_upgrade(full).await;
                            }
                        }
                    }
                    Ok(SessionEvent::Disconnected(_))
                    | Err(broadcast::error::RecvError::Closed) => break,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    _ => {}
                }
            }
        })
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod imp {
    use super::WlanAdapterInfo;
    use crate::session::Session;

    pub fn cleanup_stale_p2p_state() {}

    pub fn detect_windows_wlan() -> Option<WlanAdapterInfo> {
        None
    }

    pub fn spawn_inbound_p2p_handler(
        _session: Session,
        _wlan_iface: String,
        _own_mac: String,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async {})
    }
}

pub use imp::{cleanup_stale_p2p_state, detect_windows_wlan, spawn_inbound_p2p_handler};

/// Helper for tests and diagnostics.
pub const DEFAULT_P2P_JOIN_TIMEOUT: Duration = Duration::from_secs(14);

#[cfg(test)]
mod watch_tests {
    use super::*;
    use crate::session::LinkKind;

    #[test]
    fn p2p_watch_grace_exits_on_cancel_before_first_poll_and_after_direct_drop() {
        let mut observed = false;
        // Within settling grace before Direct is observed: keep waiting.
        assert!(!should_exit_p2p_watch(
            false,
            Some(LinkKind::Lan),
            &mut observed,
            Duration::from_secs(1),
            P2P_SETTLE_GRACE,
        ));
        assert!(!observed);

        // Phone cancelled before watcher ever saw Direct: exit once grace elapses.
        assert!(should_exit_p2p_watch(
            false,
            Some(LinkKind::Lan),
            &mut observed,
            P2P_SETTLE_GRACE,
            P2P_SETTLE_GRACE,
        ));

        // Direct observed: stay alive while Direct, exit immediately once reverted to Lan.
        assert!(!should_exit_p2p_watch(
            false,
            Some(LinkKind::Direct),
            &mut observed,
            Duration::from_secs(1),
            P2P_SETTLE_GRACE,
        ));
        assert!(observed);
        assert!(should_exit_p2p_watch(
            false,
            Some(LinkKind::Lan),
            &mut observed,
            Duration::from_secs(2),
            P2P_SETTLE_GRACE,
        ));

        // Closed session always exits immediately.
        let mut fresh = false;
        assert!(should_exit_p2p_watch(
            true,
            Some(LinkKind::Direct),
            &mut fresh,
            Duration::ZERO,
            P2P_SETTLE_GRACE,
        ));
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::imp::parse_wlan_interfaces;

    #[test]
    fn addr_not_ready_matches_windows_dad_and_unreachable_errors() {
        assert!(super::imp::is_addr_not_ready(&std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "not ready",
        )));
        assert!(super::imp::is_addr_not_ready(
            &std::io::Error::from_raw_os_error(10049)
        ));
        assert!(super::imp::is_addr_not_ready(
            &std::io::Error::from_raw_os_error(10051)
        ));
        assert!(!super::imp::is_addr_not_ready(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        )));
    }

    #[test]
    fn parses_english_and_disconnected_wlan() {
        let sample = "\
There is 1 interface on the system:
    Name                   : WLAN
    Description            : Realtek 8852CE WiFi 6E PCI-E NIC
    Physical address       : 9C:C7:D3:86:DE:4A
    State                  : disconnected
    Radio status           : Hardware On
                             Software On
";
        let info = parse_wlan_interfaces(sample).unwrap();
        assert_eq!(info.interface_name, "WLAN");
        assert_eq!(info.mac_address, "9c:c7:d3:86:de:4a");
        assert_eq!(info.connected_ssid, None);
    }

    #[test]
    fn wlan_api_struct_layouts_match_windows_sdk() {
        super::imp::check_wlan_struct_sizes();
    }

    #[test]
    fn parses_connected_utf8_ssid() {
        let sample = "\
    名称                   : WLAN
    物理地址               : 9c:c7:d3:86:de:4a
    状态                   : 已连接
    SSID                   : 今川金
    硬件                   : 开
    软件                   : 开
";
        let info = parse_wlan_interfaces(sample).unwrap();
        assert_eq!(info.interface_name, "WLAN");
        assert_eq!(info.connected_ssid.as_deref(), Some("今川金"));
    }

    #[test]
    fn profile_xml_separates_prefixed_profile_name_from_ssid() {
        let xml = super::imp::build_wpa2_profile_xml(
            "MiHC-P2P-DIRECT-AB-1234",
            "DIRECT-AB-1234",
            "pass&word<1>",
        );
        assert!(xml.contains("<name>MiHC-P2P-DIRECT-AB-1234</name>"));
        assert!(xml.contains("<name>DIRECT-AB-1234</name>"));
        assert!(xml.contains("pass&amp;word&lt;1&gt;"));
    }

    #[test]
    fn skip_restore_cleanup_respects_live_owner_pid_and_start_time() {
        let me = std::process::id();
        let my_start = super::imp::process_creation_time(me);
        assert!(my_start.is_some_and(|t| t != 0));
        assert!(!super::imp::should_skip_restore_cleanup(
            None,
            None,
            me,
            |_, _| true
        ));
        assert!(!super::imp::should_skip_restore_cleanup(
            Some(0),
            Some(1),
            me,
            |_, _| true
        ));
        assert!(!super::imp::should_skip_restore_cleanup(
            Some(me),
            my_start,
            me,
            |_, _| true
        ));
        assert!(super::imp::should_skip_restore_cleanup(
            Some(me + 1),
            Some(123),
            me,
            |_, _| true
        ));
        assert!(!super::imp::should_skip_restore_cleanup(
            Some(me + 1),
            Some(123),
            me,
            |_, _| false
        ));
        assert!(super::imp::is_process_alive(me, my_start));
        // Mismatched creation time simulates PID reuse by another process.
        assert!(!super::imp::is_process_alive(
            me,
            my_start.map(|t| t.saturating_add(1))
        ));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::imp::{
        parse_nmcli_active_wifi_uuid, parse_nmcli_wifi_device, split_nmcli_terse_fields,
    };

    #[test]
    fn splits_nmcli_terse_fields_with_escapes() {
        let fields = split_nmcli_terse_fields(r"aa\:bb:802-11-wireless:wlp0s20f3");
        assert_eq!(fields, vec!["aa:bb", "802-11-wireless", "wlp0s20f3"]);
    }

    #[test]
    fn picks_connected_wifi_and_skips_p2p_or_unavailable() {
        let sample = "\
enp0s31f6:ethernet:connected
wlan0:wifi:unavailable
wlan1:wifi:disconnected
p2p-dev-wlp0s20f3:wifi-p2p:disconnected
wlp0s20f3:wifi:connected
";
        assert_eq!(
            parse_nmcli_wifi_device(sample).as_deref(),
            Some("wlp0s20f3")
        );

        let only_disconnected = "\
wlan0:wifi:unavailable
wlan1:wifi:disconnected
p2p-dev-wlan1:wifi-p2p:disconnected
";
        assert_eq!(
            parse_nmcli_wifi_device(only_disconnected).as_deref(),
            Some("wlan1")
        );
    }

    #[test]
    fn extracts_active_wifi_uuid_for_matching_interface() {
        let sample = "\
3c53f1b6-1194-3826-999d-caa7f89a103b:802-3-ethernet:enp0s31f6
bfb65888-ca06-4865-b624-41f0b38a9fae:802-11-wireless:wlp0s20f3
";
        assert_eq!(
            parse_nmcli_active_wifi_uuid(sample, "wlp0s20f3").as_deref(),
            Some("bfb65888-ca06-4865-b624-41f0b38a9fae")
        );
        assert_eq!(parse_nmcli_active_wifi_uuid(sample, "wlan0"), None);
    }
}
