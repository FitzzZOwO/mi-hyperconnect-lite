//! Physical-NIC socket binding helpers so LAN UDP/KCP and MiExpress TCP traffic
//! bypasses transparent proxy / TUN adapters (e.g. Clash, Mihomo, sing-box, WireGuard).
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};
use tokio::net::{TcpSocket, UdpSocket};

#[cfg(target_os = "windows")]
mod imp {
    use std::{net::Ipv4Addr, os::windows::io::AsRawSocket};

    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpAddrRow {
        dw_addr: u32,
        dw_index: u32,
        dw_mask: u32,
        dw_bcast_addr: u32,
        dw_reasm_size: u32,
        unused1: u16,
        w_type: u16,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }

    /// Look up the Windows interface index (`IfIndex`) owning `local_ip`.
    pub fn interface_index_for_ipv4(local_ip: Ipv4Addr) -> Option<u32> {
        if local_ip.is_unspecified() || local_ip.is_loopback() {
            return None;
        }
        let target_nbo = u32::from_ne_bytes(local_ip.octets());
        let mut size: u32 = 0;
        // SAFETY: Passing null buffer with mutable `size` queries the required byte count.
        let rc = unsafe { GetIpAddrTable(core::ptr::null_mut(), &mut size, 0) };
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
        if !(4..=4 * 1024 * 1024).contains(&size) {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        // SAFETY: `buf` has length `size` bytes matching the writable pointer passed to Win32.
        let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr(), &mut size, 0) };
        if rc != 0 {
            return None;
        }
        let count = u32::from_ne_bytes(buf[..4].try_into().ok()?) as usize;
        let row_size = core::mem::size_of::<MibIpAddrRow>();
        let max_rows = (buf.len().saturating_sub(4)) / row_size;
        // SAFETY: `buf.len() >= 4`, so `add(4)` stays inside the allocation; rows are read unaligned.
        let rows_ptr = unsafe { buf.as_ptr().add(4) as *const MibIpAddrRow };
        for i in 0..count.min(max_rows) {
            // SAFETY: `i < max_rows` guarantees `rows_ptr.add(i)` fits within `buf`.
            let row = unsafe { core::ptr::read_unaligned(rows_ptr.add(i)) };
            if row.dw_addr == target_nbo && row.dw_index != 0 {
                return Some(row.dw_index);
            }
        }
        None
    }

    /// Force outbound packets from `socket` onto the physical interface owning `local_ip`
    /// using `IP_UNICAST_IF` (network byte order), bypassing TUN/VPN default routes.
    pub fn apply_unicast_if<S: AsRawSocket>(socket: &S, local_ip: Ipv4Addr) {
        if local_ip.is_unspecified() || local_ip.is_loopback() {
            return;
        }
        let Some(if_index) = interface_index_for_ipv4(local_ip) else {
            tracing::warn!(
                "IP_UNICAST_IF skipped: could not resolve Windows interface index for {local_ip}; traffic may follow default/proxy route"
            );
            return;
        };
        let nbo = if_index.to_be_bytes();
        let raw = socket.as_raw_socket() as usize;
        // SAFETY: `raw` is a live Winsock handle owned by `socket`, and `nbo` is a valid 4-byte buffer.
        let rc = unsafe {
            setsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                nbo.as_ptr(),
                nbo.len() as i32,
            )
        };
        if rc == 0 {
            tracing::debug!(
                "LAN socket pinned to physical if_index={if_index} ({local_ip}) via IP_UNICAST_IF"
            );
        } else {
            let err = std::io::Error::last_os_error();
            tracing::warn!(
                "IP_UNICAST_IF failed on if_index={if_index} ({local_ip}), rc={rc}, err={err}; traffic may follow default/proxy route"
            );
        }
    }

    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;

    pub fn tune_tcp_stream_buffers(stream: &tokio::net::TcpStream, size_bytes: i32) {
        let raw = stream.as_raw_socket() as usize;
        let v = size_bytes.to_ne_bytes();
        // SAFETY: `raw` is a live Winsock handle owned by `stream`, and `v` is a valid 4-byte buffer.
        unsafe {
            let _ = setsockopt(raw, SOL_SOCKET, SO_RCVBUF, v.as_ptr(), v.len() as i32);
            let _ = setsockopt(raw, SOL_SOCKET, SO_SNDBUF, v.as_ptr(), v.len() as i32);
        }
    }

    /// Return `true` when `if_index` belongs to a virtual tunnel / PPP / loopback adapter.
    pub fn is_tunnel_or_virtual_adapter_ip(local_ip: Ipv4Addr) -> bool {
        // Lightweight RFC 2544 / CGNAT proxy fake-IP quick check; adapter-type query handles renamed TUNs.
        let [a, b, ..] = local_ip.octets();
        if a == 198 && (b == 18 || b == 19) {
            return true;
        }
        let Some(if_index) = interface_index_for_ipv4(local_ip) else {
            return false;
        };
        adapter_is_non_lan(if_index)
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIfRow {
        wsz_name: [u16; 256],
        dw_index: u32,
        dw_type: u32,
        dw_mtu: u32,
        dw_speed: u32,
        dw_phys_addr_len: u32,
        b_phys_addr: [u8; 8],
        dw_admin_status: u32,
        dw_oper_status: u32,
        dw_last_change: u32,
        dw_in_octets: u32,
        dw_in_ucast_pkts: u32,
        dw_in_nucast_pkts: u32,
        dw_in_discards: u32,
        dw_in_errors: u32,
        dw_in_unknown_protos: u32,
        dw_out_octets: u32,
        dw_out_ucast_pkts: u32,
        dw_out_nucast_pkts: u32,
        dw_out_discards: u32,
        dw_out_errors: u32,
        dw_out_qlen: u32,
        dw_descr_len: u32,
        b_descr: [u8; 256],
    }

    #[cfg(test)]
    pub(super) fn check_sdk_struct_sizes() {
        assert_eq!(core::mem::size_of::<MibIpAddrRow>(), 24);
        assert_eq!(core::mem::size_of::<MibIfRow>(), 860);
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIfEntry(p_if_row: *mut MibIfRow) -> u32;
    }

    fn adapter_is_non_lan(if_index: u32) -> bool {
        const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
        const IF_TYPE_IEEE80211: u32 = 71;
        const IF_TYPE_PPP: u32 = 23;
        const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
        const IF_TYPE_TUNNEL: u32 = 131;
        const IF_TYPE_PROP_VIRTUAL: u32 = 53;
        const IF_OPER_STATUS_OPERATIONAL: u32 = 5;
        const IF_OPER_STATUS_CONNECTED: u32 = 4;

        // SAFETY: `MibIfRow` is a `#[repr(C)]` POD struct of integers and byte/u16 arrays; all zeros is valid.
        let mut row: MibIfRow = unsafe { core::mem::zeroed() };
        row.dw_index = if_index;
        // SAFETY: `row` is a valid writable `MibIfRow` initialized with `dw_index`.
        let rc = unsafe { GetIfEntry(&mut row) };
        if rc != 0 {
            return false;
        }
        // Reject explicit tunnel / PPP / loopback / proprietary-virtual adapters (catches renamed TUNs!).
        if matches!(
            row.dw_type,
            IF_TYPE_PPP | IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
        ) {
            return true;
        }
        // Also inspect ASCII adapter description (e.g. "Wintun Userspace Tunnel", "Mihomo", "TAP-Windows").
        let desc_len = (row.dw_descr_len as usize).min(row.b_descr.len());
        let desc = String::from_utf8_lossy(&row.b_descr[..desc_len]).to_ascii_lowercase();
        if desc.contains("wintun")
            || desc.contains("tap-windows")
            || desc.contains("wireguard")
            || desc.contains("clash")
            || desc.contains("mihomo")
            || desc.contains("sing-box")
            || desc.contains("singbox")
            || desc.contains("tunnel")
            || desc.contains("hyper-v")
            || desc.contains("vmware")
            || desc.contains("virtualbox")
            || desc.contains("loopback")
            || desc.contains("bluetooth")
            || desc.contains("npcap")
            || desc.contains("vpn")
        {
            return true;
        }
        // Reject down interfaces.
        if !matches!(
            row.dw_oper_status,
            IF_OPER_STATUS_CONNECTED | IF_OPER_STATUS_OPERATIONAL
        ) {
            return true;
        }
        // Keep Ethernet (6) and Wi-Fi (71); filter out unknown exotic virtual types.
        !matches!(row.dw_type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::{ffi::CString, net::Ipv4Addr, os::fd::AsRawFd};

    const SOL_SOCKET: i32 = 1;
    const SO_BINDTODEVICE: i32 = 25;

    unsafe extern "C" {
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: u32,
        ) -> i32;
    }

    fn interface_for_ipv4(local_ip: Ipv4Addr) -> Option<(String, Option<u32>)> {
        if local_ip.is_unspecified() || local_ip.is_loopback() {
            return None;
        }
        let ifaces = if_addrs::get_if_addrs().ok()?;
        for iface in ifaces {
            if let std::net::IpAddr::V4(v4) = iface.ip()
                && v4 == local_ip
            {
                return Some((iface.name, iface.index));
            }
        }
        None
    }

    pub fn interface_index_for_ipv4(local_ip: Ipv4Addr) -> Option<u32> {
        interface_for_ipv4(local_ip).and_then(|(_, idx)| idx)
    }

    /// Pin sockets on Linux to the interface owning `local_ip` using `SO_BINDTODEVICE`
    /// (unprivileged since Linux 5.7). Keeps Ethernet sessions alive when Wi-Fi switches
    /// to a P2P SoftAP and bypasses TUN proxy policy routes.
    pub fn apply_unicast_if<S: AsRawFd>(socket: &S, local_ip: Ipv4Addr) {
        let Some((name, _)) = interface_for_ipv4(local_ip) else {
            return;
        };
        let Ok(c_name) = CString::new(name.as_str()) else {
            return;
        };
        let bytes = c_name.as_bytes_with_nul();
        // SAFETY: `socket.as_raw_fd()` is a valid open socket owned by the caller,
        // and `bytes` is a valid NUL-terminated buffer live for the duration of `setsockopt`.
        let rc = unsafe {
            setsockopt(
                socket.as_raw_fd(),
                SOL_SOCKET,
                SO_BINDTODEVICE,
                bytes.as_ptr().cast(),
                bytes.len() as u32,
            )
        };
        if rc == 0 {
            tracing::debug!(
                "LAN socket pinned to physical interface={name} ({local_ip}) via SO_BINDTODEVICE"
            );
        } else {
            tracing::warn!(
                "SO_BINDTODEVICE failed on interface={name} ({local_ip}): {}",
                std::io::Error::last_os_error()
            );
        }
    }

    pub fn tune_tcp_stream_buffers(_stream: &tokio::net::TcpStream, _size_bytes: i32) {}

    pub fn is_tunnel_or_virtual_adapter_ip(local_ip: Ipv4Addr) -> bool {
        let [a, b, ..] = local_ip.octets();
        a == 198 && (b == 18 || b == 19)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod imp {
    use std::net::Ipv4Addr;

    pub fn interface_index_for_ipv4(_local_ip: Ipv4Addr) -> Option<u32> {
        None
    }

    pub fn apply_unicast_if<S>(_socket: &S, _local_ip: Ipv4Addr) {}

    pub fn tune_tcp_stream_buffers(_stream: &tokio::net::TcpStream, _size_bytes: i32) {}

    pub fn is_tunnel_or_virtual_adapter_ip(local_ip: Ipv4Addr) -> bool {
        let [a, b, ..] = local_ip.octets();
        a == 198 && (b == 18 || b == 19)
    }
}

pub use imp::{interface_index_for_ipv4, is_tunnel_or_virtual_adapter_ip, tune_tcp_stream_buffers};

/// Bind an IPv4 UDP socket to `local_ip:0` and pin outbound routing to that physical NIC
/// (bypassing Clash/Mihomo/sing-box TUN routes on Windows).
pub async fn bind_udp_to_local(local_ip: Ipv4Addr) -> io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind((local_ip, 0))?;
    std_sock.set_nonblocking(true)?;
    imp::apply_unicast_if(&std_sock, local_ip);
    UdpSocket::from_std(std_sock)
}

/// Create an IPv4 TCP socket with large transfer buffers, pinned to `local_ip`'s physical NIC
/// (bypassing Clash/Mihomo/sing-box TUN routes on Windows), bound to `local_ip:0`.
pub fn bind_tcp_to_local(local_ip: Ipv4Addr) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    if !local_ip.is_unspecified() && !local_ip.is_loopback() {
        imp::apply_unicast_if(&socket, local_ip);
    }
    socket.bind(SocketAddr::from((local_ip, 0)))?;
    Ok(socket)
}

/// Check if an IPv4 address belongs to RFC 2544 fake-IP pool (`198.18.0.0/15`), used by
/// local transparent proxies such as Clash/Mihomo/sing-box.
pub fn is_fake_ip_proxy(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_detection_matches_rfc2544_only() {
        assert!(is_fake_ip_proxy(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip_proxy(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip_proxy(Ipv4Addr::new(192, 168, 5, 7)));
        assert!(!is_fake_ip_proxy(Ipv4Addr::new(198, 20, 0, 1)));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_iphlpapi_struct_sizes_match_sdk() {
        // Verify ABI struct layouts match <ipmib.h> / <ifmib.h> on Windows.
        imp::check_sdk_struct_sizes();
    }

    #[tokio::test]
    async fn bind_udp_and_tcp_to_loopback_succeed() {
        let udp = bind_udp_to_local(Ipv4Addr::LOCALHOST).await.unwrap();
        assert_ne!(udp.local_addr().unwrap().port(), 0);
        let tcp = bind_tcp_to_local(Ipv4Addr::LOCALHOST).unwrap();
        assert_ne!(tcp.local_addr().unwrap().port(), 0);
    }
}
