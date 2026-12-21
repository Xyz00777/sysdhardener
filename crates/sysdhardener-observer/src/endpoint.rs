//! Sockaddr endpoint capture for IP address restrictions.

#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) helpers are private to the observer crate"
)]

use std::net::{Ipv4Addr, Ipv6Addr};

fn read_bytes(pid: libc::pid_t, addr: u64, len: usize) -> Option<Vec<u8>> {
    if addr == 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let local_iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote_iov = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: len,
    };
    let nread = unsafe {
        libc::process_vm_readv(
            pid,
            std::ptr::addr_of!(local_iov),
            1,
            std::ptr::addr_of!(remote_iov),
            1,
            0,
        )
    };
    if let Ok(n) = usize::try_from(nread) {
        if n > 0 {
            buf.truncate(n);
            return Some(buf);
        }
    }
    let mut bytes = Vec::with_capacity(len);
    let mut cur = addr;
    while bytes.len() < len {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let word = unsafe {
            libc::ptrace(
                libc::PTRACE_PEEKDATA,
                pid,
                cur as *mut libc::c_void,
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        if word == -1 && unsafe { *libc::__errno_location() } != 0 {
            break;
        }
        let raw = word.to_ne_bytes();
        let remaining = len - bytes.len();
        let take = remaining.min(raw.len());
        for byte in raw.iter().take(take) {
            bytes.push(*byte);
        }
        cur += std::mem::size_of::<libc::c_long>() as u64;
    }
    (!bytes.is_empty()).then_some(bytes)
}

fn ipv4_port(bytes: &[u8]) -> Option<String> {
    let port_bytes: [u8; 2] = bytes.get(2..4)?.try_into().ok()?;
    let addr_bytes: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
    let ip = Ipv4Addr::from(addr_bytes);
    let port = u16::from_be_bytes(port_bytes);
    Some(format!("{ip}:{port}"))
}

fn ipv6_port(bytes: &[u8]) -> Option<String> {
    let port_bytes: [u8; 2] = bytes.get(2..4)?.try_into().ok()?;
    let addr_bytes: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
    let ip = Ipv6Addr::from(addr_bytes);
    let port = u16::from_be_bytes(port_bytes);
    Some(format!("[{ip}]:{port}"))
}

fn parse_endpoint(bytes: &[u8]) -> Option<String> {
    let family_bytes: [u8; 2] = bytes.get(0..2)?.try_into().ok()?;
    match u16::from_ne_bytes(family_bytes) {
        2 => ipv4_port(bytes),
        10 => ipv6_port(bytes),
        _ => None,
    }
}

/// Capture an IP endpoint suffix (` endpoint=127.0.0.1:80` or
/// ` endpoint=[::1]:80`) from a tracee sockaddr pointer. Non-IP or
/// unreadable addresses yield an empty suffix.
pub(super) fn endpoint_suffix(pid: libc::pid_t, addr: u64) -> String {
    let Some(bytes) = read_bytes(pid, addr, 28) else {
        return String::new();
    };
    parse_endpoint(&bytes).map_or_else(String::new, |endpoint| format!(" endpoint={endpoint}"))
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    reason = "fixed-length synthetic sockaddr buffers in tests"
)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_sockaddrs() {
        let mut v4 = vec![0u8; 16];
        v4[0..2].copy_from_slice(&2u16.to_ne_bytes());
        v4[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(parse_endpoint(&v4).as_deref(), Some("127.0.0.1:443"));

        let mut v6 = vec![0u8; 28];
        v6[0..2].copy_from_slice(&10u16.to_ne_bytes());
        v6[2..4].copy_from_slice(&8443u16.to_be_bytes());
        v6[23] = 1; // ::1
        assert_eq!(parse_endpoint(&v6).as_deref(), Some("[::1]:8443"));
        assert!(parse_endpoint(&[0, 0, 0]).is_none());
    }
}
