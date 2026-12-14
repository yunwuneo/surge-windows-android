#![cfg(target_os = "linux")]

use crate::ipc::{
    ct_mark_for, CT_MARK_CLASS_BYPASS, CT_MARK_CLASS_DIRECT, CT_MARK_CLASS_MASK,
    CT_MARK_MAGIC_PREFIX,
};
use anyhow::{bail, Context, Result};
use ipnet::Ipv4Net;
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::process::Command;

// Linux Netfilter Netlink / CTNETLINK ABI constants (from <linux/netfilter/nfnetlink*.h>).
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NFNETLINK_V0: u8 = 0;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = 0x3fff;

// enum ctattr_type
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_MARK: u16 = 8;
const CTA_ID: u16 = 12;
const CTA_ZONE: u16 = 18;

// enum ctattr_tuple
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;

// enum ctattr_ip
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;

// enum ctattr_l4proto
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_DST_PORT: u16 = 3;

const CONNTRACK_CLI_CANDIDATES: [&str; 4] = [
    "/usr/sbin/conntrack",
    "/sbin/conntrack",
    "/usr/bin/conntrack",
    "/bin/conntrack",
];

#[repr(C)]
#[derive(Clone, Copy)]
struct NfGenMsg {
    nfgen_family: u8,
    version: u8,
    res_id: u16,
}

#[derive(Debug, Clone)]
pub struct FlushFilter {
    /// Always delete all entries matching `ct_mark & 0xffff000f == 0x53500002` (DirectFallback).
    pub flush_stale_direct: bool,
    /// Also delete managed-client external entries that are unmarked (`ct_mark == 0`) or from
    /// an older non-bypass Surge epoch (ensures same-5-tuple UDP flows immediately re-enter ProxyActive).
    pub purge_managed_non_current: bool,
    pub managed_clients: Vec<Ipv4Net>,
    pub bypass_destinations: Vec<Ipv4Net>,
    pub dns_allowed: Vec<Ipv4Net>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub keep_marks: Vec<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct FlushSummary {
    pub inspected: usize,
    pub deleted: usize,
    pub method: &'static str,
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
struct ParsedCtEntry {
    raw_tuple_orig: Vec<u8>,
    raw_id: Option<Vec<u8>>,
    raw_zone: Option<Vec<u8>>,
    orig_src: Option<Ipv4Addr>,
    orig_dst: Option<Ipv4Addr>,
    #[cfg_attr(not(test), allow(dead_code))]
    proto_num: Option<u8>,
    dst_port: Option<u16>,
    ct_mark: u32,
}

impl ParsedCtEntry {
    fn matches(&self, filter: &FlushFilter) -> bool {
        if self.ct_mark != 0 && filter.keep_marks.contains(&self.ct_mark) {
            return false;
        }
        let direct_tag = ct_mark_for(0, CT_MARK_CLASS_DIRECT);
        if filter.flush_stale_direct && (self.ct_mark & CT_MARK_CLASS_MASK) == direct_tag {
            return true;
        }
        if !filter.purge_managed_non_current {
            return false;
        }
        let (Some(src), Some(dst)) = (self.orig_src, self.orig_dst) else {
            return false;
        };

        // Clean stale gateway DNS conntrack entries (redirect or DNAT) from allowed DNS sources.
        if filter.gateway_ip == Some(dst)
            && self.dst_port == Some(53)
            && filter.dns_allowed.iter().any(|net| net.contains(&src))
        {
            return true;
        }

        // Only consider managed clients' external (non-gateway, non-bypass) flows.
        if !filter.managed_clients.iter().any(|net| net.contains(&src)) {
            return false;
        }
        if filter.gateway_ip == Some(dst)
            || filter
                .bypass_destinations
                .iter()
                .any(|net| net.contains(&dst))
        {
            return false;
        }
        if self.ct_mark == 0 {
            return true;
        }
        if (self.ct_mark & 0xffff_0000) == CT_MARK_MAGIC_PREFIX {
            let class = self.ct_mark & 0x000f;
            if class != CT_MARK_CLASS_BYPASS {
                return true;
            }
        }
        false
    }
}

/// Purge stale IPv4 conntrack entries via pure-Rust `NETLINK_NETFILTER` (`NFNL_SUBSYS_CTNETLINK`).
/// Falls back to trusted `/usr/sbin/conntrack` or degrades safely (relying on Layer-1 `ct mark`
/// nftables rules) without aborting mode transitions if the kernel lacks `nf_conntrack_netlink`.
pub fn flush_conntrack_flows(filter: &FlushFilter) -> FlushSummary {
    match flush_via_ctnetlink(filter) {
        Ok(summary) => summary,
        Err(err) => {
            let cli_res = fallback_conntrack_cli(filter);
            FlushSummary {
                inspected: 0,
                deleted: cli_res.unwrap_or(0),
                method: if cli_res.is_some() {
                    "conntrack-cli-fallback"
                } else {
                    "nft-ct-mark-only"
                },
                warning: Some(format!(
                    "CTNETLINK unavailable ({err:#}); Layer-1 nftables ct mark gate still prevents direct leaks"
                )),
            }
        }
    }
}

fn open_netfilter_socket() -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&timeout as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        let rcvbuf: libc::c_int = 1024 * 1024;
        let _ = libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&rcvbuf as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = 0;
    let rc = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

fn build_ct_message(msg_type: u16, flags: u16, seq: u32, attrs: &[u8]) -> Vec<u8> {
    let hdr_len = size_of::<libc::nlmsghdr>();
    let gen_len = size_of::<NfGenMsg>();
    let total_len = hdr_len + gen_len + attrs.len();
    let mut buf = vec![0u8; total_len];

    let hdr = libc::nlmsghdr {
        nlmsg_len: total_len as u32,
        nlmsg_type: (NFNL_SUBSYS_CTNETLINK << 8) | msg_type,
        nlmsg_flags: flags,
        nlmsg_seq: seq,
        nlmsg_pid: 0,
    };
    let gen = NfGenMsg {
        nfgen_family: libc::AF_INET as u8,
        version: NFNETLINK_V0,
        res_id: 0u16.to_be(),
    };

    unsafe {
        std::ptr::copy_nonoverlapping(
            (&hdr as *const libc::nlmsghdr).cast::<u8>(),
            buf.as_mut_ptr(),
            hdr_len,
        );
        std::ptr::copy_nonoverlapping(
            (&gen as *const NfGenMsg).cast::<u8>(),
            buf.as_mut_ptr().add(hdr_len),
            gen_len,
        );
    }
    buf[hdr_len + gen_len..].copy_from_slice(attrs);
    buf
}

fn send_nl_msg(fd: &OwnedFd, msg: &[u8]) -> io::Result<()> {
    let mut dst: libc::sockaddr_nl = unsafe { zeroed() };
    dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let rc = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&dst as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if (rc as usize) != msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short netlink sendto",
        ));
    }
    Ok(())
}

fn recv_nl_packet(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let rc = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

fn flush_via_ctnetlink(filter: &FlushFilter) -> Result<FlushSummary> {
    let fd = open_netfilter_socket().context("open NETLINK_NETFILTER socket")?;
    let mut seq = 1u32;

    // 1. Dump all IPv4 conntrack entries via IPCTNL_MSG_CT_GET | NLM_F_DUMP.
    let dump_req = build_ct_message(
        IPCTNL_MSG_CT_GET,
        (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
        seq,
        &[],
    );
    send_nl_msg(&fd, &dump_req).context("send IPCTNL_MSG_CT_GET dump")?;

    let mut recv_buf = vec![0u8; 64 * 1024];
    let mut entries = Vec::new();
    let mut done = false;
    while !done {
        let n = recv_nl_packet(&fd, &mut recv_buf).context("recv CTNETLINK dump response")?;
        if n == 0 {
            break;
        }
        let mut offset = 0usize;
        while offset + size_of::<libc::nlmsghdr>() <= n {
            let hdr: libc::nlmsghdr =
                unsafe { std::ptr::read_unaligned(recv_buf.as_ptr().add(offset).cast()) };
            let msg_len = hdr.nlmsg_len as usize;
            if msg_len < size_of::<libc::nlmsghdr>() || offset + msg_len > n {
                break;
            }
            let payload = &recv_buf[offset + size_of::<libc::nlmsghdr>()..offset + msg_len];
            match hdr.nlmsg_type as i32 {
                libc::NLMSG_DONE => {
                    done = true;
                    break;
                }
                libc::NLMSG_ERROR => {
                    if payload.len() >= 4 {
                        let errno = i32::from_ne_bytes(payload[..4].try_into().unwrap());
                        if errno != 0 {
                            let os_err = io::Error::from_raw_os_error(-errno);
                            bail!("CTNETLINK dump error: {os_err}");
                        }
                    }
                    done = true;
                    break;
                }
                t if t as u16 == ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW) => {
                    if payload.len() >= size_of::<NfGenMsg>() {
                        if let Some(entry) = parse_ct_attrs(&payload[size_of::<NfGenMsg>()..]) {
                            entries.push(entry);
                        }
                    }
                }
                _ => {}
            }
            offset += nlmsg_align(msg_len);
        }
    }

    let inspected = entries.len();
    let mut deleted = 0usize;

    // 2. Delete every matching conntrack entry via IPCTNL_MSG_CT_DELETE | NLM_F_ACK.
    for entry in entries.into_iter().filter(|e| e.matches(filter)) {
        seq = seq.wrapping_add(1);
        let mut attrs = Vec::with_capacity(
            nla_align(entry.raw_tuple_orig.len())
                + entry.raw_zone.as_ref().map_or(0, |z| nla_align(z.len()))
                + entry.raw_id.as_ref().map_or(0, |id| nla_align(id.len())),
        );
        append_nla(&mut attrs, &entry.raw_tuple_orig);
        if let Some(zone) = &entry.raw_zone {
            append_nla(&mut attrs, zone);
        }
        if let Some(id) = &entry.raw_id {
            append_nla(&mut attrs, id);
        }

        let del_req = build_ct_message(
            IPCTNL_MSG_CT_DELETE,
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
            seq,
            &attrs,
        );
        send_nl_msg(&fd, &del_req).context("send IPCTNL_MSG_CT_DELETE")?;

        // Read ACK (ignore ENOENT if entry expired concurrently).
        let n = recv_nl_packet(&fd, &mut recv_buf).context("recv CTNETLINK delete ACK")?;
        if n >= size_of::<libc::nlmsghdr>() + 4 {
            let hdr: libc::nlmsghdr = unsafe { std::ptr::read_unaligned(recv_buf.as_ptr().cast()) };
            if hdr.nlmsg_type as i32 == libc::NLMSG_ERROR {
                let err_offset = size_of::<libc::nlmsghdr>();
                let errno =
                    i32::from_ne_bytes(recv_buf[err_offset..err_offset + 4].try_into().unwrap());
                if errno == 0 {
                    deleted += 1;
                } else if -errno != libc::ENOENT {
                    let os_err = io::Error::from_raw_os_error(-errno);
                    tracing::warn!(%os_err, "CTNETLINK delete entry returned error");
                }
            }
        }
    }

    Ok(FlushSummary {
        inspected,
        deleted,
        method: "ctnetlink",
        warning: None,
    })
}

fn append_nla(out: &mut Vec<u8>, raw_attr: &[u8]) {
    out.extend_from_slice(raw_attr);
    let pad = nla_align(raw_attr.len()) - raw_attr.len();
    if pad > 0 {
        out.resize(out.len() + pad, 0);
    }
}

fn iter_nlas(buf: &[u8]) -> impl Iterator<Item = (u16, &[u8], &[u8])> {
    let mut offset = 0usize;
    std::iter::from_fn(move || {
        if offset + 4 > buf.len() {
            return None;
        }
        let nla_len = u16::from_ne_bytes([buf[offset], buf[offset + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([buf[offset + 2], buf[offset + 3]]);
        if nla_len < 4 || offset + nla_len > buf.len() {
            offset = buf.len();
            return None;
        }
        let aligned = nla_align(nla_len).min(buf.len() - offset);
        let raw_attr = &buf[offset..offset + aligned];
        let payload = &buf[offset + 4..offset + nla_len];
        offset += aligned;
        Some((nla_type, payload, raw_attr))
    })
}

fn parse_ct_attrs(attrs: &[u8]) -> Option<ParsedCtEntry> {
    let mut raw_tuple_orig: Option<Vec<u8>> = None;
    let mut raw_id: Option<Vec<u8>> = None;
    let mut raw_zone: Option<Vec<u8>> = None;
    let mut orig_src: Option<Ipv4Addr> = None;
    let mut orig_dst: Option<Ipv4Addr> = None;
    let mut proto_num: Option<u8> = None;
    let mut dst_port: Option<u16> = None;
    let mut ct_mark: u32 = 0;

    for (nla_type, payload, raw_attr) in iter_nlas(attrs) {
        let kind = nla_type & NLA_TYPE_MASK;
        match kind {
            CTA_TUPLE_ORIG => {
                // Ensure the echoed attribute carries aligned raw bytes & NLA_F_NESTED.
                let mut echoed = raw_attr.to_vec();
                let nested_type = (nla_type | NLA_F_NESTED).to_ne_bytes();
                echoed[2] = nested_type[0];
                echoed[3] = nested_type[1];
                raw_tuple_orig = Some(echoed);

                for (t_type, t_payload, _) in iter_nlas(payload) {
                    match t_type & NLA_TYPE_MASK {
                        CTA_TUPLE_IP => {
                            for (ip_type, ip_payload, _) in iter_nlas(t_payload) {
                                match ip_type & NLA_TYPE_MASK {
                                    CTA_IP_V4_SRC if ip_payload.len() == 4 => {
                                        orig_src = Some(Ipv4Addr::new(
                                            ip_payload[0],
                                            ip_payload[1],
                                            ip_payload[2],
                                            ip_payload[3],
                                        ));
                                    }
                                    CTA_IP_V4_DST if ip_payload.len() == 4 => {
                                        orig_dst = Some(Ipv4Addr::new(
                                            ip_payload[0],
                                            ip_payload[1],
                                            ip_payload[2],
                                            ip_payload[3],
                                        ));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        CTA_TUPLE_PROTO => {
                            for (p_type, p_payload, _) in iter_nlas(t_payload) {
                                match p_type & NLA_TYPE_MASK {
                                    CTA_PROTO_NUM if !p_payload.is_empty() => {
                                        proto_num = Some(p_payload[0]);
                                    }
                                    CTA_PROTO_DST_PORT if p_payload.len() == 2 => {
                                        dst_port =
                                            Some(u16::from_be_bytes([p_payload[0], p_payload[1]]));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            CTA_MARK if payload.len() == 4 => {
                ct_mark = u32::from_be_bytes(payload.try_into().unwrap());
            }
            CTA_ID if payload.len() == 4 => {
                raw_id = Some(raw_attr.to_vec());
            }
            CTA_ZONE if payload.len() == 2 => {
                raw_zone = Some(raw_attr.to_vec());
            }
            _ => {}
        }
    }

    Some(ParsedCtEntry {
        raw_tuple_orig: raw_tuple_orig?,
        raw_id,
        raw_zone,
        orig_src,
        orig_dst,
        proto_num,
        dst_port,
        ct_mark,
    })
}

fn fallback_conntrack_cli(filter: &FlushFilter) -> Option<usize> {
    if !filter.flush_stale_direct {
        return None;
    }
    let cli = CONNTRACK_CLI_CANDIDATES.into_iter().find(|path| {
        fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.uid() == 0 && meta.mode() & 0o111 != 0)
    })?;
    let mark_arg = format!(
        "0x{:08x}/0x{:08x}",
        ct_mark_for(0, CT_MARK_CLASS_DIRECT),
        CT_MARK_CLASS_MASK
    );
    let output = Command::new(cli)
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-D", "-f", "ipv4", "-m", &mark_arg])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let count = stdout.lines().count();
    Some(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::CT_MARK_CLASS_PROXY;

    fn pack_nla(nla_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = (4 + payload.len()) as u16;
        let aligned = nla_align(len as usize);
        let mut out = vec![0u8; aligned];
        out[0..2].copy_from_slice(&len.to_ne_bytes());
        out[2..4].copy_from_slice(&nla_type.to_ne_bytes());
        out[4..4 + payload.len()].copy_from_slice(payload);
        out
    }

    #[test]
    fn parses_ct_attributes_and_matches_stale_direct_and_unmarked_managed_flows() {
        let mut ip_attrs = Vec::new();
        ip_attrs.extend_from_slice(&pack_nla(CTA_IP_V4_SRC, &[192, 0, 2, 3]));
        ip_attrs.extend_from_slice(&pack_nla(CTA_IP_V4_DST, &[198, 18, 0, 2]));
        let mut proto_attrs = Vec::new();
        proto_attrs.extend_from_slice(&pack_nla(CTA_PROTO_NUM, &[17]));
        proto_attrs.extend_from_slice(&pack_nla(CTA_PROTO_DST_PORT, &8081u16.to_be_bytes()));

        let mut tuple_payload = Vec::new();
        tuple_payload.extend_from_slice(&pack_nla(CTA_TUPLE_IP | NLA_F_NESTED, &ip_attrs));
        tuple_payload.extend_from_slice(&pack_nla(CTA_TUPLE_PROTO | NLA_F_NESTED, &proto_attrs));

        let mark = ct_mark_for(7, CT_MARK_CLASS_DIRECT);
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&pack_nla(CTA_TUPLE_ORIG | NLA_F_NESTED, &tuple_payload));
        attrs.extend_from_slice(&pack_nla(CTA_MARK, &mark.to_be_bytes()));
        attrs.extend_from_slice(&pack_nla(CTA_ID, &0x1234_5678u32.to_be_bytes()));

        let parsed = parse_ct_attrs(&attrs).expect("valid ct entry");
        assert_eq!(parsed.orig_src, Some(Ipv4Addr::new(192, 0, 2, 3)));
        assert_eq!(parsed.orig_dst, Some(Ipv4Addr::new(198, 18, 0, 2)));
        assert_eq!(parsed.proto_num, Some(17));
        assert_eq!(parsed.dst_port, Some(8081));
        assert_eq!(parsed.ct_mark, mark);

        let filter = FlushFilter {
            flush_stale_direct: true,
            purge_managed_non_current: false,
            managed_clients: vec!["192.0.2.3/32".parse().unwrap()],
            bypass_destinations: vec!["192.0.2.0/24".parse().unwrap()],
            dns_allowed: vec!["192.0.2.3/32".parse().unwrap()],
            gateway_ip: Some(Ipv4Addr::new(192, 0, 2, 2)),
            keep_marks: vec![ct_mark_for(8, CT_MARK_CLASS_PROXY)],
        };
        assert!(parsed.matches(&filter));

        // Current epoch proxy flow is preserved.
        let mut active_proxy = parsed.clone();
        active_proxy.ct_mark = ct_mark_for(8, CT_MARK_CLASS_PROXY);
        let purge_filter = FlushFilter {
            purge_managed_non_current: true,
            ..filter.clone()
        };
        assert!(!active_proxy.matches(&purge_filter));

        // Unmarked managed flow (e.g. created during FailClosed) is purged on entering ProxyActive.
        let mut unmarked = parsed.clone();
        unmarked.ct_mark = 0;
        assert!(unmarked.matches(&purge_filter));

        // Unmanaged client flow is NEVER touched.
        let mut unmanaged = unmarked.clone();
        unmanaged.orig_src = Some(Ipv4Addr::new(192, 0, 2, 4));
        assert!(!unmanaged.matches(&purge_filter));

        // P2-1: `keep_marks` takes precedence over `flush_stale_direct` so newly created
        // current-epoch DirectFallback flows are preserved while older-epoch direct flows are purged.
        let direct_fallback_filter = FlushFilter {
            flush_stale_direct: true,
            purge_managed_non_current: true,
            keep_marks: vec![ct_mark_for(8, CT_MARK_CLASS_DIRECT)],
            ..filter.clone()
        };
        let mut current_direct = parsed.clone();
        current_direct.ct_mark = ct_mark_for(8, CT_MARK_CLASS_DIRECT);
        assert!(
            !current_direct.matches(&direct_fallback_filter),
            "current epoch DirectFallback flow must be kept via keep_marks"
        );
        let mut stale_direct = parsed.clone();
        stale_direct.ct_mark = ct_mark_for(7, CT_MARK_CLASS_DIRECT);
        assert!(
            stale_direct.matches(&direct_fallback_filter),
            "older epoch DirectFallback flow must still be purged"
        );
    }

    #[test]
    fn append_nla_zero_pads_unaligned_payloads_to_four_byte_boundary() {
        let mut out = Vec::new();
        // 5-byte unaligned raw NLA (len=5, type=1, 1-byte payload 0xAB) must be padded to 8 bytes with zeroes.
        let mut raw_unaligned = Vec::new();
        raw_unaligned.extend_from_slice(&5u16.to_ne_bytes());
        raw_unaligned.extend_from_slice(&1u16.to_ne_bytes());
        raw_unaligned.push(0xAB);
        append_nla(&mut out, &raw_unaligned);
        assert_eq!(out.len(), 8);
        assert_eq!(&out[4..8], &[0xAB, 0, 0, 0]);

        // Following 8-byte aligned NLA starts cleanly on offset 8 and parses via iter_nlas.
        let id_attr = pack_nla(CTA_ID, &0x0102_0304u32.to_be_bytes());
        append_nla(&mut out, &id_attr);
        assert_eq!(out.len(), 16);
        let parsed: Vec<u16> = iter_nlas(&out).map(|(ty, _, _)| ty).collect();
        assert_eq!(parsed, vec![1, CTA_ID]);
    }
}
