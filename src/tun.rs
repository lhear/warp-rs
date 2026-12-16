//! Linux TUN device with a deliberately narrow network footprint.
//!
//! Creating the tunnel assigns only the interface's own `/32` and `/128`
//! addresses and brings the link up. No address, route, or DNS setting outside
//! this interface is modified. When the mixed proxy is enabled, a private
//! routing table is installed and selected **only** by `SO_MARK` sockets opened
//! by this process; the main table and every other process stay untouched.

use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::BytesMut;
use tokio::io::unix::AsyncFd;

/// Table and priority used exclusively for this process's marked proxy sockets.
pub const POLICY_TABLE: u32 = 51_888;
/// Must sort before the main table's rule 32766 so marked sockets are routed
/// through the private table even when both IPv4 and IPv6 main defaults exist.
pub const POLICY_PRIORITY: u32 = 10_000;
pub const POLICY_MARK: u32 = 0x5752_5001;

const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
const IFF_VNET_HDR: i16 = 0x4000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFNAMSIZ: usize = 16;
/// Size of Linux's default `struct virtio_net_hdr` when IFF_VNET_HDR is set.
pub const VNET_HDR_LEN: usize = 10;

#[repr(C, align(8))]
struct IfReq([u8; 40]);

fn open_tun(requested_name: &str, vnet_header: bool) -> io::Result<(OwnedFd, String)> {
    let path = CString::new("/dev/net/tun").expect("static string has no NUL");
    // SAFETY: standard libc open with a valid NUL-terminated path and flags.
    let raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // Take ownership immediately so every error path closes the fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let name_bytes = requested_name.as_bytes();
    if name_bytes.len() >= IFNAMSIZ || name_bytes.contains(&0) || requested_name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TUN interface name {requested_name:?}"),
        ));
    }
    let mut request = IfReq([0u8; 40]);
    request.0[..name_bytes.len()].copy_from_slice(name_bytes);
    let flags = (IFF_TUN | IFF_NO_PI | if vnet_header { IFF_VNET_HDR } else { 0 }).to_ne_bytes();
    request.0[IFNAMSIZ..IFNAMSIZ + 2].copy_from_slice(&flags);

    // SAFETY: TUNSETIFF expects a pointer to struct ifreq (40 bytes on Linux).
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, request.0.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let used_name = request.0[..IFNAMSIZ]
        .split(|b| *b == 0)
        .next()
        .unwrap_or_default();
    let used_name = String::from_utf8_lossy(used_name).into_owned();
    if used_name.is_empty() {
        return Err(io::Error::other("kernel returned an empty TUN name"));
    }
    Ok((fd, used_name))
}

fn ip(args: &[&str]) -> io::Result<()> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("failed to execute `ip`: {e}")))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!(
        "`ip {}` exited with {}: {}",
        args.join(" "),
        output.status,
        stderr.trim()
    )))
}

fn ignore_if_fails(args: &[&str]) {
    let _ = ip(args);
}

struct PolicyRoutes {
    interface: String,
}

impl PolicyRoutes {
    fn install(interface: &str) -> Result<Self> {
        Self::remove_stale();
        let mark = format!("0x{POLICY_MARK:08x}");
        let table = POLICY_TABLE.to_string();
        let routes = (|| -> io::Result<()> {
            ip(&[
                "-4", "route", "replace", "default", "dev", interface, "table", &table,
            ])?;
            ip(&[
                "-6", "route", "replace", "default", "dev", interface, "table", &table,
            ])
        })();
        if let Err(err) = routes {
            Self::remove_stale();
            return Err(err).context("failed to install private proxy routes");
        }

        // Pick the first priority below the main table at which both families
        // can be installed; avoids clobbering unrelated administrator rules.
        for candidate in POLICY_PRIORITY..POLICY_PRIORITY + 32 {
            let priority = candidate.to_string();
            let v4 = ip(&[
                "-4", "rule", "add", "priority", &priority, "fwmark", &mark, "lookup", &table,
            ]);
            if v4.is_err() {
                continue;
            }
            let v6 = ip(&[
                "-6", "rule", "add", "priority", &priority, "fwmark", &mark, "lookup", &table,
            ]);
            if v6.is_ok() {
                return Ok(Self {
                    interface: interface.to_owned(),
                });
            }
            // Roll back only the IPv4 rule before trying the next priority.
            ignore_if_fails(&["-4", "rule", "del", "fwmark", &mark, "lookup", &table]);
        }
        Self::remove_stale();
        bail!(
            "failed to install private proxy policy rules at priorities {POLICY_PRIORITY}..{}",
            POLICY_PRIORITY + 31
        )
    }

    fn remove_stale() {
        let table = POLICY_TABLE.to_string();
        let mark = format!("0x{POLICY_MARK:08x}");
        for family in ["-4", "-6"] {
            // Match both fwmark and table, so another process's rule (even at
            // the same priority) can never be removed.
            ignore_if_fails(&[family, "rule", "del", "fwmark", &mark, "lookup", &table]);
            ignore_if_fails(&[family, "route", "flush", "table", &table]);
        }
    }
}

impl Drop for PolicyRoutes {
    fn drop(&mut self) {
        let _ = &self.interface;
        Self::remove_stale();
    }
}

pub struct TunDevice {
    name: String,
    mtu: usize,
    vnet_header: bool,
    // Declared before `fd`: rules are removed first on drop, then the last fd
    // closes and the kernel deletes the non-persistent interface.
    _policy: Option<PolicyRoutes>,
    fd: AsyncFd<OwnedFd>,
}

impl std::fmt::Debug for TunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunDevice")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .field("vnet_header", &self.vnet_header)
            .field("policy_routes", &self._policy.is_some())
            .finish()
    }
}

impl TunDevice {
    /// Create and configure the TUN interface. `proxy_policy` installs the
    /// process-private fwmark table needed by this binary's own upstream
    /// sockets; it does not affect routes of any other traffic.
    pub fn create(
        requested_name: &str,
        mtu: usize,
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        proxy_policy: bool,
        gso_write: bool,
    ) -> Result<Self> {
        if !(576..=65_535).contains(&mtu) {
            bail!("TUN MTU {mtu} is outside the supported range");
        }
        let (fd, name) = open_tun(requested_name, gso_write).with_context(|| {
            format!("failed to create TUN device {requested_name:?} (need root or CAP_NET_ADMIN)")
        })?;
        let mtu_s = mtu.to_string();
        ip(&["link", "set", "dev", &name, "mtu", &mtu_s])
            .with_context(|| format!("failed to set MTU on {name}"))?;
        let v4 = format!("{ipv4}/32");
        ip(&["addr", "replace", &v4, "dev", &name])
            .with_context(|| format!("failed to assign {v4} to {name}"))?;
        let v6 = format!("{ipv6}/128");
        ip(&["-6", "addr", "replace", &v6, "dev", &name, "nodad"])
            .with_context(|| format!("failed to assign {v6} to {name}"))?;
        ip(&["link", "set", "dev", &name, "up"])
            .with_context(|| format!("failed to bring {name} up"))?;

        if proxy_policy {
            configure_proxy_rp_filter(&name)?;
        }

        let policy = if proxy_policy {
            Some(PolicyRoutes::install(&name)?)
        } else {
            None
        };

        #[allow(deprecated)]
        let fd = AsyncFd::new(fd).context("failed to register TUN fd with tokio")?;
        Ok(Self {
            name,
            mtu,
            vnet_header: gso_write,
            _policy: policy,
            fd,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn vnet_header(&self) -> bool {
        self.vnet_header
    }

    /// Append one raw IP packet into the spare capacity of `buf`.
    ///
    /// The caller writes its MASQUE prefix first, so this performs a single
    /// read directly into the eventual send allocation (no intermediate
    /// packet copy and no zeroing of the buffer).
    pub async fn read_packet_into(&self, buf: &mut BytesMut) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            let outcome = guard.try_io(|inner| {
                let old_len = buf.len();
                let (spare_ptr, spare_len) = {
                    let spare = buf.spare_capacity_mut();
                    (spare.as_mut_ptr().cast::<libc::c_void>(), spare.len())
                };
                if spare_len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "no spare capacity for a TUN packet",
                    ));
                }
                if self.vnet_header {
                    // readv separates the 10-byte zero virtio_net_hdr into a
                    // stack buffer from the raw IP packet read straight into
                    // the eventual MASQUE datagram allocation. No memmove.
                    let mut vnet = [0u8; VNET_HDR_LEN];
                    let mut iov = [
                        libc::iovec {
                            iov_base: vnet.as_mut_ptr().cast::<libc::c_void>(),
                            iov_len: VNET_HDR_LEN,
                        },
                        libc::iovec {
                            iov_base: spare_ptr,
                            iov_len: spare_len,
                        },
                    ];
                    // SAFETY: iovecs reference valid writable storage and the
                    // readv is bounded by their lengths.
                    let n =
                        unsafe { libc::readv(inner.get_ref().as_raw_fd(), iov.as_mut_ptr(), 2) };
                    if n < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TUN device returned EOF",
                        ));
                    }
                    let n = n as usize;
                    if n <= VNET_HDR_LEN || vnet[1] != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed or unexpected GSO virtio_net_hdr from TUN",
                        ));
                    }
                    let payload_len = n - VNET_HDR_LEN;
                    unsafe {
                        buf.set_len(old_len + payload_len);
                    }
                    return Ok(payload_len);
                }
                // SAFETY: the kernel writes at most `spare.len()` bytes into
                // the uninitialized tail; on success only those bytes are exposed.
                let n = unsafe { libc::read(inner.get_ref().as_raw_fd(), spare_ptr, spare_len) };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN device returned EOF",
                    ));
                }
                let n = n as usize;
                unsafe {
                    buf.set_len(old_len + n);
                }
                Ok(n)
            });
            match outcome {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write exactly one raw IP packet to the kernel.
    pub async fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() {
            return Ok(());
        }
        loop {
            let mut guard = self.fd.writable().await?;
            let outcome = guard.try_io(|inner| {
                if self.vnet_header {
                    // Plain IP packet (no GSO) with a zeroed virtio header;
                    // writev avoids copying the packet to prepend the 10 bytes.
                    let header = [0u8; VNET_HDR_LEN];
                    let iov = [
                        libc::iovec {
                            iov_base: header.as_ptr() as *mut libc::c_void,
                            iov_len: header.len(),
                        },
                        libc::iovec {
                            iov_base: packet.as_ptr() as *mut libc::c_void,
                            iov_len: packet.len(),
                        },
                    ];
                    // SAFETY: iovecs point to valid memory for this syscall.
                    let n = unsafe { libc::writev(inner.get_ref().as_raw_fd(), iov.as_ptr(), 2) };
                    let expected = VNET_HDR_LEN + packet.len();
                    if n < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if n as usize != expected {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("short TUN writev: {n} of {expected} bytes"),
                        ));
                    }
                    return Ok(());
                }
                // SAFETY: `packet` is a valid slice for the duration of write.
                let n = unsafe {
                    libc::write(
                        inner.get_ref().as_raw_fd(),
                        packet.as_ptr().cast::<libc::c_void>(),
                        packet.len(),
                    )
                };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                if n as usize != packet.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("short TUN write: {n} of {} bytes", packet.len()),
                    ));
                }
                Ok(())
            });
            match outcome {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write one already-framed virtio_net_hdr + aggregated GSO TCP packet to
    /// the TUN in a single syscall. The kernel splits it into normal MTU-sized
    /// segments and injects them through the local TCP stack.
    pub async fn write_gso_frame(&self, frame: &[u8]) -> io::Result<()> {
        if !self.vnet_header || frame.len() <= VNET_HDR_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GSO frame requires a VNET_HDR-enabled TUN",
            ));
        }
        loop {
            let mut guard = self.fd.writable().await?;
            let outcome = guard.try_io(|inner| {
                // SAFETY: `frame` is valid for the syscall.
                let n = unsafe {
                    libc::write(
                        inner.get_ref().as_raw_fd(),
                        frame.as_ptr().cast::<libc::c_void>(),
                        frame.len(),
                    )
                };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                if n as usize != frame.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("short TUN GSO write: {n} of {} bytes", frame.len()),
                    ));
                }
                Ok(())
            });
            match outcome {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }
}

/// Loose reverse-path filtering (kernel default 2) drops replies whose source
/// has no route in the *main* table. Proxy sockets intentionally route through
/// a private fwmark table instead, so disable rp_filter on this interface
/// only. Global/other-interface settings are never modified.
///
/// On systemd/udev hosts, a sysctl rule can asynchronously apply the default
/// `rp_filter` to a new interface and overwrite our setting moments after
/// creation. Wait for udev to settle, then write and confirm the value remains
/// zero across a short window (retrying on hosts without udevadm).
fn configure_proxy_rp_filter(name: &str) -> Result<()> {
    let _ = Command::new("udevadm")
        .args(["settle", "--timeout=5"])
        .output();
    let path = format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
    for _ in 0..20 {
        std::fs::write(&path, b"0")
            .with_context(|| format!("failed to disable rp_filter on {name}"))?;
        std::thread::sleep(Duration::from_millis(30));
        let first = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to verify rp_filter on {name}"))?;
        if first.trim() != "0" {
            continue;
        }
        std::thread::sleep(Duration::from_millis(90));
        let second = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to verify rp_filter on {name}"))?;
        if second.trim() == "0" {
            return Ok(());
        }
    }
    bail!(
        "rp_filter on {name} keeps being reset (often by a udev sysctl rule); \
         cannot use the private proxy routing table safely"
    )
}
