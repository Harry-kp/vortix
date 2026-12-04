//! Runs inside the Linux kernel: reports every TCP connect as it starts, and
//! every UDP destination as it is first sent to, so Vortix sees connections
//! too short for its snapshots, and counts the packets the firewall stops
//! per program. It only observes: it never blocks. Built by
//! `scripts/build-probe.sh` into `crates/vortix/src/linux/connects.bpf.o`.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel,
    },
    macros::{cgroup_sock_addr, map, tracepoint},
    maps::{LruHashMap, RingBuf},
    programs::{SockAddrContext, TracePointContext},
};

/// One connect, read by `linux/connects.rs` in this layout.
#[repr(C)]
struct Connect {
    pid: u32,
    family: u16,
    dport: u16,
    saddr: [u8; 16],
    daddr: [u8; 16],
    comm: [u8; 16],
    /// The device the socket is bound to, 0 when none.
    ifindex: u32,
    protocol: u32,
}

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

/// A process's UDP destination → when it was last reported.
#[repr(C)]
struct Dest {
    pid: u32,
    family: u16,
    port: u16,
    addr: [u8; 16],
}

#[map]
static UDP_SEEN: LruHashMap<Dest, u64> = LruHashMap::with_max_entries(4096, 0);

/// Process id → its program's name, taken when the program started. A thread
/// that sends has its own name ("Chrome_ChildIOT"), not the program's.
#[map]
static NAMES: LruHashMap<u32, [u8; 16]> = LruHashMap::with_max_entries(8192, 0);

/// A program: its process id and the name it started with.
#[repr(C)]
#[derive(Clone, Copy)]
struct Owner {
    pid: u32,
    comm: [u8; 16],
}

/// A socket the probe saw connect or send → its program. A dropped packet is
/// named by its socket, not by the running program: a TCP retry is sent by a
/// timer, and a packet arriving for an older socket is handled under whichever
/// program happens to run.
#[map]
static SOCKS: LruHashMap<u64, Owner> = LruHashMap::with_max_entries(8192, 0);

/// Program → packets of its sockets the firewall dropped.
#[map]
static DROPS: LruHashMap<Owner, u64> = LruHashMap::with_max_entries(1024, 0);

/// Where `skb:kfree_skb` keeps its drop reason, and the reason's value for a
/// firewall drop. Both differ between kernels, so Vortix reads them from the
/// tracepoint's format and sets them before loading; 0 turns counting off.
#[no_mangle]
static DROP_REASON_AT: u32 = 0;
#[no_mangle]
static NETFILTER_DROP: u32 = 0;

/// On `skb:kfree_skb`.
#[tracepoint]
pub fn drops(ctx: TracePointContext) -> u32 {
    let _ = count_drop(&ctx);
    0
}

fn count_drop(ctx: &TracePointContext) -> Result<(), i64> {
    // SAFETY: the globals are plain values; the reads are within the record, at
    // offsets from its format.
    unsafe {
        let at = core::ptr::read_volatile(&DROP_REASON_AT);
        if at == 0 || ctx.read_at::<u32>(at as usize)? != core::ptr::read_volatile(&NETFILTER_DROP) {
            return Ok(());
        }
    }
    // `skb->sk`, at offset 24 of `struct sk_buff` since Linux 4.14: set on a packet a
    // socket sends, empty on one arriving before it reaches a socket.
    // SAFETY: `skbaddr` is the dropped packet's address; the helper checks the read.
    let sock = unsafe {
        let skb = ctx.read_at::<u64>(8)?;
        bpf_probe_read_kernel((skb + 24) as *const u64)?
    };
    if sock == 0 {
        return Ok(());
    }
    // SAFETY: the name is plain bytes copied out of the map.
    let Some(&owner) = (unsafe { SOCKS.get(&sock) }) else {
        return Ok(());
    };
    match DROPS.get_ptr_mut(&owner) {
        // ponytail: two CPUs adding for the same program at once can lose one; fine for a count shown as proof.
        Some(count) => unsafe { *count += 1 },
        None => DROPS.insert(&owner, &1, 0)?,
    }
    Ok(())
}

/// On `sched:sched_process_exec`, in the new program's main thread.
#[tracepoint]
pub fn execs(_ctx: TracePointContext) -> u32 {
    if let Ok(name) = bpf_get_current_comm() {
        let _ = NAMES.insert(&((bpf_get_current_pid_tgid() >> 32) as u32), &name, 0);
    }
    0
}

/// The program's name, or the thread's when it started before the probe.
fn program_name(pid: u32) -> Result<[u8; 16], i64> {
    // SAFETY: the name is plain bytes copied out of the map.
    match unsafe { NAMES.get(&pid) } {
        Some(name) => Ok(*name),
        None => Ok(bpf_get_current_comm()?),
    }
}

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const IPPROTO_TCP: u16 = 6;
const IPPROTO_UDP: u32 = 17;
const TCP_SYN_SENT: i32 = 2;
/// A busy stream reports each destination at most once a second.
const UDP_EVERY_NS: u64 = 1_000_000_000;

/// On `sock:inet_sock_set_state`. Field offsets are from that tracepoint's
/// `format` file, stable since Linux 4.16.
#[tracepoint]
pub fn connects(ctx: TracePointContext) -> u32 {
    let _ = report(&ctx);
    0
}

fn report(ctx: &TracePointContext) -> Result<(), i64> {
    // SAFETY: every read is within the tracepoint's record, at the offsets its format gives.
    unsafe {
        if ctx.read_at::<u16>(30)? != IPPROTO_TCP || ctx.read_at::<i32>(20)? != TCP_SYN_SENT {
            return Ok(());
        }
        let family = ctx.read_at::<u16>(28)?;
        // The connecting process: SYN_SENT is set inside its connect() call.
        let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        let mut event = Connect {
            pid,
            family,
            dport: ctx.read_at::<u16>(26)?,
            saddr: [0; 16],
            daddr: [0; 16],
            comm: program_name(pid)?,
            ifindex: 0,
            protocol: u32::from(IPPROTO_TCP),
        };
        let sock = ctx.read_at::<u64>(8)?;
        let owner = Owner { pid, comm: event.comm };
        SOCKS.insert(&sock, &owner, 0)?;
        if family == AF_INET {
            event.saddr[..4].copy_from_slice(&ctx.read_at::<[u8; 4]>(32)?);
            event.daddr[..4].copy_from_slice(&ctx.read_at::<[u8; 4]>(36)?);
        } else {
            event.saddr = ctx.read_at::<[u8; 16]>(40)?;
            event.daddr = ctx.read_at::<[u8; 16]>(56)?;
        }
        // `skc_bound_dev_if`, at offset 20 of `struct sock` (its `sock_common`); the helper
        // checks the read.
        event.ifindex = bpf_probe_read_kernel((sock + 20) as *const u32)?;
        // A full buffer drops the event: the snapshot still sees connections that stay open.
        EVENTS.output(&event, 0).map_err(i64::from)
    }
}

// The UDP hooks run on every connect() and sendto() under the root cgroup.
// Returning 1 lets the call through: they must never return anything else.

#[cgroup_sock_addr(connect4)]
pub fn udp_connect4(ctx: SockAddrContext) -> i32 {
    let _ = udp(&ctx, AF_INET, false);
    1
}

#[cgroup_sock_addr(connect6)]
pub fn udp_connect6(ctx: SockAddrContext) -> i32 {
    let _ = udp(&ctx, AF_INET6, false);
    1
}

#[cgroup_sock_addr(sendmsg4)]
pub fn udp_sendmsg4(ctx: SockAddrContext) -> i32 {
    let _ = udp(&ctx, AF_INET, true);
    1
}

#[cgroup_sock_addr(sendmsg6)]
pub fn udp_sendmsg6(ctx: SockAddrContext) -> i32 {
    let _ = udp(&ctx, AF_INET6, true);
    1
}

/// IPv4 and IPv6 addresses in the context are in network order, so their
/// bytes are copied as they lie in memory.
fn udp(ctx: &SockAddrContext, family: u16, sendmsg: bool) -> Result<(), i64> {
    // SAFETY: the kernel hands these hooks a valid `bpf_sock_addr` and its socket.
    let (addr, sock) = unsafe { (&*ctx.sock_addr, &*(*ctx.sock_addr).__bindgen_anon_1.sk) };
    if addr.protocol != IPPROTO_UDP {
        return Ok(());
    }
    // Context reads stay first, in this shape: the verifier refuses a context
    // field read through a pointer the compiler kept from an earlier one.
    let mut daddr = [0u8; 16];
    let mut saddr = [0u8; 16];
    if family == AF_INET {
        daddr[..4].copy_from_slice(&addr.user_ip4.to_ne_bytes());
        // Only a sendmsg hook may read the source the app asked for.
        let source = if sendmsg && addr.msg_src_ip4 != 0 { addr.msg_src_ip4 } else { sock.src_ip4 };
        saddr[..4].copy_from_slice(&source.to_ne_bytes());
    } else {
        let (d, s) = (addr.user_ip6, if sendmsg { addr.msg_src_ip6 } else { [0; 4] });
        let s = if s == [0; 4] { sock.src_ip6 } else { s };
        for i in 0..4 {
            daddr[i * 4..i * 4 + 4].copy_from_slice(&d[i].to_ne_bytes());
            saddr[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_ne_bytes());
        }
    }
    let port = u16::from_be(addr.user_port as u16);
    let ifindex = sock.bound_dev_if;
    // SAFETY: as above.
    let key = unsafe { (*ctx.sock_addr).__bindgen_anon_1.sk } as u64;
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    // This runs on every datagram sent on the machine: map work waits until the
    // once-a-second check below says there is something to report.
    let dest = Dest { pid, family, port, addr: daddr };
    // SAFETY: the timestamp is plain data copied out of the map.
    let now = unsafe { bpf_ktime_get_ns() };
    if unsafe { UDP_SEEN.get(&dest) }.is_some_and(|last| now - *last < UDP_EVERY_NS) {
        return Ok(());
    }
    UDP_SEEN.insert(&dest, &now, 0)?;
    let comm = program_name(pid)?;
    // Written as it reports, so a reused socket gets its new owner. A program
    // opening a new socket per query has one recorded per second: drops from
    // the others are not counted.
    SOCKS.insert(&key, &Owner { pid, comm }, 0)?;
    let event = Connect {
        pid,
        family,
        dport: port,
        saddr,
        daddr,
        comm,
        ifindex,
        protocol: IPPROTO_UDP,
    };
    EVENTS.output(&event, 0).map_err(i64::from)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
