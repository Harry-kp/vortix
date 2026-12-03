//! Runs inside the Linux kernel: reports every TCP connect as it starts, so
//! Vortix sees connections too short for its snapshots. Built by
//! `scripts/build-probe.sh` into `crates/vortix/src/linux/connects.bpf.o`.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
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
}

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

const AF_INET: u16 = 2;
const IPPROTO_TCP: u16 = 6;
const TCP_SYN_SENT: i32 = 2;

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
        let mut event = Connect {
            // The connecting process: SYN_SENT is set inside its connect() call.
            pid: (bpf_get_current_pid_tgid() >> 32) as u32,
            family,
            dport: ctx.read_at::<u16>(26)?,
            saddr: [0; 16],
            daddr: [0; 16],
            comm: bpf_get_current_comm()?,
        };
        if family == AF_INET {
            event.saddr[..4].copy_from_slice(&ctx.read_at::<[u8; 4]>(32)?);
            event.daddr[..4].copy_from_slice(&ctx.read_at::<[u8; 4]>(36)?);
        } else {
            event.saddr = ctx.read_at::<[u8; 16]>(40)?;
            event.daddr = ctx.read_at::<[u8; 16]>(56)?;
        }
        // A full buffer drops the event: the snapshot still sees connections that stay open.
        EVENTS.output(&event, 0).map_err(i64::from)
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
