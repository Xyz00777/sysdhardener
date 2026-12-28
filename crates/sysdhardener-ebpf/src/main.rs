#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

//! Socket, syscall and scheduler evidence for exactly one cgroup v2 ID.
//!
//! The ring-buffer frame is the shared wire contract in
//! `sysdhardener-wire-format` (the same crate the user-space loader
//! depends on), so the two sides can never drift apart.
//!
//! # Build
//!
//! Requires a nightly toolchain with `asm_experimental_arch` and the
//! `bpfel-unknown-none` target + `bpf-linker`. The workspace's
//! stable CI builds the **loader** (`aya`, stable) and unit-tests the
//! ring decode; this crate is built on a nightly-capable host and
//! loaded on a root/systemd host (the reference environment).

use aya_ebpf::btf_maps::per_cpu_array::PerCpuArray;
use aya_ebpf::btf_maps::{array::Array, ring_buf::RingBuf};
use aya_ebpf::macros::{btf_map, cgroup_sock_addr, tracepoint};
use aya_ebpf::programs::{SockAddrContext, TracePointContext};
use aya_ebpf::{
    EbpfContext,
    helpers::{bpf_get_current_cgroup_id, bpf_ktime_get_ns},
};
use sysdhardener_wire_format::{SockOp, activity::*};

/// Ring buffer carrying events to the user-space loader.
#[btf_map(name = "EVENTS")]
static mut EVENTS: RingBuf<Frame, 1048576> = RingBuf::new();

#[btf_map(name = "CONTROL")]
static mut CONTROL: Array<u64, 1> = Array::new();

#[btf_map(name = "LOST")]
static mut LOST: PerCpuArray<u64, 1> = PerCpuArray::new();

#[inline(always)]
fn scope() -> Option<u64> {
    let id = unsafe { bpf_get_current_cgroup_id() };
    (id != 0 && unsafe { (&*(&raw const CONTROL)).get(0).copied() } == Some(id)).then_some(id)
}

#[inline(always)]
fn lost() {
    if let Some(ptr) = unsafe { (&*(&raw const LOST)).get_ptr_mut(0) } {
        unsafe { *ptr = (*ptr).saturating_add(1) };
    }
}

#[inline(always)]
fn write(ctx: &impl EbpfContext, scope: u64, kind: u32, code: u32) {
    let frame = Frame {
        scope,
        kind,
        code,
        pid: ctx.tgid(),
        tid: ctx.pid(),
        ms: unsafe { bpf_ktime_get_ns() } / 1_000_000,
    };
    if unsafe { (&*(&raw const EVENTS)).output(frame, 0) }.is_err() {
        lost();
    }
}

fn emit(ctx: &SockAddrContext, op: SockOp) {
    if let Some(id) = scope() {
        write(ctx, id, op.as_u32(), unsafe { (*ctx.sock_addr).family });
    }
}

#[inline(always)]
fn syscall(ctx: TracePointContext, exit: bool) -> u32 {
    let Some(id) = scope() else { return 0 };
    // Loader validates both offsets against tracefs before enabling capture.
    let Ok(nr @ 0..=4095) = (unsafe { ctx.read_at::<i64>(8) }) else {
        lost();
        return 0;
    };
    let kind = if exit {
        let Ok(ret) = (unsafe { ctx.read_at::<i64>(16) }) else {
            lost();
            return 0;
        };
        outcome(ret)
    } else {
        ENTER
    };
    let nr = nr as u32;
    let code = if !exit && third_arg_mask(nr) != 0 {
        // raw_syscalls:sys_enter args[2], low word on bpfel. Never
        // dereference user memory or copy the entire argument array.
        match unsafe { ctx.read_at::<u32>(16 + 2 * 8) } {
            Ok(arg) => entry_code(nr, arg),
            Err(_) => nr, // retain the syscall, leave scalar unknown
        }
    } else {
        nr
    };
    write(&ctx, id, kind, code);
    0
}

#[tracepoint]
fn sys_enter(ctx: TracePointContext) -> u32 {
    syscall(ctx, false)
}

#[tracepoint]
fn sys_exit(ctx: TracePointContext) -> u32 {
    syscall(ctx, true)
}

macro_rules! lifecycle {
    ($name:ident, $kind:expr) => {
        #[tracepoint]
        fn $name(ctx: TracePointContext) -> u32 {
            if let Some(id) = scope() {
                write(&ctx, id, $kind, 0);
            }
            0
        }
    };
}
lifecycle!(task_fork, FORK);
lifecycle!(task_exec, EXEC);
lifecycle!(task_exit, EXIT);

#[cgroup_sock_addr(bind4)]
fn bind4(ctx: SockAddrContext) -> i32 {
    emit(&ctx, SockOp::Bind);
    1
}

#[cgroup_sock_addr(connect4)]
fn connect4(ctx: SockAddrContext) -> i32 {
    emit(&ctx, SockOp::Connect);
    1
}

#[cgroup_sock_addr(bind6)]
fn bind6(ctx: SockAddrContext) -> i32 {
    emit(&ctx, SockOp::Bind);
    1
}

#[cgroup_sock_addr(connect6)]
fn connect6(ctx: SockAddrContext) -> i32 {
    emit(&ctx, SockOp::Connect);
    1
}

#[cgroup_sock_addr(sendmsg4)]
fn sendmsg4(ctx: SockAddrContext) -> i32 {
    emit(&ctx, SockOp::SendMsg);
    1
}

#[cgroup_sock_addr(recvmsg4)]
fn recvmsg4(ctx: SockAddrContext) -> i32 {
    emit(&ctx, SockOp::RecvMsg);
    1
}

#[cgroup_sock_addr(sendmsg6)]
fn sendmsg6(ctx: SockAddrContext) -> i32 {
    emit(&ctx, SockOp::SendMsg);
    1
}

#[cgroup_sock_addr(recvmsg6)]
fn recvmsg6(ctx: SockAddrContext) -> i32 {
    emit(&ctx, SockOp::RecvMsg);
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::arch::asm!("", options(noreturn)) }
}
