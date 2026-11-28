#!/usr/bin/env python3
import argparse
import bisect
import ctypes
import os
import signal
import struct
import sys
import time
from bcc import BPF

# Parse CLI arguments dynamically (No hardcoding!)
parser = argparse.ArgumentParser(description="eBPF Dynamic Syscall Debugger")
parser.add_argument("targets", nargs="+", help="Target binary names to trace (e.g., math_app blocking_io_demo)")
parser.add_argument(
    "--mode",
    choices=["breakpoint", "trace"],
    default=None,
    help=(
        "breakpoint: SIGSTOP + interactive c/bt/kbt prompt on every traced "
        "syscall (old default behavior). "
        "trace: log everything, never pause the target -- required for "
        "latency/frequency/socket-volume style tracing, where pausing the "
        "process would distort the very thing being measured. "
        "If omitted, you'll be asked once at startup."
    ),
)
parser.add_argument(
    "--latency-ms",
    type=float,
    default=5.0,
    help="Flag any syscall whose sys_enter->sys_exit duration exceeds this many milliseconds (default: 5.0).",
)
parser.add_argument(
    "--deadlock-sec",
    type=float,
    default=2.0,
    help=(
        "Report a deadlock when a cycle of threads has all been blocked in "
        "futex waits for at least this many seconds (default: 2.0; 0 disables "
        "deadlock detection)."
    ),
)
args = parser.parse_args()
LATENCY_THRESHOLD_NS = int(args.latency_ms * 1_000_000)

if args.mode:
    MODE = args.mode
else:
    print("Select syscall interception mode:")
    print("  [1] breakpoint  - SIGSTOP + interactive prompt on every traced syscall (default)")
    print("  [2] trace       - log only, target is never paused")
    _choice = input("Choice [1/2, Enter = 1]: ").strip()
    MODE = "trace" if _choice == "2" else "breakpoint"

STOP_ENABLED = (MODE == "breakpoint")

# clone/fork/vfork/clone3 are never signal-gated, in any mode. The kernel's
# own task-creation path checks for a pending stop signal mid-syscall (unlike
# write/flock, which only check at the return-to-userspace checkpoint). A
# SIGSTOP raised at sys_enter can be seen during that internal check, causing
# the kernel to abort with -ERESTARTNOINTR and transparently re-run the whole
# syscall once resumed -- which re-enters our tracepoint, re-raises SIGSTOP,
# and repeats forever. We still fully trace and decode these calls; we just
# never pause on them.
NEVER_STOP_SYSCALL_IDS = {56, 57, 58, 435}  # clone, fork, vfork, clone3
never_stop_c_check = " || ".join(f"syscall_id == {sid}" for sid in sorted(NEVER_STOP_SYSCALL_IDS))

# Linux x86_64 Syscall Domain Classification Map
SYSCALL_MAP = {
    0: ("sys_read", "I/O Read Operation"),
    1: ("sys_write", "I/O Write Operation"),
    3: ("sys_close", "File Descriptor Management"),
    8: ("sys_lseek", "File Stream Offset"),
    9: ("sys_mmap", "Memory Mapping"),
    10: ("sys_mprotect", "Memory Protection"),
    12: ("sys_brk", "Heap Allocation"),
    14: ("sys_rt_sigprocmask", "Signal Mask Operations"),
    32: ("sys_dup", "Descriptor Duplication"),
    39: ("sys_getpid", "Process Identity"),
    41: ("sys_socket", "Networking Stack"),
    42: ("sys_connect", "Networking Stack"),
    73: ("sys_flock", "File Locking"),
    110: ("sys_getppid", "Process Identity"),
    158: ("sys_arch_prctl", "Thread Architecture State"),
    218: ("sys_set_tid_address", "Thread Identity"),
    219: ("sys_madvise", "Memory Advice"),
    56: ("sys_clone", "Process/Thread Creation"),
    57: ("sys_fork", "Process/Thread Creation"),
    58: ("sys_vfork", "Process/Thread Creation"),
    435: ("sys_clone3", "Process/Thread Creation"),
    230: ("sys_clock_nanosleep", "Clocks & Time"),
    231: ("sys_exit_group", "Process Termination"),
    202: ("sys_futex", "Futex / Thread Contention"),
    273: ("sys_set_robust_list", "Futex Robust List"),
    334: ("sys_rseq", "Restartable Sequences"),
}

def decode_syscall_args(syscall_id, raw_args_hex):
    """Converts raw 64-bit hex arguments into human-readable parameters."""
    try:
        a = [int(x, 16) for x in raw_args_hex]
    except (ValueError, TypeError):
        return ", ".join([f"arg{i}={val}" for i, val in enumerate(raw_args_hex)])

    if syscall_id == 3:  # sys_close
        return f"fd: {a[0]}"
    elif syscall_id == 9:  # sys_mmap
        return f"addr: 0x{a[0]:x}, len: {a[1]}, prot: 0x{a[2]:x}, flags: 0x{a[3]:x}, fd: {a[4]}"
    elif syscall_id == 10:  # sys_mprotect
        return f"addr: 0x{a[0]:x}, len: {a[1]}, prot: 0x{a[2]:x}"
    elif syscall_id == 12:  # sys_brk
        return f"brk_addr: 0x{a[0]:x}"
    elif syscall_id == 14:  # sys_rt_sigprocmask
        return f"how: {a[0]}, set: 0x{a[1]:x}, oldset: 0x{a[2]:x}, sigsetsize: {a[3]}"
    elif syscall_id == 32:  # sys_dup
        return f"oldfd: {a[0]}"
    elif syscall_id == 158:  # sys_arch_prctl
        return f"code: 0x{a[0]:x}, addr: 0x{a[1]:x}"
    elif syscall_id == 202:  # sys_futex -- the uaddr is the lock's identity
        op_names = {0: "FUTEX_WAIT", 1: "FUTEX_WAKE", 6: "FUTEX_LOCK_PI", 7: "FUTEX_UNLOCK_PI",
                    9: "FUTEX_WAIT_BITSET", 10: "FUTEX_WAKE_BITSET", 13: "FUTEX_LOCK_PI2"}
        op = a[1] & 0x7F
        op_label = op_names.get(op, f"op_{op}")
        if a[1] & 0x80:   # FUTEX_PRIVATE_FLAG: process-private (normal mutex) vs shared (e.g. pthread_join)
            op_label += "|PRIVATE"
        return f"uaddr: 0x{a[0]:x}, op: {op_label}, val: {a[2]}"
    elif syscall_id == 56:  # sys_clone (raw syscall arg order, not the libc wrapper's)
        return f"flags: 0x{a[0]:x}, stack: 0x{a[1]:x}, parent_tid: 0x{a[2]:x}, child_tid: 0x{a[3]:x}, tls: 0x{a[4]:x}"
    elif syscall_id == 435:  # sys_clone3
        return f"clone_args_ptr: 0x{a[0]:x}, size: {a[1]}"
    elif syscall_id == 219:  # sys_madvise
        return f"addr: 0x{a[0]:x}, len: {a[1]}, advice: {a[2]}"
    elif syscall_id == 230:  # sys_clock_nanosleep
        clock_name = "CLOCK_REALTIME (0)" if a[0] == 0 else ("CLOCK_MONOTONIC (1)" if a[0] == 1 else f"CLOCK_ID ({a[0]})")
        return f"clock: {clock_name}, flags: {a[1]}, req_ptr: 0x{a[2]:x}"
    elif syscall_id == 231:  # sys_exit_group
        return f"exit_status: {a[0]}"

    return ", ".join([f"arg{i}=0x{a[i]:x}" for i in range(len(a))])

# ---------------------------------------------------------------------------
# BEGIN deadlock helpers (pure Python, no BCC -- unit-testable on their own)
# ---------------------------------------------------------------------------
FUTEX_PRIVATE_FLAG = 0x80
FUTEX_TID_MASK = 0x3FFFFFFF
FUTEX_WAIT_OPS = {0: "FUTEX_WAIT", 9: "FUTEX_WAIT_BITSET", 6: "FUTEX_LOCK_PI", 13: "FUTEX_LOCK_PI2"}


def live_tids(pid):
    """TIDs of the threads currently alive in this process (empty set if it is gone)."""
    try:
        return {int(t) for t in os.listdir(f"/proc/{pid}/task")}
    except (OSError, ValueError):
        return set()


def classify_wait(w, tids):
    """Work out WHAT a blocked futex wait is waiting for.

    Returns (kind, owner_tid_or_None). kind is one of:
      'mutex'    glibc normal/recursive/errorcheck mutex slow path. glibc waits
                 with val == 2 ("locked, has waiters"), and pthread_mutex_t.__owner
                 (offset 8, verified for x86_64 glibc) holds the owner's TID.
      'pi-mutex' FUTEX_LOCK_PI: the kernel keeps the owner TID in the futex word.
      'join'     non-private wait whose val is a live TID of this process:
                 pthread_join waits on the target thread's tid word until the
                 kernel clears it at thread exit. The 'owner' is the joined thread.
      'other'    condvar / semaphore / barrier / robust mutex / anything else:
                 there is no single owner we can name, so NO edge is drawn
                 (better a missed deadlock than an invented one).
    """
    cmd = w["op"] & 0x7F
    if cmd in (6, 13):
        owner = w["word"] & FUTEX_TID_MASK
        return ("pi-mutex", owner) if owner in tids else ("pi-mutex", None)
    if w["val"] == 2:
        owner = w["owner_raw"]
        return ("mutex", owner) if owner in tids else ("mutex", None)
    if not (w["op"] & FUTEX_PRIVATE_FLAG) and w["val"] in tids:
        return ("join", w["val"])
    return ("other", None)


def find_wait_cycles(edges):
    """edges: {waiter_tid: tid_it_waits_for}. Every thread has at most ONE
    outgoing edge (it is blocked in one syscall), so a cycle is found by simply
    following edges until a node repeats. Returns a list of cycles, each a list
    of TIDs in wait order (a self-deadlock is a cycle of length 1)."""
    cycles, done = [], set()
    for start in edges:
        if start in done:
            continue
        path, pos, cur = [], {}, start
        while cur in edges and cur not in done:
            if cur in pos:
                cycles.append(path[pos[cur]:])
                break
            pos[cur] = len(path)
            path.append(cur)
            cur = edges[cur]
        done.update(path)
    return cycles


_elf_cache = {}


def _elf_object_symbols(path):
    """(is_pie, [(value, size, name), ...] sorted) for the STT_OBJECT symbols in an
    ELF64-LE file's .symtab, or None if unreadable/stripped. Used only to give
    global mutexes a readable name (lock_a instead of 0x5ad7f1f92040)."""
    if path in _elf_cache:
        return _elf_cache[path]
    result = None
    try:
        with open(path, "rb") as f:
            d = f.read()
        if d[:4] == b"\x7fELF" and d[4] == 2 and d[5] == 1:
            e_type = struct.unpack_from("<H", d, 16)[0]
            shoff = struct.unpack_from("<Q", d, 0x28)[0]
            shentsize, shnum = struct.unpack_from("<HH", d, 0x3A)
            syms = []
            for i in range(shnum):
                sh = shoff + i * shentsize
                sh_type = struct.unpack_from("<I", d, sh + 4)[0]
                if sh_type != 2:  # SHT_SYMTAB
                    continue
                sh_off, sh_size, sh_link = struct.unpack_from("<QQI", d, sh + 24)
                st = shoff + sh_link * shentsize
                str_off = struct.unpack_from("<Q", d, st + 24)[0]
                for j in range(sh_size // 24):
                    st_name, st_info, _o, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", d, sh_off + j * 24)
                    if (st_info & 0xF) == 1 and st_shndx != 0 and st_size > 0:   # STT_OBJECT
                        end = d.index(b"\0", str_off + st_name)
                        syms.append((st_value, st_size, d[str_off + st_name:end].decode("utf-8", "replace")))
            syms.sort()
            result = (e_type == 3, syms)   # ET_DYN == PIE
    except (OSError, ValueError, struct.error):
        result = None
    _elf_cache[path] = result
    return result


def resolve_lock_name(pid, addr):
    """Name of the global/static variable containing `addr` in the target's main
    executable, or None (heap/stack mutex, shared library, stripped binary)."""
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        info = _elf_object_symbols(exe)
        if not info:
            return None
        is_pie, syms = info
        base = 0
        if is_pie:
            starts = []
            with open(f"/proc/{pid}/maps") as f:
                for line in f:
                    parts = line.split(None, 5)
                    if len(parts) == 6 and parts[5].strip() == exe and int(parts[2], 16) == 0:
                        starts.append(int(parts[0].split("-")[0], 16))
            if not starts:
                return None
            base = min(starts)
        rel = addr - base
        i = bisect.bisect_right(syms, (rel, float("inf"), "")) - 1
        if i >= 0:
            value, size, name = syms[i]
            if value <= rel < value + size:
                return name if rel == value else f"{name}+{rel - value}"
    except (OSError, ValueError):
        pass
    return None
# ---------------------------------------------------------------------------
# END deadlock helpers
# ---------------------------------------------------------------------------


# Dynamically generate the C condition block based on CLI inputs
match_conditions = []
for target in args.targets:
    basename = os.path.basename(target)[:15] # Linux comm limit is 15 chars
    # Build a character-by-character match condition in C for robustness
    char_checks = " && ".join([f"comm[{i}] == '{basename[i]}'" for i in range(len(basename))])
    match_conditions.append(f"({char_checks})")

combined_match_logic = " || ".join(match_conditions)

# Mode-dependent line, injected into the C template below. Compiled out
# entirely in trace mode -- not just skipped at runtime -- so trace mode
# carries zero signal-related cost or side effect.
sigstop_line = (
    "bpf_send_signal(19); // SIGSTOP process"
    if STOP_ENABLED
    else "// SIGSTOP suppressed: running in --mode=trace"
)

# Injected into sys_exit's latency check below.
latency_threshold_ns = LATENCY_THRESHOLD_NS

# In-Kernel C Engine with injected dynamic matching logic
ebpf_c_code = f"""
#include <uapi/linux/ptrace.h>

BPF_HASH(target_pids, u32, u32);
BPF_HASH(main_reached, u32, u8);

// --- Fork-following (Use Case: packers/anti-debug loaders that reach the
// real payload via fork()+manual entry-point jump instead of execve(), e.g.
// Kiteshield's "userland exec" -- sched_process_exec never fires for that
// child, so it would otherwise never be traced). tid -> clone() flags,
// recorded at sys_enter and consumed at sys_exit of the same clone/clone3
// call, purely to tell a new PROCESS (fork) from a new THREAD (CLONE_THREAD),
// which must not be added to target_pids as if it were a separate process.
BPF_HASH(fork_flags, u64, u64);
#define CLONE_THREAD_FLAG 0x00010000ULL
struct read_info_t {{
    u64 buf_ptr;
}};

BPF_HASH(active_reads, u64, struct read_info_t);
// 8192 buckets, not 1024: with ~50 distinct stacks, a 1024-bucket table has a
// better-than-even chance of at least one hash collision, and a colliding
// get_stackid() returns -EEXIST, which shows up as "frame unwinding failed".
BPF_STACK_TRACE(user_stacks, 8192);
BPF_STACK_TRACE(kernel_stacks, 8192);

// --- Frequency tracking (Use Case: syscall thrashing) ---
// Per (pid, syscall_id) count, incremented on every sys_enter for a target.
struct count_key_t {{
    u32 pid;
    u32 id;
}};
BPF_PERCPU_HASH(syscall_counts, struct count_key_t, u64);

// --- Latency tracking (Use Case: slow syscalls / bottlenecks) ---
// sys_enter records a timestamp per thread; sys_exit computes the delta.
struct ts_info_t {{
    u64 ts;
    u64 id;
}};
BPF_HASH(syscall_start, u64, struct ts_info_t);

// --- Deadlock tracking (Use Case: deadlock detection) ---
// One entry per THREAD currently blocked in a futex wait. Written at
// sys_enter (so the user stack and lock owner are captured while the thread
// is still in a known state), deleted at sys_exit. A call that never returns
// -- i.e. a deadlock -- is therefore exactly the entry that never goes away.
// Userspace scans this table and builds the wait-for graph; nothing here
// pauses the target, so it is valid in both modes and never perturbs timing.
struct futex_wait_t {{
    u32 pid;          // tgid
    u32 tid;
    u64 ts;           // bpf_ktime_get_ns() (CLOCK_MONOTONIC) at entry
    u64 uaddr;        // the lock's identity
    u32 op;           // raw futex op, incl. PRIVATE flag
    u32 val;          // expected value passed to the syscall
    u32 word;         // *uaddr at entry     (PI mutex: owner TID lives here)
    u32 owner_raw;    // *(uaddr + 8) at entry (glibc pthread_mutex_t.__owner)
    int ustack_id;
    u32 pad;
}};
BPF_HASH(futex_waits, u32, struct futex_wait_t);

// --- Perf-output events for the two paths that were fragile as split
// bpf_trace_printk messages: the generic syscall gate (was 4 separate
// printk lines reassembled via a pid-keyed Python cache -- a known
// corruption risk when two threads hit gates close together, which is
// exactly what the deadlock demo does) and the latency warning (was 2
// lines). Each now travels as one atomic struct; AUTO_ATTACH, WRITE_*,
// READ_GATE, and PROC_EXIT are intentionally left on bpf_trace_printk
// below, unchanged, since they already work and don't share this problem.
struct gate_event_t {{
    u32 pid;
    u32 tid;
    u64 syscall_id;
    u64 syscall_args[6];
    int ustack_id;
    int kstack_id;
}};
BPF_PERF_OUTPUT(gate_events);

struct latency_event_t {{
    u32 pid;
    u32 tid;
    u64 syscall_id;
    u64 duration_ns;
    int ustack_id;
}};
BPF_PERF_OUTPUT(latency_events);

// Uprobe Gate: Triggers when program enters glibc's main start wrapper
int trace_main_entry(struct pt_regs *ctx) {{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pids.lookup(&pid) != NULL) {{
        u8 val = 1;
        main_reached.update(&pid, &val);
    }}
    return 0;
}}

// Kernel Event: Fires when any new process is executed
TRACEPOINT_PROBE(sched, sched_process_exec) {{
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));

    // Automatically injected match logic from Python CLI arguments
    if ({combined_match_logic}) {{
        u32 pid = bpf_get_current_pid_tgid() >> 32;
        u32 val = 1;
        target_pids.update(&pid, &val);
        bpf_trace_printk("AUTO_ATTACH:PID:%d:COMM|%s\\n", pid, comm);
    }}
    return 0;
}}

TRACEPOINT_PROBE(raw_syscalls, sys_enter) {{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pids.lookup(&pid) == NULL) return 0;

    u64 syscall_id = args->id;
    u64 tid_f = bpf_get_current_pid_tgid() & 0xFFFFFFFF;

    // Fork-following, part 1/2: remember this clone()/clone3() call's flags so
    // sys_exit can tell whether it created a new process or just a thread.
    // fork()/vfork() need no entry here -- they can never set CLONE_THREAD.
    // Deliberately placed BEFORE the main_reached gate below: a freestanding
    // loader with no libc (e.g. a packer's userland-exec stub) never reaches
    // __libc_start_main and so never sets main_reached for itself, but it can
    // still fork() the real payload, and that fork must not be missed just
    // because the forking process itself has no "main" to reach.
    if (syscall_id == 56 || syscall_id == 435) {{   // clone, clone3
        u64 flags = 0;
        if (syscall_id == 56) {{
            flags = (u64)args->args[0];   // raw clone(): flags is arg0 (not the libc wrapper's order)
        }} else {{
            // clone3: arg0 points to struct clone_args, whose first u64 field is flags
            bpf_probe_read_user(&flags, sizeof(flags), (void *)args->args[0]);
        }}
        fork_flags.update(&tid_f, &flags);
    }}

    if (main_reached.lookup(&pid) == NULL) return 0;

    // Frequency tracking: count this syscall for this pid, every time, regardless of branch below.
    // Using the explicit lookup_or_try_init + manual increment pattern (the same idiom BCC's
    // own syscount tool uses) instead of the .increment() sugar, which is less reliably
    // rewritten for BPF_PERCPU_HASH tables across BCC/kernel versions.
    struct count_key_t ckey = {{.pid = pid, .id = (u32)syscall_id}};
    u64 zero = 0;
    u64 *cnt = syscall_counts.lookup_or_try_init(&ckey, &zero);
    if (cnt) {{
        (*cnt)++;
    }}

    // Latency tracking: stamp entry time for this thread, every syscall (read/write included).
    struct ts_info_t tsinfo = {{}};
    tsinfo.ts = bpf_ktime_get_ns();
    tsinfo.id = syscall_id;
    syscall_start.update(&tid_f, &tsinfo);

    // 1. Streaming Trace: sys_write (Output)
    if (syscall_id == 1) {{
        int fd = (int)args->args[0];
        u64 buf_ptr = (u64)args->args[1];
        u64 count = (u64)args->args[2];
        char buf[64] = {{}};
        bpf_probe_read_user_str(&buf, sizeof(buf), (void *)buf_ptr);

        bpf_trace_printk("WRITE_META:PID:%d:FD:%d:PTR:0x%llx\\n", pid, fd, buf_ptr);
        bpf_trace_printk("WRITE_CNT:PID:%d:CNT:%llu\\n", pid, count);
        bpf_trace_printk("WRITE_STR:PID:%d:STR|%s\\n", pid, buf);
    }}
    // 2. Streaming Trace: sys_read (Input) - No SIGSTOP
    else if (syscall_id == 0) {{
        u64 tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
        struct read_info_t info = {{}};
        info.buf_ptr = args->args[1];
        active_reads.update(&tid, &info);
    }}
    // 3. Interactive Breakpoint Gate for ALL other syscalls
    else {{
        struct gate_event_t gevt = {{}};
        gevt.pid = pid;
        gevt.tid = (u32)tid_f;
        gevt.syscall_id = syscall_id;
        gevt.syscall_args[0] = args->args[0];
        gevt.syscall_args[1] = args->args[1];
        gevt.syscall_args[2] = args->args[2];
        gevt.syscall_args[3] = args->args[3];
        gevt.syscall_args[4] = args->args[4];
        gevt.syscall_args[5] = args->args[5];
        gevt.ustack_id = user_stacks.get_stackid(args, BPF_F_USER_STACK);
        gevt.kstack_id = kernel_stacks.get_stackid(args, 0);

        // Deadlock tracking: remember who is about to block on which futex.
        // Only blocking acquire-style ops: WAIT(0), WAIT_BITSET(9), LOCK_PI(6), LOCK_PI2(13).
        if (syscall_id == 202) {{
            u32 fop = (u32)args->args[1];
            u32 fcmd = fop & 0x7F;
            if (fcmd == 0 || fcmd == 9 || fcmd == 6 || fcmd == 13) {{
                struct futex_wait_t fw = {{}};
                u32 tid_key = (u32)tid_f;
                fw.pid = pid;
                fw.tid = tid_key;
                fw.ts = bpf_ktime_get_ns();
                fw.uaddr = (u64)args->args[0];
                fw.op = fop;
                fw.val = (u32)args->args[2];
                fw.ustack_id = gevt.ustack_id;
                // Best-effort, non-faulting reads: uaddr is not always a mutex
                // (pthread_join waits on a tid word), in which case the userspace
                // classifier ignores owner_raw.
                bpf_probe_read_user(&fw.word, sizeof(fw.word), (void *)fw.uaddr);
                bpf_probe_read_user(&fw.owner_raw, sizeof(fw.owner_raw), (void *)(fw.uaddr + 8));
                futex_waits.update(&tid_key, &fw);
            }}
        }}

        // Never signal-gate task-creation syscalls (see NEVER_STOP_SYSCALL_IDS
        // above) -- doing so races with the kernel's own internal signal
        // check during clone()/clone3() and causes an infinite re-entry loop.
        if (!({never_stop_c_check})) {{
            {sigstop_line}
        }}

        gate_events.perf_submit(args, &gevt, sizeof(gevt));
    }}
    return 0;
}}

TRACEPOINT_PROBE(raw_syscalls, sys_exit) {{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u64 tid = pid_tgid & 0xFFFFFFFF;

    if (target_pids.lookup(&pid) == NULL) return 0;

    // Fork-following, part 2/2: a successful clone/fork/vfork/clone3 that did
    // NOT set CLONE_THREAD created a brand-new process (new tgid == its
    // return value here). Start tracking it immediately -- before the child
    // has run a single instruction of its own -- so that when it later hits
    // the __libc_start_main uprobe (or, for a process with no libc, never
    // does, and simply isn't traced past this point), it is already a known
    // target and tracing can begin for it too. Deliberately placed BEFORE the
    // main_reached gate below, for the same reason as in sys_enter: the
    // forking process (e.g. a freestanding packer loader) may never set
    // main_reached for itself.
    if (args->id == 56 || args->id == 57 || args->id == 58 || args->id == 435) {{
        u64 flags = 0;
        u64 *pf = fork_flags.lookup(&tid);
        if (pf) {{ flags = *pf; fork_flags.delete(&tid); }}
        long fret = args->ret;
        if (fret > 0 && !(flags & CLONE_THREAD_FLAG)) {{
            u32 child_pid = (u32)fret;
            u32 val = 1;
            target_pids.update(&child_pid, &val);
            bpf_trace_printk("FORK_FOLLOW:PARENT:%d:CHILD:%d\\n", pid, child_pid);
        }}
    }}

    if (main_reached.lookup(&pid) == NULL) return 0;

    // --- Latency check: applies to every syscall, not just read() ---
    struct ts_info_t *tsi = syscall_start.lookup(&tid);
    if (tsi != NULL) {{
        u64 duration_ns = bpf_ktime_get_ns() - tsi->ts;
        u64 called_id = tsi->id;
        syscall_start.delete(&tid);
        if (called_id == 202) {{
            u32 tid_key = (u32)tid;
            futex_waits.delete(&tid_key);   // the wait finished: not a deadlock
        }}
        if (duration_ns > {latency_threshold_ns}ULL) {{
            struct latency_event_t levt = {{}};
            levt.pid = pid;
            levt.tid = (u32)tid;
            levt.syscall_id = called_id;
            levt.duration_ns = duration_ns;
            levt.ustack_id = user_stacks.get_stackid(args, BPF_F_USER_STACK);
            latency_events.perf_submit(args, &levt, sizeof(levt));
        }}
    }}

    struct read_info_t *info = active_reads.lookup(&tid);
    if (info == NULL) return 0;

    if (args->id != 0) return 0;

    long ret = args->ret;
    if (ret > 0) {{
        char buf[64] = {{}};
        u32 len = ret < sizeof(buf) ? ret : sizeof(buf);

        if (bpf_probe_read_user(&buf, len, (void *)info->buf_ptr) == 0) {{
            bpf_trace_printk("READ_GATE:PID:%d:LEN:%d:STR|%s\\n", pid, len, buf);
        }} else {{
            bpf_trace_printk("READ_GATE_ERROR:PID:%d:USER_COPY_FAILED\\n", pid);
        }}
    }}

    active_reads.delete(&tid);
    return 0;
}}

// Fires when a target process exits: lets userspace dump the frequency
// summary for this pid and clears kernel-side state so PID reuse can't
// mix data between separate runs.
TRACEPOINT_PROBE(sched, sched_process_exit) {{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pids.lookup(&pid) == NULL) return 0;
    bpf_trace_printk("PROC_EXIT:PID:%d\\n", pid);
    target_pids.delete(&pid);
    main_reached.delete(&pid);
    return 0;
}}
"""

print(f"[*] Initializing eBPF Debugger for targets: {args.targets}... (mode: {MODE})")
b = BPF(text=ebpf_c_code)

# Hook glibc entry wrapper to gate tracing until main() execution begins
try:
    b.attach_uprobe(name="c", sym="__libc_start_main", fn_name="trace_main_entry")
    print("[*] Attached __libc_start_main uprobe filter (skipping startup overhead)...")
except Exception as e:
    print(f"[!] Warning: Could not attach uprobe filter ({e}).")

print("[*] Listening for process execution...\n")

write_cache = {}
# arg_cache and slow_call_cache are gone: the generic gate and the latency
# warning now arrive as one complete perf event each, so there's nothing
# left to reassemble across messages.


def print_user_backtrace(hit_pid, ustack_id, indent="  "):
    """Shared backtrace walker, used by both the breakpoint-mode 'bt' command
    and the automatic latency warning below."""
    if ustack_id < 0:
        print(f"{indent}[!] User stack trace unavailable or frame unwinding failed.")
        return
    user_stacks_tbl = b.get_table("user_stacks")
    frame_idx = 0
    for addr in user_stacks_tbl.walk(ustack_id):
        sym = b.sym(addr, hit_pid, show_module=True, show_offset=True)
        if isinstance(sym, bytes):
            sym = sym.decode("utf-8", errors="ignore")
        print(f"{indent}#{frame_idx:<2} 0x{addr:016x} in {sym}")
        frame_idx += 1


def print_frequency_summary(exited_pid):
    """Dump and clear the per-syscall counts for a process that just exited."""
    counts_tbl = b.get_table("syscall_counts")
    rows = []
    stale_keys = []
    for k, v in counts_tbl.items():
        if k.pid == exited_pid:
            total = sum(v)   # BPF_PERCPU_HASH: v is one value per CPU
            if total > 0:
                rows.append((k.id, total))
            stale_keys.append(k)

    if rows:
        print(f"\n[FREQUENCY SUMMARY] PID {exited_pid} -- syscalls by count")
        print(f"    {'Syscall':<22}{'Subsystem':<30}{'Count':>10}")
        for sid, cnt in sorted(rows, key=lambda r: -r[1]):
            name, domain = SYSCALL_MAP.get(sid, (f"sys_{sid}", "General System Call"))
            print(f"    {name:<22}{domain:<30}{cnt:>10}")
        total_calls = sum(c for _, c in rows)
        print(f"    {'-' * 62}")
        print(f"    {'TOTAL':<52}{total_calls:>10}\n")
    else:
        print(f"\n[FREQUENCY SUMMARY] PID {exited_pid} -- no syscalls recorded.\n")

    for k in stale_keys:
        try:
            del counts_tbl[k]
        except KeyError:
            pass

reported_cycles = set()
_deadlock_scan_error_shown = False


def _read_comm(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return "?"


def _lock_label(pid, uaddr):
    name = resolve_lock_name(pid, uaddr)
    return f"{name} (0x{uaddr:x})" if name else f"0x{uaddr:x}"


def _tid_label(pid, tid):
    return f"TID {tid} (main)" if tid == pid else f"TID {tid}"


def _describe_wait(pid, w, kind, owner):
    age = f"{w['age']:.1f}s"
    if kind in ("mutex", "pi-mutex") and owner is not None:
        who = "ITSELF" if owner == w["tid"] else _tid_label(pid, owner)
        return f"blocked {age} on mutex {_lock_label(pid, w['uaddr'])}, held by {who}"
    if kind == "join":
        return f"blocked {age} waiting for {_tid_label(pid, owner)} to exit (pthread_join)"
    cmd = w["op"] & 0x7F
    return (f"blocked {age} in {FUTEX_WAIT_OPS.get(cmd, f'op_{cmd}')} on {_lock_label(pid, w['uaddr'])} "
            f"(no single owner: condvar / semaphore / other, so not used for cycle detection)")


def print_deadlock_report(pid, cycle, info, edges):
    """info: {tid: (wait_dict, kind, owner)} for every aged wait in this pid."""
    i = cycle.index(min(cycle))
    cycle = cycle[i:] + cycle[:i]
    print(f"\n[!!] DEADLOCK DETECTED -- PID {pid} ({_read_comm(pid)})")
    if len(cycle) == 1:
        print(f"    SELF-DEADLOCK: {_tid_label(pid, cycle[0])} is waiting for a mutex it already holds.")
    else:
        chain = " -> ".join(_tid_label(pid, t) for t in cycle + [cycle[0]])
        print(f"    Wait-for cycle: {chain}")
        print(f"    (each thread is blocked on a lock held by the next; none of them can ever proceed)")
    for t in cycle:
        w, kind, owner = info[t]
        print(f"    {_tid_label(pid, t)} {_describe_wait(pid, w, kind, owner)}")
        print_user_backtrace(pid, w["ustack_id"], indent="        ")

    in_cycle = set(cycle)
    others = [t for t in sorted(info) if t not in in_cycle]
    if others:
        print("    Also blocked (not part of the cycle):")
        for t in others:
            w, kind, owner = info[t]
            cur, hops = t, 0
            while cur in edges and cur not in in_cycle and hops <= len(edges):
                cur, hops = edges[cur], hops + 1
            note = "  <-- stuck behind the deadlock" if cur in in_cycle else ""
            print(f"      {_tid_label(pid, t)} {_describe_wait(pid, w, kind, owner)}{note}")
    print()


def check_deadlocks():
    """Scan the kernel's table of threads currently blocked in futex waits, build
    the wait-for graph (waiter TID -> TID it is waiting on), and report any cycle
    in which every thread has been blocked >= --deadlock-sec. Purely passive: never
    signals or pauses the target, so it cannot disturb the timing of the bug."""
    if args.deadlock_sec <= 0:
        return
    tbl = b["futex_waits"]
    now = time.clock_gettime_ns(time.CLOCK_MONOTONIC)   # same clock as bpf_ktime_get_ns()
    by_pid = {}
    for k, v in tbl.items():
        by_pid.setdefault(v.pid, []).append((k, {
            "tid": v.tid, "age": (now - v.ts) / 1e9, "uaddr": v.uaddr, "op": v.op,
            "val": v.val, "word": v.word, "owner_raw": v.owner_raw, "ustack_id": v.ustack_id,
        }))

    active = set()
    for pid, entries in by_pid.items():
        tids = live_tids(pid)
        if not tids:                       # process is gone: drop its stale entries
            for k, _ in entries:
                try:
                    del tbl[k]
                except KeyError:
                    pass
            continue
        info, edges = {}, {}
        for _, w in entries:
            if w["age"] < args.deadlock_sec or w["tid"] not in tids:
                continue
            kind, owner = classify_wait(w, tids)
            info[w["tid"]] = (w, kind, owner)
            if owner is not None:
                edges[w["tid"]] = owner
        for cycle in find_wait_cycles(edges):
            key = (pid, frozenset(cycle))
            active.add(key)
            if key not in reported_cycles:
                reported_cycles.add(key)
                print_deadlock_report(pid, cycle, info, edges)
    reported_cycles.intersection_update(active)   # a resolved cycle may be reported again if it recurs


def forget_process_waits(exited_pid):
    """Drop deadlock-tracking state for a process that just exited."""
    tbl = b["futex_waits"]
    for k, v in list(tbl.items()):
        if v.pid == exited_pid:
            try:
                del tbl[k]
            except KeyError:
                pass
    for key in [r for r in reported_cycles if r[0] == exited_pid]:
        reported_cycles.discard(key)


def handle_gate_event(cpu, data, size):
    """Perf-buffer callback for the generic syscall gate (was OTHER_GATE +
    ARGS_LO/MID/HI). One complete event per syscall -- replaces the old
    4-message reassembly, and the two threads in a deadlock can no longer
    corrupt each other's pending args, since there's no shared cache."""
    event = b["gate_events"].event(data)
    hit_pid = event.pid
    hit_tid = event.tid
    syscall_id = event.syscall_id
    ustack_id = event.ustack_id

    name, domain = SYSCALL_MAP.get(syscall_id, (f"sys_{syscall_id}", "General System Call"))
    never_stopped_here = syscall_id in NEVER_STOP_SYSCALL_IDS

    if STOP_ENABLED and not never_stopped_here:
        print(f"\n[!] Breakpoint Hit via SIGSTOP -> {name} (ID {syscall_id})")
    elif never_stopped_here:
        print(f"\n[*] Traced (never signal-gated) -> {name} (ID {syscall_id})")
    else:
        print(f"\n[*] Traced (not paused) -> {name} (ID {syscall_id})")
    print(f"    Subsystem : [{domain}] | Target PID: {hit_pid} | TID: {hit_tid}")

    raw_args = [hex(event.syscall_args[i]) for i in range(6)]
    decoded = decode_syscall_args(syscall_id, raw_args)
    print(f"    Arguments : {decoded}")

    if not STOP_ENABLED or never_stopped_here:
        # trace mode, or a task-creation syscall that's never gated even in
        # breakpoint mode: the target was never paused here, so there is
        # nothing to continue -- log and return.
        return

    while True:
        cmd = input(f"syscall_gate({hit_pid})> [c] Continue | [bt] User Backtrace | [kbt] Kernel Backtrace: ").strip().lower()

        if cmd == 'c':
            try:
                os.kill(hit_pid, signal.SIGCONT)
            except ProcessLookupError:
                print(f"[*] Process {hit_pid} completed execution.")
            break

        elif cmd == 'bt':
            print(f"\n--- User-Space Stack Trace (PID {hit_pid}) ---")
            print_user_backtrace(hit_pid, ustack_id)
            print("--------------------------------------------\n")

        elif cmd == 'kbt':
            print(f"\n--- Kernel-Space Stack Trace (PID {hit_pid}) ---")
            print("  [Kernel entry points captured at syscall boundary]")
            print("----------------------------------------------\n")


def handle_latency_event(cpu, data, size):
    """Perf-buffer callback for the automatic latency warning (was
    SLOW_CALL + SLOW_STACK). One complete event -- no cache, no risk of
    the two lines arriving out of order under load."""
    event = b["latency_events"].event(data)
    hit_pid = event.pid
    hit_tid = event.tid
    syscall_id = event.syscall_id
    duration_ns = event.duration_ns
    ustack_id = event.ustack_id

    name, domain = SYSCALL_MAP.get(syscall_id, (f"sys_{syscall_id}", "General System Call"))
    duration_ms = duration_ns / 1_000_000
    print(f"\n[SLOW CALL] {name} (ID {syscall_id}) took {duration_ms:.2f} ms -- PID {hit_pid} (TID {hit_tid})")
    print(f"    Subsystem : [{domain}] | Threshold: {args.latency_ms:.2f} ms")
    print_user_backtrace(hit_pid, ustack_id, indent="    ")


b["gate_events"].open_perf_buffer(handle_gate_event)
b["latency_events"].open_perf_buffer(handle_latency_event)

last_deadlock_scan = 0.0
try:
    while True:
        # Deadlock scan, twice a second. Runs before everything else for the same
        # reason the perf-buffer drain does: the empty-msg path below `continue`s.
        _now = time.monotonic()
        if _now - last_deadlock_scan >= 0.5:
            last_deadlock_scan = _now
            try:
                check_deadlocks()
            except Exception as e:     # never let the detector kill tracing, but don't hide bugs either
                if not _deadlock_scan_error_shown:
                    _deadlock_scan_error_shown = True
                    print(f"[!] Deadlock scan error (detector disabled for this error, tracing continues): {e!r}")

        # Drain any queued perf-buffer events (gate + latency) FIRST, every
        # iteration, unconditionally -- it must not sit after a branch that
        # can `continue` past it (the empty-msg case below does exactly
        # that, and is the common case), or these events would almost never
        # get processed.
        try:
            b.perf_buffer_poll(timeout=0)
        except Exception:
            pass

        try:
            (task, pid, cpu, flags, ts, msg) = b.trace_fields(nonblocking=True)
            if not msg:
                time.sleep(0.001)
                continue

            if b"AUTO_ATTACH" in msg:
                parts = msg.split(b":")
                attached_pid = int(parts[2])
                app_name = msg.split(b":COMM|")[1].decode('utf-8', errors='ignore').strip()
                print(f"[+] Kernel caught execution of '{app_name}'! Auto-registered PID: {attached_pid}")

            elif b"FORK_FOLLOW" in msg:
                parts = msg.split(b":")
                parent_pid, child_pid = int(parts[2]), int(parts[4])
                print(f"[+] PID {parent_pid} forked a new process -> following child PID {child_pid} too "
                      f"(not a pthread: no CLONE_THREAD)")

            elif b"WRITE_META" in msg:
                parts = msg.split(b":")
                hit_pid = int(parts[2])
                fd = int(parts[4])
                ptr = parts[6].decode('utf-8', errors='ignore')
                if hit_pid not in write_cache:
                    write_cache[hit_pid] = {}
                write_cache[hit_pid]['fd'] = fd
                write_cache[hit_pid]['ptr'] = ptr

            elif b"WRITE_CNT" in msg:
                parts = msg.split(b":")
                hit_pid = int(parts[2])
                count = int(parts[4])
                if hit_pid not in write_cache:
                    write_cache[hit_pid] = {}
                write_cache[hit_pid]['count'] = count

            elif b"WRITE_STR" in msg:
                hit_pid = int(msg.split(b":")[2])
                payload = msg.split(b":STR|")[1].decode('utf-8', errors='ignore').strip()
                
                if hit_pid in write_cache:
                    meta = write_cache.pop(hit_pid)
                    fd = meta.get('fd', 1)
                    ptr = meta.get('ptr', '0x0')
                    count = meta.get('count', 0)
                    fd_label = "STDOUT (1)" if fd == 1 else ("STDERR (2)" if fd == 2 else f"FD ({fd})")
                    print(f"\n[TRACE - Output] sys_write (ID 1)")
                    print(f"    Target PID: {hit_pid} | {fd_label} | {count} bytes")
                    print(f"    Buffer Ptr: {ptr}")
                    print(f"    Payload   : \"{payload}\"")

            elif b"READ_GATE" in msg:
                hit_pid = int(msg.split(b":")[2])
                payload = msg.split(b":STR|")[1].decode('utf-8', errors='ignore').strip()
                print(f"\n[TRACE - Input] sys_read (ID 0)")
                print(f"    Target PID: {hit_pid}")
                print(f"    Captured Input: \"{payload}\"")

            elif b"PROC_EXIT" in msg:
                exited_pid = int(msg.split(b":")[2])
                print_frequency_summary(exited_pid)
                forget_process_waits(exited_pid)

        except ValueError:
            time.sleep(0.01)
except KeyboardInterrupt:
    # Dump frequency summaries for any target still running when we were interrupted
    # (sched_process_exit never fired for these, since the process never exited).
    try:
        counts_tbl = b.get_table("syscall_counts")
        remaining_pids = {k.pid for k, _ in counts_tbl.items()}
        for pid in remaining_pids:
            print_frequency_summary(pid)
    except Exception:
        pass
    print("\n[*] Detaching debugger framework safely.")
