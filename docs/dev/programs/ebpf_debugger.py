#!/usr/bin/env python3
from bcc import BPF
import os
import signal
import time
import ctypes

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
    110: ("sys_getppid", "Process Identity"),
    158: ("sys_arch_prctl", "Thread Architecture State"),
    218: ("sys_set_tid_address", "Thread Identity"),
    219: ("sys_madvise", "Memory Advice"),
    230: ("sys_clock_nanosleep", "Clocks & Time"),
    231: ("sys_exit_group", "Process Termination"),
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
    elif syscall_id == 230:  # sys_clock_nanosleep
        clock_name = "CLOCK_REALTIME (0)" if a[0] == 0 else ("CLOCK_MONOTONIC (1)" if a[0] == 1 else f"CLOCK_ID ({a[0]})")
        return f"clock: {clock_name}, flags: {a[1]}, req_ptr: 0x{a[2]:x}"
    elif syscall_id == 231:  # sys_exit_group
        return f"exit_status: {a[0]}"

    return ", ".join([f"arg{i}=0x{a[i]:x}" for i in range(len(a))])


# In-Kernel C Engine: Auto-registers target binaries & probes syscalls
ebpf_c_code = """
#include <uapi/linux/ptrace.h>

BPF_HASH(target_pids, u32, u32);
BPF_HASH(main_reached, u32, u8);
struct read_info_t {
    u64 buf_ptr;
};

BPF_HASH(active_reads, u64, struct read_info_t);
BPF_STACK_TRACE(user_stacks, 1024);
BPF_STACK_TRACE(kernel_stacks, 1024);

// Uprobe Gate: Triggers when program enters glibc's main start wrapper
int trace_main_entry(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pids.lookup(&pid) != NULL) {
        u8 val = 1;
        main_reached.update(&pid, &val);
    }
    return 0;
}

// Kernel Event: Fires when any new process is executed
TRACEPOINT_PROBE(sched, sched_process_exec) {
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));

    // Match target binary names: "buggy_app", "math_app", "blocking_io_demo", "invalid_pointer_demo"
    if ((comm[0] == 'b' && comm[1] == 'u' && comm[2] == 'g') ||
        (comm[0] == 'm' && comm[1] == 'a' && comm[2] == 't') ||
        (comm[0] == 'b' && comm[1] == 'l' && comm[2] == 'o') ||
        (comm[0] == 'i' && comm[1] == 'n' && comm[2] == 'v') ||
        (comm[0] == 'f' && comm[1] == 'i' && comm[2] == 'l') ||
        (comm[0] == 'd' && comm[1] == 'y' && comm[2] == 'n')){
        
        u32 pid = bpf_get_current_pid_tgid() >> 32;
        u32 val = 1;
        target_pids.update(&pid, &val);
        bpf_trace_printk("AUTO_ATTACH:PID:%d:COMM|%s\\n", pid, comm);
    }
    return 0;
}

TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pids.lookup(&pid) == NULL) return 0;

    // Suppress dynamic loader / glibc startup syscalls before main()
    if (main_reached.lookup(&pid) == NULL) return 0;

    u64 syscall_id = args->id;

    // 1. Streaming Trace: sys_write (Output)
    if (syscall_id == 1) {
        int fd = (int)args->args[0];
        u64 buf_ptr = (u64)args->args[1];
        u64 count = (u64)args->args[2];
        char buf[64] = {};
        bpf_probe_read_user_str(&buf, sizeof(buf), (void *)buf_ptr);

        // Split into <= 3 conversion specifiers per call to satisfy kernel bpf_trace_printk limit
        bpf_trace_printk("WRITE_META:PID:%d:FD:%d:PTR:0x%llx\\n", pid, fd, buf_ptr);
        bpf_trace_printk("WRITE_CNT:PID:%d:CNT:%llu\\n", pid, count);
        bpf_trace_printk("WRITE_STR:PID:%d:STR|%s\\n", pid, buf);
    }
    // 2. Streaming Trace: sys_read (Input) - No SIGSTOP
    else if (syscall_id == 0) {
    u64 tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
    struct read_info_t info = {};
    info.buf_ptr = args->args[1];

    active_reads.update(&tid, &info);
}
    // 3. Interactive Breakpoint Gate for ALL other syscalls
    else {
        u64 a0 = args->args[0];
        u64 a1 = args->args[1];
        u64 a2 = args->args[2];
        u64 a3 = args->args[3];
        u64 a4 = args->args[4];
        u64 a5 = args->args[5];

        bpf_trace_printk("ARGS_LO:PID:%d:0x%llx:0x%llx\\n", pid, a0, a1);
        bpf_trace_printk("ARGS_MID:PID:%d:0x%llx:0x%llx\\n", pid, a2, a3);
        bpf_trace_printk("ARGS_HI:PID:%d:0x%llx:0x%llx\\n", pid, a4, a5);

        int ustack_id = user_stacks.get_stackid(args, BPF_F_USER_STACK);
        int kstack_id = kernel_stacks.get_stackid(args, 0);

        bpf_send_signal(19); // SIGSTOP process
        
        bpf_trace_printk("OTHER_GATE:PID:%d:ID:%llu:USID:%d\\n", pid, syscall_id, ustack_id);
    }
    return 0;
}

TRACEPOINT_PROBE(raw_syscalls, sys_exit) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u64 tid = pid_tgid & 0xFFFFFFFF;

    if (target_pids.lookup(&pid) == NULL) return 0;
    if (main_reached.lookup(&pid) == NULL) return 0;

    struct read_info_t *info = active_reads.lookup(&tid);
    if (info == NULL) return 0;

    // Only process read() syscall exits (ID 0 on x86-64).
    if (args->id != 0) return 0;

    long ret = args->ret;

    // A positive return value is the number of bytes actually read.
    if (ret > 0) {
        char buf[64] = {};
        u32 len = ret < sizeof(buf) ? ret : sizeof(buf);

        if (bpf_probe_read_user(&buf, len,
                                (void *)info->buf_ptr) == 0) {
            bpf_trace_printk(
                "READ_GATE:PID:%d:LEN:%d:STR|%s\\n",
                pid, len, buf
            );
        } else {
            bpf_trace_printk(
                "READ_GATE_ERROR:PID:%d:USER_COPY_FAILED\\n",
                pid
            );
        }
    }

    // ret == 0 means EOF; ret < 0 means an error.
    active_reads.delete(&tid);
    return 0;
}
"""

print("[*] Initializing Full I/O Inspector Debugger with Kernel Auto-Attach...")
b = BPF(text=ebpf_c_code)

# Hook glibc entry wrapper to gate tracing until main() execution begins
try:
    b.attach_uprobe(name="c", sym="__libc_start_main", fn_name="trace_main_entry")
    print("[*] Attached __libc_start_main uprobe filter (skipping startup overhead)...")
except Exception as e:
    print(f"[!] Warning: Could not attach uprobe filter ({e}). Startup syscalls will not be skipped.")

print("[*] Listening for process execution ('blocking_io_demo' / 'invalid_pointer_demo' / 'buggy_app' / 'math_app')...\n")

write_cache = {}
arg_cache = {}

try:
    while True:
        try:
            (task, pid, cpu, flags, ts, msg) = b.trace_fields(nonblocking=True)
            if not msg:
                time.sleep(0.001)  # Lowers idle CPU consumption
                continue

            if b"AUTO_ATTACH" in msg:
                parts = msg.split(b":")
                attached_pid = int(parts[2])
                app_name = msg.split(b":COMM|")[1].decode('utf-8', errors='ignore').strip()
                print(f"[+] Kernel caught execution of '{app_name}'! Auto-registered PID: {attached_pid}")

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

            elif b"ARGS_LO" in msg:
                parts = msg.split(b":")
                hit_pid = int(parts[2])
                if hit_pid not in arg_cache:
                    arg_cache[hit_pid] = [""] * 6
                arg_cache[hit_pid][0] = parts[3].decode('utf-8', errors='ignore')
                arg_cache[hit_pid][1] = parts[4].decode('utf-8', errors='ignore')

            elif b"ARGS_MID" in msg:
                parts = msg.split(b":")
                hit_pid = int(parts[2])
                if hit_pid not in arg_cache:
                    arg_cache[hit_pid] = [""] * 6
                arg_cache[hit_pid][2] = parts[3].decode('utf-8', errors='ignore')
                arg_cache[hit_pid][3] = parts[4].decode('utf-8', errors='ignore')

            elif b"ARGS_HI" in msg:
                parts = msg.split(b":")
                hit_pid = int(parts[2])
                if hit_pid not in arg_cache:
                    arg_cache[hit_pid] = [""] * 6
                arg_cache[hit_pid][4] = parts[3].decode('utf-8', errors='ignore')
                arg_cache[hit_pid][5] = parts[4].decode('utf-8', errors='ignore')

            elif b"OTHER_GATE" in msg:
                parts = msg.split(b":")
                hit_pid = int(parts[2])
                syscall_id = int(parts[4])
                ustack_id = int(parts[6])
                
                name, domain = SYSCALL_MAP.get(syscall_id, (f"sys_{syscall_id}", "General System Call"))
                
                print(f"\n[!] Breakpoint Hit via SIGSTOP -> {name} (ID {syscall_id})")
                print(f"    Subsystem : [{domain}] | Target PID: {hit_pid}")

                if hit_pid in arg_cache:
                    raw_args = arg_cache.pop(hit_pid)
                    decoded = decode_syscall_args(syscall_id, raw_args)
                    print(f"    Arguments : {decoded}")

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
                        if ustack_id >= 0:
                            user_stacks = b.get_table("user_stacks")
                            frame_idx = 0
                            for addr in user_stacks.walk(ustack_id):
                                sym = b.sym(addr, hit_pid, show_module=True, show_offset=True)
                                if isinstance(sym, bytes):
                                    sym = sym.decode('utf-8', errors='ignore')
                                print(f"  #{frame_idx:<2} 0x{addr:016x} in {sym}")
                                frame_idx += 1
                        else:
                            print("  [!] User stack trace unavailable or frame unwinding failed.")
                        print("--------------------------------------------\n")

                    elif cmd == 'kbt':
                        print(f"\n--- Kernel-Space Stack Trace (PID {hit_pid}) ---")
                        print("  [Kernel entry points captured at syscall boundary]")
                        print("----------------------------------------------\n")

        except ValueError:
            time.sleep(0.01)
except KeyboardInterrupt:
    print("\n[*] Detaching debugger framework safely.")
