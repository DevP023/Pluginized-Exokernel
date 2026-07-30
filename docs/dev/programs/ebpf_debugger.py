#!/usr/bin/env python3
from bcc import BPF
import os
import signal
import time
import subprocess
import ctypes

# In-Kernel C Engine: Skip Read/Write, use SIGSTOP on ALL other syscalls
ebpf_c_code = """
#include <uapi/linux/ptrace.h>

BPF_HASH(target_pids, u32, u32);

TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (target_pids.lookup(&pid) == NULL) {
        return 0;
    }

    u64 syscall_id = args->id;

    // Condition: IGNORE sys_read (0) and sys_write (1)
    if (syscall_id != 0 && syscall_id != 1) {
        // Drop a raw SIGSTOP on any other background system call
        bpf_send_signal(19); 
        bpf_trace_printk("OTHER_GATE:PID:%d:ID:%llu\\n", pid, syscall_id);
    }
    
    return 0;
}
"""

print("[*] Initializing Non-I/O Syscall Debugger...")
b = BPF(text=ebpf_c_code)

try:
    target_pid = int(subprocess.check_output(["pidof", "math_app"]).decode().strip().split()[0])
    print(f"[+] Found running math_app automatically. PID: {target_pid}")
except subprocess.CalledProcessError:
    print("[!] Error: Could not find a running './math_app' process.")
    print("    Please execute ./math_app in your other terminal tab first!")
    exit(1)

pids = b["target_pids"]
pids[ctypes.c_uint32(target_pid)] = ctypes.c_uint32(1)

print(f"[*] Intercepting background architecture calls for PID {target_pid}...")
print("[*] (Ignoring sys_read and sys_write entirely)")

try:
    while True:
        try:
            (task, pid, cpu, flags, ts, msg) = b.trace_fields(nonblocking=True)
            if msg and b"OTHER_GATE" in msg:
                parts = msg.split(b":")
                hit_pid = int(parts[2])
                syscall_id = int(parts[4])
                
                print(f"\n[!] Breakpoint Hit via SIGSTOP!")
                print(f"    Target PID : {hit_pid}")
                print(f"    Syscall ID : {syscall_id}")
                
                cmd = input(f"syscall_gate({hit_pid})> [c] Continue: ").strip().lower()
                if cmd == 'c':
                    os.kill(hit_pid, signal.SIGCONT)
        except ValueError:
            time.sleep(0.01)
except KeyboardInterrupt:
    print("\n[*] Detaching debugger framework safely.")
