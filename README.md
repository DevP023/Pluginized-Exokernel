# DMAAUS

**An eBPF-Based Non-Intrusive Debugger and Tracer for Linux Userspace Programs**

Capstone Project · CPG 2026-260 · Computer Science and Engineering Department
Thapar Institute of Engineering and Technology, Patiala · December 2026

---

## Overview

Debuggers and system call tracers on Linux, such as `gdb` and `strace`, are built
on the `ptrace` interface. `ptrace` stops the program it observes at every event
of interest, and it makes the observer visible to the program and exclusive,
since a process can have only one tracer. As a result, these tools can hide
timing-dependent bugs such as deadlocks, and they can be detected and refused
by software that checks for a debugger.

**DMAAUS** is a debugger and tracer for Linux user-space programs built on
**eBPF** instead of `ptrace`. It attaches to a program by name as it starts,
begins tracing when the program reaches its `main()`, and observes every
system call through kernel tracepoints — without pausing the target and
without becoming its tracer.

## Why

- **ptrace changes what it observes.** Pausing a program at every system call
  alters the timing between its threads, which can hide concurrency bugs like
  deadlocks.
- **ptrace is visible and exclusive.** A tracer shows up in `TracerPid`, and a
  process accepts only one tracer at a time — so no `ptrace`-based tool can
  observe a program that checks for a tracer, or one that's already traced by
  something else (including its own protection mechanism).
- **ptrace is expensive to measure with.** Every traced call adds two context
  switches, making it a poor fit for exact frequency/latency measurement.

eBPF was designed for exactly this kind of low-overhead, in-kernel
observation. DMAAUS applies it to debugging, not just performance monitoring.

## Features / Use Cases

| # | Use case | What it does |
|---|----------|---------------|
| 1 | **Deadlock detection** | Automatically detects circular waits between threads by building a wait-for graph from live futex waits — no pausing, no prior instrumentation. Names the threads, the locks (from the binary's symbol table), the owner of each lock, and the stack of each blocked thread. Reports a deadlock that is *actually in progress*, not one that could theoretically happen. |
| 2 | **Syscall frequency** | Exact per-syscall counts, kept in an in-kernel map — accurate even if the printed event stream drops samples under heavy load. |
| 3 | **Latency warnings** | Flags any syscall exceeding a configurable threshold, with an automatic stack trace captured only on the slow call — not on every call. |
| 4 | **Anti-debugging evaluation** | Observes programs that detect and refuse `strace`/`gdb` (TracerPid checks, the one-tracer-per-process limit), including a real-world packer, **Kiteshield**, by following its loader's fork into the protected payload even though the loader itself is never traced. |

## Requirements

### Software

| Component | Version used | Notes |
|---|---|---|
| OS / Kernel | Ubuntu 24.04.5 LTS / Linux 6.8.0 | Needs eBPF, tracepoint, and uprobe support |
| BCC | 0.29.1 (`bpfcc-tools`, `python3-bpfcc`) | Compiles and loads the eBPF programs |
| Python | 3.12.3 | Runs the controller |
| GCC | 13.3.0 | Builds the demonstration programs |
| Kernel headers | matching the running kernel | Needed by BCC to compile at start-up |

### Hardware / Privileges

- x86-64 machine.
- Root access, or the `CAP_BPF` and `CAP_PERFMON` capabilities — loading eBPF
  programs and attaching tracepoints/uprobes requires these.

### Target program assumptions

- Dynamically linked, uses glibc (so it calls `__libc_start_main`).
- Not stripped, if you want readable lock names and symbolized stacks.
- Uses default glibc pthread mutexes, if you want deadlock detection to name
  the owner (the owner's TID is read from byte offset 8 of `pthread_mutex_t`,
  verified on x86-64 glibc).

## Installation

```bash
sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
git clone <this-repo-url>
cd dmaaus/showcase_programs
make            # builds the demonstration programs
```

## Usage

```bash
# Terminal 1 — start DMAAUS, targeting a program by name
sudo python3 ebpf_debugger_1.py <program_name> [more_names...] --mode=trace

# Terminal 2 — run the target normally, in the usual way
./<program_name>
```

### Command-line options

| Flag | Default | Meaning |
|---|---|---|
| `<names>` (positional) | — | One or more program names to match against (matched on the first 15 characters, the kernel `comm` limit) |
| `--mode` | `trace` | `trace` never pauses the target; `breakpoint` stops it at each call with an interactive `c` / `bt` / `kbt` prompt |
| `--latency-ms` | `5.0` | Threshold above which a syscall triggers a `[SLOW CALL]` warning with a stack trace |
| `--deadlock-sec` | `2.0` | How long a wait must persist before it's reported as part of a deadlock cycle (`0` disables deadlock detection) |

### Example: deadlock detection

```bash
sudo python3 ebpf_debugger_1.py dyn_deadlock --mode=trace
./dyn_deadlock
```
Expect a `[!!] DEADLOCK DETECTED` report naming the wait-for cycle, the locks,
their owners, and each blocked thread's stack, a couple of seconds in.

### Example: a real anti-debugging target (Kiteshield)

```bash
sudo python3 ebpf_debugger_1.py hello_loop.ks --mode=trace
./hello_loop.ks
```
DMAAUS follows the loader's fork into the protected child and traces it,
including the payload's hidden output — while `strace`/`gdb` are refused by
Kiteshield's own anti-debugging checks.

## Architecture

DMAAUS has a kernel part and a user-space part; the target process is never
modified.

- **Kernel part.** At start-up, DMAAUS generates eBPF C source (inserting the
  target-name comparison and, in breakpoint mode, the `SIGSTOP` call), which
  BCC compiles and the kernel verifier checks. The programs attach to five
  hooks: `sched_process_exec`, `sched_process_exit`,
  `raw_syscalls:sys_enter`, `raw_syscalls:sys_exit`, and a uprobe on
  `__libc_start_main`.
- **User-space part.** A Python controller polls two channels — perf buffers
  (for complete, multi-field events) and the kernel trace pipe (for short
  status messages) — decodes them, runs the deadlock scanner twice a second,
  and prints the frequency summary when a target exits.

Key in-kernel state (BPF maps): `target_pids`, `main_reached`, `fork_flags`,
`syscall_counts`, `syscall_start`, `futex_waits`, `active_reads`,
`user_stacks` / `kernel_stacks`, and the `gate_events` / `latency_events`
perf buffers.

### Two mechanisms worth knowing about

- **The main-function gate.** Full tracing only starts once a process hits
  `__libc_start_main` — this skips dynamic-linker start-up noise. A process
  that never calls it (e.g. a freestanding loader with no libc) is registered
  but its own calls are never traced.
- **Fork-following.** When a traced process forks a *new process* (not a
  pthread — checked via the `CLONE_THREAD` flag), the child is registered for
  tracing immediately, **before** the main-function gate is checked. This is
  what lets DMAAUS follow a loader with no libc into a forked child that does
  have one (e.g. Kiteshield's payload).

## Demonstration Programs

| Program | Behavior | Use case |
|---|---|---|
| `dyn_deadlock` | Two threads lock two mutexes in opposite order, with a 1 s sleep in between | Deadlock |
| `dyn_thrash` | Calls `getpid()` 1,000,000 times in a loop | Frequency |
| `dyn_slowcall` | Parent holds an `flock` for 3 s; a forked child blocks requesting it | Latency |
| `dyn_licensecheck` | TracerPid check, `PTRACE_TRACEME` check, and a 50 ms timing check, then a license-key prompt | Anti-debugging |
| `hello_loop` (packed with Kiteshield as `hello_loop.ks`) | Prints one line and sleeps 30 s | Anti-debugging (real-world) |

## Measured Results

On a worst-case workload (`dyn_thrash`, 1,000,000 `getpid()` calls), mean of 5 runs:

| Configuration | Mean time (s) | Slowdown vs. baseline |
|---|---|---|
| No tool (baseline) | 0.574 | 1.0× |
| **DMAAUS, trace mode** | **2.852** | **5.0×** |
| `strace -c` (count only) | 18.476 | 32.2× |
| `strace` (every call to a file) | 22.669 | 39.5× |

DMAAUS was about **6.5× faster than `strace`** at counting the same calls,
while also capturing a stack trace and streaming an event for every one. This
is a worst case — a normal program, which spends most of its time computing
rather than making syscalls, would show a much smaller relative overhead for
every tool.

## Known Limitations

- **Plainly forked children aren't traced.** A child created by a normal
  `fork()` from code that has *already* passed `__libc_start_main` is
  registered by fork-following but never reaches the main-function gate
  itself (it doesn't call `__libc_start_main` again), so its own syscalls
  aren't traced. This is open — see Future Work.
- **Network calls are traced but not decoded.** `sendto`/`recvfrom` and
  similar are observed but shown as raw argument values, not decoded payloads.
- **Deadlock detection covers mutexes with an identifiable owner** (normal
  glibc mutexes, priority-inheritance mutexes, and `pthread_join`) — not
  condition variables, semaphores, or read-write locks.
- **Stack symbolization can fail** for code mapped into anonymous memory with
  no backing file (e.g. a packer's decrypted payload) — shown as `[unknown]`.
- **Event loss under extreme load.** At very high call rates the perf buffer
  can fill faster than Python drains it (a handful of events out of ~1M in
  testing); the exact per-syscall *counts* are unaffected, since those come
  from a separate kernel map, not the event stream.
- Only two of Kiteshield's four documented anti-debugging checks were
  directly tested (`TracerPid`, and the one-tracer-per-process limit); its
  environment-variable and core-dump checks don't involve `ptrace` and were
  not evaluated.

## Future Work

- Trace plainly forked children by marking them as past the main-function
  gate at fork time, not just registering them.
- Decode network syscall arguments and payloads the same way `write`/`read`
  are decoded.
- Resolve stack symbols while the process is still alive, and investigate
  naming code in anonymous (e.g. packed) memory.
- Extend the deadlock detector to read-write locks and robust mutexes, and
  optionally add lock-order-inversion warnings before a deadlock occurs.
- Measure overhead on more realistic (non-worst-case) workloads.
- Isolate and test Kiteshield's remaining anti-debugging checks, and
  evaluate against other packers.

## Project Structure

```
.
├── ebpf_debugger_1.py        # DMAAUS: the debugger itself
├── showcase_programs/
│   ├── Makefile
│   ├── dyn_deadlock.c
│   ├── dyn_thrash.c
│   ├── dyn_slowcall.c
│   ├── dyn_licensecheck.c
│   └── hello_loop.c          # packed separately with Kiteshield
└── README.md
```

## Team

| Roll No. | Name | Work Package Led |
|---|---|---|
| 102313029 | Aryan Garg | Study — literature survey, tool/technique research |
| 102303946 | Arnav Agrawal | Prototype — first eBPF tracer, SIGSTOP gate, demo programs |
| 102303996 | Utkarsh Garg | Generalise — comm-matching, exit detection, frequency summary |
| 102303342 | Dev | Use Cases — trace mode, deadlock detector, Kiteshield/fork-following |
| 102313028 | Manjeet Prakash Bharti | Verification — static checks, unit tests, end-to-end/control tests |

**Mentor:** Dr. Sourav Roy, Assistant Professor – I, Computer Science and
Engineering Department, TIET, Patiala.

## License

Not yet assigned — add your preferred open-source license (e.g. MIT,
Apache-2.0) here before publishing the repository.

## Acknowledgements / Related Work

DMAAUS builds on ideas from existing eBPF and tracing tooling, including BCC
and bpftrace, and evaluates against **Kiteshield**
(https://github.com/GunshipPenguin/kiteshield), an open-source Linux ELF
packer independently reported by XLab to have been used in real malware
campaigns. See the project report's literature survey for the full list of
sources reviewed.
