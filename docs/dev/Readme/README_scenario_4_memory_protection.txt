# Scenario 4: Memory Protection & Page Fault Audit (math_app)

## Overview
Audits dynamic memory mappings (sys_mmap), page alignment, and protection flag changes (sys_mprotect) that cause permission violation crashes (SIGSEGV).

## Target Application (math_app.c)
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

void allocate_and_compute() {
    size_t size = 4096;
    printf("[*] Requesting raw page mapping via mmap...\n");
    fflush(stdout);

    void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) return;

    printf("[*] Mapped page at %p. Restricting permissions to Read-Only...\n", ptr);
    fflush(stdout);

    mprotect(ptr, size, PROT_READ);

    printf("[*] Attempting to write to read-only memory at %p...\n", ptr);
    fflush(stdout);

    *(int *)ptr = 42; // Triggers SIGSEGV
    munmap(ptr, size);
}

int main() {
    printf("[*] Starting math app memory mapping demo...\n");
    fflush(stdout);
    allocate_and_compute();
    return 0;
}

## Setup & Execution
1. Compile: gcc -g math_app.c -o math_app
2. Launch Debugger: sudo python3 ebpf_debugger.py
3. Run Target: ./math_app

## Expected Output
[!] Breakpoint Hit via SIGSTOP -> sys_mmap (ID 9)
    Arguments : addr: 0x0, len: 4096, prot: 0x3, flags: 0x22, fd: 4294967295
[!] Breakpoint Hit via SIGSTOP -> sys_mprotect (ID 10)
    Arguments : addr: 0x74d6ba0be000, len: 4096, prot: 0x1
