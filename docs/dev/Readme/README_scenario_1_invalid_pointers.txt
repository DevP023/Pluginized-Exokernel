# Scenario 1: Invalid Memory Pointer Inspection (invalid_pointer_demo)

## Overview
Detects invalid memory addresses passed to system calls (such as sys_write) at the kernel boundary before they cause silent application failures or unhandled -EFAULT return codes.

## Target Application (invalid_pointer_demo.c)
#include <stdio.h>
#include <unistd.h>

int main() {
    char *bad_ptr = (char *)0x12345678;
    printf("[*] Attempting sys_write with bad pointer...\n");
    fflush(stdout);
    write(1, bad_ptr, 30);
    printf("[*] Process completed.\n");
    return 0;
}

## Setup & Execution
1. Compile: gcc -g invalid_pointer_demo.c -o invalid_pointer_demo
2. Launch Debugger: sudo python3 ebpf_debugger.py
3. Run Target: ./invalid_pointer_demo

## Expected Output
[+] Kernel caught execution of 'invalid_pointer_demo'! Auto-registered PID: 18900
[TRACE - Output] sys_write (ID 1)
    Target PID: 18900 | STDOUT (1) | 30 bytes
    Buffer Ptr: 0x12345678
    Payload   : ""
