# Scenario 3: File Descriptor Mismanagement & Double Close (file_descriptor_demo)

## Overview
Tracks file handle lifecycles to expose invalid descriptor operations and double-close race conditions that lead to file handle hijacking in multi-threaded applications.

## Target Application (file_descriptor_demo.c)
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>

void operate_on_files() {
    int invalid_fd = 999;
    printf("[*] Attempting operation on invalid FD: %d\n", invalid_fd);
    fflush(stdout);
    close(invalid_fd);

    int fd = open("/dev/null", O_RDONLY);
    if (fd >= 0) {
        printf("[*] Successfully opened /dev/null as FD %d\n", fd);
        fflush(stdout);
        close(fd);
        printf("[*] Triggering double close on FD %d...\n", fd);
        fflush(stdout);
        close(fd);
    }
}

int main() {
    printf("[*] Starting buggy file handler app...\n");
    fflush(stdout);
    operate_on_files();
    return 0;
}

## Setup & Execution
1. Compile: gcc -g file_descriptor_demo.c -o file_descriptor_demo
2. Launch Debugger: sudo python3 ebpf_debugger.py
3. Run Target: ./file_descriptor_demo

## Expected Output
[!] Breakpoint Hit via SIGSTOP -> sys_close (ID 3)
    Arguments : fd: 999
[!] Breakpoint Hit via SIGSTOP -> sys_close (ID 3)
    Arguments : fd: 3
[!] Breakpoint Hit via SIGSTOP -> sys_close (ID 3)
    Arguments : fd: 3
