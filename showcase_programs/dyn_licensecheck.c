/*
 * "VaultGuard CLI" v2.1 -- a fictional licensed tool, built as a demo for
 * showing anti-debug techniques and how an eBPF-based observer compares
 * to ptrace-based tools. Not a real product; no real license logic.
 *
 * Three independent anti-debug checks, each one a technique real software uses:
 *   1. TracerPid check            (defeated: your debugger never calls ptrace)
 *   2. ptrace(PTRACE_TRACEME)     (defeated: same reason)
 *   3. Timing check around a few syscalls (defeated only in --stealth mode)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/ptrace.h>

static int check_tracerpid(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long tracer = 0;
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, "TracerPid:", 10)) tracer = atol(line + 10);
    if (f) fclose(f);
    return tracer != 0;
}

static int check_ptrace_traceme(void) {
    /* If a ptrace-based tool is already attached, this call fails. */
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) return 1;
    return 0;
}

static long long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static int check_timing(void) {
    long long t0 = now_ns();
    for (int i = 0; i < 5; i++) getpid();   /* a few cheap real syscalls */
    long long ms = (now_ns() - t0) / 1000000;
    return ms > 50;   /* anything over 50ms here is not normal execution */
}

static void license_prompt(void) {
    char key[64];
    printf("VaultGuard CLI v2.1\n");
    printf("Enter license key: ");
    fflush(stdout);
    if (!fgets(key, sizeof key, stdin)) return;
    key[strcspn(key, "\n")] = 0;
    write(1, "Checking license server...\n", 28);
    if (strcmp(key, "DEMO-1234") == 0)
        write(1, "License accepted. Welcome.\n", 27);
    else
        write(1, "Invalid license key.\n", 21);
}

int main(void) {
    printf("[VaultGuard] performing integrity checks...\n");

    if (check_tracerpid()) {
        printf("[VaultGuard] Integrity check failed (code 0x01). Exiting.\n");
        return 1;
    }
    if (check_ptrace_traceme()) {
        printf("[VaultGuard] Integrity check failed (code 0x02). Exiting.\n");
        return 1;
    }
    if (check_timing()) {
        printf("[VaultGuard] Integrity check failed (code 0x03). Exiting.\n");
        return 1;
    }

    printf("[VaultGuard] integrity checks passed.\n");
    license_prompt();
    return 0;
}
