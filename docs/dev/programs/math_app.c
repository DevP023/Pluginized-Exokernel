#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <signal.h>

void generate_multi_domain_syscalls() {
    // --- 1. PROCESS & IDENTITY DOMAIN ---
    printf("[Target] Executing Domain 1: Process Identity (sys_getpid, sys_getppid)...\n");
    fflush(stdout);
    
    pid_t my_pid = getpid();
    pid_t parent_pid = getppid();
    
    printf("[Target] Finished Domain 1 (PID: %d, PPID: %d)\n", my_pid, parent_pid);
    fflush(stdout);

    // --- 2. TIME & CLOCK DOMAIN ---
    printf("[Target] Executing Domain 2: Time & Clock (sys_clock_nanosleep)...\n");
    fflush(stdout);
    
    struct timespec ts = {0, 50000000}; // 50ms
    nanosleep(&ts, NULL);
    
    printf("[Target] Finished Domain 2.\n");
    fflush(stdout);

    // --- 3. FILE DESCRIPTOR & I/O MANIPULATION DOMAIN ---
    printf("[Target] Executing Domain 3: File Descriptor Ops (sys_dup, sys_close)...\n");
    fflush(stdout);
    
    int dup_fd = dup(STDOUT_FILENO);
    if (dup_fd != -1) {
        close(dup_fd);
    }
    
    printf("[Target] Finished Domain 3.\n");
    fflush(stdout);

    // --- 4. SIGNAL & SCHEDULING DOMAIN ---
    printf("[Target] Executing Domain 4: Signal Mask (sys_rt_sigprocmask)...\n");
    fflush(stdout);
    
    sigset_t oldset;
    sigprocmask(SIG_BLOCK, NULL, &oldset);
    
    printf("[Target] Finished Domain 4.\n");
    fflush(stdout);

    // --- 5. NETWORK / IPC DOMAIN ---
    printf("[Target] Executing Domain 5: Network Stack (sys_socket, sys_close)...\n");
    fflush(stdout);
    
    int dummy_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (dummy_sock != -1) {
        close(dummy_sock);
    }
    
    printf("[Target] Finished Domain 5.\n");
    fflush(stdout);
}

void calculate_complex_math(int base) {
    printf("[Target] Starting multi-domain syscall sequence...\n");
    fflush(stdout);

    generate_multi_domain_syscalls();

    int final_val = (base * 42) ^ 0x0F;
    printf("[Target] Completed. Value: %d\n", final_val);
    fflush(stdout);
}

int main() {
    int input_num;

    printf("[Target] Process started. Waiting for input...\n");
    fflush(stdout);

    printf("Enter a number: ");
    fflush(stdout);

    if (scanf("%d", &input_num) == 1) {
        calculate_complex_math(input_num);
    } else {
        printf("[Target] Invalid input received.\n");
        fflush(stdout);
    }

    printf("[Target] Execution complete. Exiting...\n");
    fflush(stdout);

    return 0;
}
