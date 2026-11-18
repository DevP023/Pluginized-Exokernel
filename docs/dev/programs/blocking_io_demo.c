#include <stdio.h>
#include <unistd.h>
#include <time.h>

void perform_heavy_wait() {
    struct timespec req = { .tv_sec = 60, .tv_nsec = 0 };
    printf("[*] Entering unexpected long wait state...\n");
    fflush(stdout);
    
    // Triggers sys_clock_nanosleep (Syscall ID 230)
    nanosleep(&req, NULL);
}

int main() {
    printf("[*] Starting blocking I/O demo...\n");
    fflush(stdout);
    perform_heavy_wait();
    return 0;
}
