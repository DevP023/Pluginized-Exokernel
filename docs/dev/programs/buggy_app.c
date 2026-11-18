#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

void trigger_bad_pointer_syscall() {
    printf("[BuggyApp] Attempting to write to stdout using an invalid memory pointer (0x12345678)...\n");
    fflush(stdout);

    // Bad pointer: 0x12345678 is unmapped memory in user space
    char *bad_ptr = (char *)0x12345678;

    // Direct syscall: write(fd=1, buf=bad_ptr, count=30)
    ssize_t result = write(STDOUT_FILENO, bad_ptr, 30);

    if (result < 0) {
        perror("[BuggyApp] Syscall failed as expected");
    }
}

void normal_execution_flow() {
    printf("[BuggyApp] Performing normal initialization operations...\n");
    fflush(stdout);
    
    // Simple sleep to let us inspect stack traces
    usleep(100000); 
}

int main() {
    printf("[BuggyApp] Starting application logic...\n");
    fflush(stdout);

    normal_execution_flow();

    // Trigger the syscall parameter bug
    trigger_bad_pointer_syscall();

    printf("[BuggyApp] Exiting program cleanly.\n");
    fflush(stdout);

    return 0;
}
