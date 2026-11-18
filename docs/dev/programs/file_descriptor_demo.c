#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>

void operate_on_files() {
    int invalid_fd = 999;
    printf("[*] Attempting operation on invalid FD: %d\n", invalid_fd);
    fflush(stdout);
    
    // Triggers sys_close (ID 3) with invalid argument
    close(invalid_fd);

    int fd = open("/dev/null", O_RDONLY);
    if (fd >= 0) {
        printf("[*] Successfully opened /dev/null as FD %d\n", fd);
        fflush(stdout);
        
        // Proper close
        close(fd);
        
        // Bug: Double-close on recycled or closed descriptor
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
