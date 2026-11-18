#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

void allocate_and_compute() {
    size_t size = 4096; // 1 page
    printf("[*] Requesting raw page mapping via mmap...\n");
    fflush(stdout);

    // Triggers sys_mmap (ID 9)
    void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap failed");
        return;
    }

    printf("[*] Mapped page at %p. Restricting permissions to Read-Only...\n", ptr);
    fflush(stdout);

    // Triggers sys_mprotect (ID 10)
    mprotect(ptr, size, PROT_READ);

    printf("[*] Attempting to write to read-only memory at %p...\n", ptr);
    fflush(stdout);

    // INTENTIONAL BUG: Dereferencing and writing to a PROT_READ page
    // MMU raises a hardware write-protection fault, triggering SIGSEGV
    *(int *)ptr = 42;

    // Unmapping memory region (Will never be reached)
    printf("[*] Unmapping memory region...\n");
    fflush(stdout);
    munmap(ptr, size);
}

int main() {
    printf("[*] Starting math app memory mapping demo...\n");
    fflush(stdout);
    allocate_and_compute();
    return 0;
}
