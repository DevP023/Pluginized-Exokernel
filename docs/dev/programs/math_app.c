#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void generate_noise_syscalls() {
    // 1. Forces a memory heap adjustment (Triggers sys_brk / sys_mmap hooks)
    void *ptr1 = malloc(1024);
    void *ptr2 = malloc(4096);
    
    // 2. Duplicates standard output descriptor (Triggers sys_dup / sys_dup2)
    int temp_fd = dup(STDOUT_FILENO);
    
    // Clean up memory and file descriptors to keep things stable
    if (ptr1) free(ptr1);
    if (ptr2) free(ptr2);
    if (temp_fd != -1) close(temp_fd);
}

void calculate_complex_math(int base) {
    printf("[Target] Passing control to calculate_complex_math()...\n");
    
    // Injecting a storm of infrastructure syscalls right in the middle
    generate_noise_syscalls();
    
    int step1 = base * 42;
    printf("[Target] Step 1: Initiating computation for input base.\n");
    
    int step2 = step1 + 100;
    printf("[Target] Step 2: Multiplying intermediate state by scale factor.\n");
    
    // Injecting another batch before the final step
    generate_noise_syscalls();
    
    int final_val = step2 ^ 0x0F;
    printf("[Target] Step 3: Performing final bitwise adjustment operations.\n");
    printf("[Target] Completed. Final Output Value: %d\n", final_val);
}

int main() {
    int input_num;
    printf("Enter a number to process: ");
    if (scanf("%d", &input_num) != 1) {
        return 1;
    }
    
    calculate_complex_math(input_num);
    
    // Final round of system calls right before exiting
    generate_noise_syscalls();
    
    return 0;
}
