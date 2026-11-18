#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>

void trigger_invalid_pointer(void) {
    char *bad_buffer = (char *)0x12345678;
    write(1, bad_buffer, 30);
}

int main(void) {
    printf("[*] Starting target app");

    trigger_invalid_pointer();
    printf("[*] Process completed.\n");
    return 0;
}
