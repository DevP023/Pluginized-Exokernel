/* Tight loop of a real syscall (getpid is NOT cached by modern glibc). 1M calls. */
#include <stdio.h>
#include <unistd.h>
int main(void) {
    printf("dyn_thrash: starting 1,000,000 getpid() calls...\n"); fflush(stdout);
    for (long i = 0; i < 1000000; i++) getpid();
    printf("dyn_thrash: done.\n");
    return 0;
}
