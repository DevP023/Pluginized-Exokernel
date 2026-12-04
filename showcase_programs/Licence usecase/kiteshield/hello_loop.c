// hello_loop.c
#include <stdio.h>
#include <unistd.h>
int main(void) {
    puts("Hello from inside Kiteshield");
    fflush(stdout);
    sleep(30);   // stay alive long enough to actually attempt an attach
    return 0;
}
