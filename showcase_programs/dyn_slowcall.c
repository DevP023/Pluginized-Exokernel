/* Parent holds an flock() for 3s; child's flock() call blocks for ~3s waiting on it.
   The slow syscall is real (flock), not a sleep disguised as one. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/wait.h>

int main(void) {
    const char *path = "/tmp/dyn_slowcall.lock";
    int fd = open(path, O_CREAT | O_RDWR, 0644);
    if (fd < 0) { perror("open"); return 1; }

    pid_t child = fork();
    if (child == 0) {
        int cfd = open(path, O_RDWR);
        printf("dyn_slowcall(child): requesting lock...\n"); fflush(stdout);
        flock(cfd, LOCK_EX);              /* <-- blocks here until parent releases */
        printf("dyn_slowcall(child): got the lock.\n");
        flock(cfd, LOCK_UN);
        close(cfd);
        _exit(0);
    }

    flock(fd, LOCK_EX);
    printf("dyn_slowcall(parent): holding lock for 3s...\n"); fflush(stdout);
    sleep(3);
    flock(fd, LOCK_UN);
    waitpid(child, NULL, 0);
    close(fd);
    unlink(path);
    return 0;
}
