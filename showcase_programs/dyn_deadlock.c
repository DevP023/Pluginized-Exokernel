/* Classic AB-BA deadlock: thread 1 locks A then wants B; thread 2 locks B then wants A. */
#include <stdio.h>
#include <pthread.h>
#include <unistd.h>

pthread_mutex_t lock_a = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t lock_b = PTHREAD_MUTEX_INITIALIZER;

void *thread1(void *arg) {
    pthread_mutex_lock(&lock_a);
    printf("thread1: holds A, waiting for B...\n"); fflush(stdout);
    sleep(1);                      /* widen the race window so both threads definitely collide */
    pthread_mutex_lock(&lock_b);   /* <-- this is where thread1 blocks forever */
    printf("thread1: got both (unreachable)\n");
    pthread_mutex_unlock(&lock_b);
    pthread_mutex_unlock(&lock_a);
    return NULL;
}

void *thread2(void *arg) {
    pthread_mutex_lock(&lock_b);
    printf("thread2: holds B, waiting for A...\n"); fflush(stdout);
    sleep(1);
    pthread_mutex_lock(&lock_a);   /* <-- this is where thread2 blocks forever */
    printf("thread2: got both (unreachable)\n");
    pthread_mutex_unlock(&lock_a);
    pthread_mutex_unlock(&lock_b);
    return NULL;
}

int main(void) {
    pthread_t t1, t2;
    printf("dyn_deadlock: starting two threads that will deadlock in ~1s...\n");
    pthread_create(&t1, NULL, thread1, NULL);
    pthread_create(&t2, NULL, thread2, NULL);
    pthread_join(t1, NULL);   /* never returns */
    pthread_join(t2, NULL);
    return 0;
}
