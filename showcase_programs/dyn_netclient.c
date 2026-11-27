/* Connects to dyn_netserver, sends one message, prints the reply. Run the server first. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9090);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (connect(sock, (struct sockaddr *)&addr, sizeof addr) != 0) {
        perror("connect (is dyn_netserver running?)"); return 1;
    }

    const char *msg = "hello-from-client";
    send(sock, msg, strlen(msg), 0);                       /* compiles to sys_sendto */
    char buf[128] = {0};
    ssize_t n = recv(sock, buf, sizeof buf - 1, 0);         /* compiles to sys_recvfrom */
    printf("dyn_netclient: server replied %zd bytes: \"%s\"\n", n, buf);
    close(sock);
    return 0;
}
