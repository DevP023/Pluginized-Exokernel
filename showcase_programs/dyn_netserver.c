/* Minimal TCP loopback server on 127.0.0.1:9090. Echoes one message, then exits. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(9090);
    bind(srv, (struct sockaddr *)&addr, sizeof addr);
    listen(srv, 1);
    printf("dyn_netserver: listening on 127.0.0.1:9090\n"); fflush(stdout);

    int client = accept(srv, NULL, NULL);
    char buf[128] = {0};
    ssize_t n = recv(client, buf, sizeof buf - 1, 0);     /* compiles to sys_recvfrom */
    printf("dyn_netserver: received %zd bytes: \"%s\"\n", n, buf);
    const char *reply = "ack-from-server";
    send(client, reply, strlen(reply), 0);                /* compiles to sys_sendto */

    close(client);
    close(srv);
    return 0;
}
