/* Shared bounded socket transport for NSS and PAM. The daemon owns all policy. */
#ifndef DGP_PROTOCOL_H
#define DGP_PROTOCOL_H
#include <errno.h>
#include <json-c/json.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#ifndef DGP_SOCKET
#define DGP_SOCKET "/run/dgp/unixd.sock"
#endif
#define DGP_MAX_MESSAGE (512 * 1024)

/* Return only a successful JSON result. The caller owns the returned reference. */
static json_object *dgp_call(json_object *request) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct timeval deadline = { .tv_sec = 10 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &deadline, sizeof deadline);
    struct sockaddr_un address = { .sun_family = AF_UNIX };
#ifdef __FreeBSD__
    address.sun_len = sizeof address;
#endif
    if (strlen(DGP_SOCKET) >= sizeof address.sun_path) { close(fd); return NULL; }
    strcpy(address.sun_path, DGP_SOCKET);
    if (connect(fd, (struct sockaddr *)&address, sizeof address) != 0) { close(fd); return NULL; }
    const char *encoded = json_object_to_json_string_ext(request, JSON_C_TO_STRING_PLAIN);
    size_t size = strlen(encoded);
    size_t sent = 0;
    while (sent < size) {
        ssize_t count = send(fd, encoded + sent, size - sent, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { close(fd); return NULL; }
        sent += (size_t)count;
    }
    if (send(fd, "\n", 1, MSG_NOSIGNAL) != 1) { close(fd); return NULL; }
    char *buffer = malloc(DGP_MAX_MESSAGE + 1);
    if (!buffer) { close(fd); return NULL; }
    size_t used = 0;
    while (used < DGP_MAX_MESSAGE) {
        ssize_t count = recv(fd, buffer + used, DGP_MAX_MESSAGE - used, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        used += (size_t)count;
        if (buffer[used - 1] == '\n') break;
    }
    close(fd);
    buffer[used] = '\0';
    json_object *response = used && buffer[used - 1] == '\n' ? json_tokener_parse(buffer) : NULL;
    free(buffer);
    json_object *result = NULL;
    if (response) {
        if (json_object_object_get_ex(response, "result", &result)) json_object_get(result);
        json_object_put(response);
    }
    return result;
}

/* The external account name remains JSON data, never shell syntax. */
static json_object *dgp_request(const char *command, const char *name) {
    json_object *request = json_object_new_object();
    json_object_object_add(request, "command", json_object_new_string(command));
    if (name) json_object_object_add(request, "name", json_object_new_string(name));
    return request;
}
#endif
