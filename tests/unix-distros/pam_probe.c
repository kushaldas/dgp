/* Exercise the installed distribution PAM stack in a disposable test container. */
#define _GNU_SOURCE
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct secrets { const char *name; char password[1024]; };
/* Supply only the test user's name and stdin password, never print either. */
static int conversation(int count, const struct pam_message **messages,
                        struct pam_response **responses, void *data) {
    struct secrets *secret = data;
    struct pam_response *result = calloc((size_t)count, sizeof(*result));
    if (!result) return PAM_BUF_ERR;
    for (int i = 0; i < count; i++) {
        switch (messages[i]->msg_style) {
        case PAM_PROMPT_ECHO_OFF: result[i].resp = strdup(secret->password); break;
        case PAM_PROMPT_ECHO_ON: result[i].resp = strdup(secret->name); break;
        case PAM_ERROR_MSG: case PAM_TEXT_INFO: break;
        default:
            for (int j = 0; j < i; j++) free(result[j].resp);
            free(result); return PAM_CONV_ERR;
        }
        if ((messages[i]->msg_style == PAM_PROMPT_ECHO_OFF || messages[i]->msg_style == PAM_PROMPT_ECHO_ON) && !result[i].resp) {
            for (int j = 0; j < i; j++) free(result[j].resp);
            free(result); return PAM_BUF_ERR;
        }
    }
    *responses = result;
    return PAM_SUCCESS;
}
/* The optional account mode tests expiry independently of a password prompt. */
int main(int argc, char **argv) {
    if (argc != 4) return 2;
    struct secrets secret = {.name = argv[2]};
    if (!fgets(secret.password, sizeof(secret.password), stdin)) return 2;
    secret.password[strcspn(secret.password, "\r\n")] = 0;
    struct pam_conv conv = {conversation, &secret};
    pam_handle_t *handle = NULL;
    int result = pam_start(argv[1], argv[2], &conv, &handle);
    if (result == PAM_SUCCESS && strcmp(argv[3], "account")) result = pam_authenticate(handle, 0);
    if (result == PAM_SUCCESS) result = pam_acct_mgmt(handle, 0);
    if (result == PAM_SUCCESS && !strcmp(argv[3], "full")) {
        result = pam_open_session(handle, 0);
        if (result == PAM_SUCCESS) result = pam_close_session(handle, 0);
    }
    if (result != PAM_SUCCESS) fprintf(stderr, "PAM rejected the operation: %d\n", result);
    if (handle) pam_end(handle, result);
    explicit_bzero(secret.password, sizeof(secret.password));
    return result == PAM_SUCCESS ? 0 : 1;
}
