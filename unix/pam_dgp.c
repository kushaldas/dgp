/* PAM grants only host login. DGP never returns an HTTP session to this adapter. */
#define PAM_SM_AUTH
#define PAM_SM_ACCOUNT
#define PAM_SM_SESSION
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#ifdef __linux__
#include <security/pam_ext.h>
#endif
#include <stdio.h>
#include "protocol.h"

/* Only successful account authorization enables the privileged session task. */
static char directory_account;

/* OpenPAM lacks Linux's extended control syntax and pam_localuser. Trust the
 * daemon's local-precedence decision while it is available. If unavailable,
 * recognize only an actual local passwd-file name (never an NSS lookup). The
 * subsequent required pam_unix account check retains native expiry policy. */
static int local_account(pam_handle_t *handle) {
    const char *name = NULL;
    if (pam_get_user(handle, &name, NULL) != PAM_SUCCESS || !name) return 0;
    json_object *request = dgp_request("lookup", NULL);
    json_object_object_add(request, "kind", json_object_new_string("accounts"));
    json_object_object_add(request, "key", json_object_new_string(name));
    json_object_object_add(request, "by", json_object_new_string("name"));
    json_object *response = dgp_call(request);
    json_object_put(request);
    if (response) {
        int local = json_object_get_boolean(json_object_object_get(response, "local"));
        json_object_put(response);
        return local;
    }
    FILE *file = fopen("/etc/passwd", "r");
    if (!file) return 0;
    char *line = NULL; size_t capacity = 0; int found = 0;
    while (getline(&line, &capacity, file) != -1) {
        char *colon = strchr(line, ':');
        if (colon && (size_t)(colon - line) == strlen(name) && !strncmp(line, name, strlen(name))) {
            found = 1; break;
        }
    }
    free(line); fclose(file);
    return found;
}

static int authorize(pam_handle_t *handle, const char *command, const char *password) {
    const char *name = NULL;
    if (pam_get_user(handle, &name, NULL) != PAM_SUCCESS || !name) return PAM_USER_UNKNOWN;
    json_object *request = dgp_request(command, name);
    if (password) json_object_object_add(request, "password", json_object_new_string(password));
    json_object *response = dgp_call(request);
    json_object_put(request);
    if (!response) return PAM_AUTHINFO_UNAVAIL;
    /* Only a JSON true accepts; json-c would treat any nonempty value as true. */
    int accepted = json_object_is_type(response, json_type_boolean) && json_object_get_boolean(response);
    json_object_put(response);
    return accepted ? PAM_SUCCESS : PAM_AUTH_ERR;
}
PAM_EXTERN int pam_sm_authenticate(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)flags; (void)argc; (void)argv;
    const char *password = NULL;
    int result = pam_get_authtok(handle, PAM_AUTHTOK, &password, NULL);
    if (result != PAM_SUCCESS || !password) return PAM_AUTH_ERR;
    return authorize(handle, "authenticate", password);
}
PAM_EXTERN int pam_sm_setcred(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)handle; (void)flags; (void)argc; (void)argv; return PAM_SUCCESS;
}
PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)flags;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "local_fallback") && local_account(handle)) {
            if (pam_set_data(handle, "dgp-directory-account", NULL, NULL) != PAM_SUCCESS) return PAM_SYSTEM_ERR;
            return PAM_IGNORE;
        }
    }
    int result = authorize(handle, "authorize", NULL);
    if (pam_set_data(handle, "dgp-directory-account", result == PAM_SUCCESS ? &directory_account : NULL, NULL) != PAM_SUCCESS)
        return PAM_SYSTEM_ERR;
    return result;
}
/* Local-account PAM branches do not acquire a directory-account marker. */
PAM_EXTERN int pam_sm_open_session(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)flags; (void)argc; (void)argv;
    const void *authorized = NULL;
    if (pam_get_data(handle, "dgp-directory-account", &authorized) != PAM_SUCCESS || !authorized) return PAM_IGNORE;
    return authorize(handle, "open-session", NULL);
}
PAM_EXTERN int pam_sm_close_session(pam_handle_t *handle, int flags, int argc, const char **argv) {
    (void)handle; (void)flags; (void)argc; (void)argv; return PAM_SUCCESS;
}
