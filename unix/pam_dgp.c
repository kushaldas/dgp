/* PAM grants only host login. DGP never returns an HTTP session to this adapter. */
#define PAM_SM_AUTH
#define PAM_SM_ACCOUNT
#define PAM_SM_SESSION
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include "protocol.h"

/* Only successful account authorization enables the privileged session task. */
static char directory_account;

static int authorize(pam_handle_t *handle, const char *command, const char *password) {
    const char *name = NULL;
    if (pam_get_user(handle, &name, NULL) != PAM_SUCCESS || !name) return PAM_USER_UNKNOWN;
    json_object *request = dgp_request(command, name);
    if (password) json_object_object_add(request, "password", json_object_new_string(password));
    json_object *response = dgp_call(request);
    json_object_put(request);
    if (!response) return PAM_AUTHINFO_UNAVAIL;
    int accepted = json_object_get_boolean(response);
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
    (void)flags; (void)argc; (void)argv;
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
