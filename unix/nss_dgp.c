/* glibc NSS adapter. All returned strings live in the caller's supplied buffer. */
#define _GNU_SOURCE
#include <grp.h>
#include <nss.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include "protocol.h"

/* Query by a name or decimal ID; local-file precedence is evaluated in the daemon. */
static json_object *lookup(const char *kind, const char *key) {
    json_object *request = dgp_request("lookup", NULL);
    json_object_object_add(request, "kind", json_object_new_string(kind));
    json_object_object_add(request, "key", json_object_new_string(key));
    json_object *value = dgp_call(request);
    json_object_put(request);
    return value;
}

/* Append a NUL-terminated string with checked capacity, advancing the cursor. */
static char *copy_string(char **buffer, size_t *remaining, const char *value) {
    if (!value) return NULL;
    size_t size = strlen(value) + 1;
    if (size > *remaining) return NULL;
    char *start = *buffer;
    memcpy(start, value, size);
    *buffer += size;
    *remaining -= size;
    return start;
}

/* json-c returns NULL for absent string fields; copy_string rejects them. */
static const char *field(json_object *value, const char *key) {
    return json_object_get_string(json_object_object_get(value, key));
}

static enum nss_status passwd_result(json_object *value, struct passwd *result, char *buffer, size_t length, int *error) {
    if (!value) { *error = ENOENT; return NSS_STATUS_NOTFOUND; }
#ifdef __FreeBSD__
    /* Local files lack login-class/expiry fields. Let native files/compat read
     * the complete passwd database rather than synthesize an unexpired user. */
    if (json_object_get_boolean(json_object_object_get(value, "local"))) {
        json_object_put(value); *error = 0; return NSS_STATUS_NOTFOUND;
    }
    result->pw_class = copy_string(&buffer, &length, "");
    result->pw_change = result->pw_expire = 0;
    result->pw_fields = _PWF_NAME | _PWF_PASSWD | _PWF_UID | _PWF_GID |
        _PWF_CHANGE | _PWF_CLASS | _PWF_GECOS | _PWF_DIR | _PWF_SHELL | _PWF_EXPIRE;
    if (!result->pw_class) { json_object_put(value); *error = ERANGE; return NSS_STATUS_TRYAGAIN; }
#endif
    result->pw_name = copy_string(&buffer, &length, field(value, "name"));
    result->pw_passwd = copy_string(&buffer, &length, "x");
    result->pw_gecos = copy_string(&buffer, &length, field(value, "display_name"));
    result->pw_dir = copy_string(&buffer, &length, field(value, "home"));
    result->pw_shell = copy_string(&buffer, &length, field(value, "shell"));
    result->pw_gid = (gid_t)json_object_get_int64(json_object_object_get(value, "gidnumber"));
    json_object *uid = json_object_object_get(value, "uidnumber");
    result->pw_uid = uid ? (uid_t)json_object_get_int64(uid) : result->pw_gid;
    json_object_put(value);
    if (!result->pw_name || !result->pw_passwd || !result->pw_gecos || !result->pw_dir || !result->pw_shell) {
        *error = ERANGE; return NSS_STATUS_TRYAGAIN;
    }
    return NSS_STATUS_SUCCESS;
}

/* Account and group buffers are separate; an account's private group is synthesized by DGP. */
enum nss_status _nss_dgp_getpwnam_r(const char *name, struct passwd *result, char *buffer, size_t length, int *error) {
    return passwd_result(lookup("accounts", name), result, buffer, length, error);
}
enum nss_status _nss_dgp_getpwuid_r(uid_t uid, struct passwd *result, char *buffer, size_t length, int *error) {
    char key[32]; snprintf(key, sizeof key, "%ju", (uintmax_t)uid);
    return passwd_result(lookup("accounts", key), result, buffer, length, error);
}

static enum nss_status group_result(json_object *value, struct group *result, char *buffer, size_t length, int *error) {
    if (!value) { *error = ENOENT; return NSS_STATUS_NOTFOUND; }
    json_object *members = json_object_object_get(value, "members");
    size_t count = json_object_array_length(members);
    size_t padding = (sizeof(char *) - (uintptr_t)buffer % sizeof(char *)) % sizeof(char *);
    if (count > 4096 || padding > length || (count + 1) * sizeof(char *) > length - padding) {
        json_object_put(value); *error = ERANGE; return NSS_STATUS_TRYAGAIN;
    }
    buffer += padding; length -= padding;
    result->gr_mem = (char **)buffer;
    buffer += (count + 1) * sizeof(char *); length -= (count + 1) * sizeof(char *);
    for (size_t i = 0; i < count; ++i) {
        result->gr_mem[i] = copy_string(&buffer, &length, json_object_get_string(json_object_array_get_idx(members, i)));
        if (!result->gr_mem[i]) { json_object_put(value); *error = ERANGE; return NSS_STATUS_TRYAGAIN; }
    }
    result->gr_mem[count] = NULL;
    result->gr_name = copy_string(&buffer, &length, field(value, "name"));
    result->gr_passwd = copy_string(&buffer, &length, "x");
    result->gr_gid = (gid_t)json_object_get_int64(json_object_object_get(value, "gidnumber"));
    json_object_put(value);
    if (!result->gr_name || !result->gr_passwd) { *error = ERANGE; return NSS_STATUS_TRYAGAIN; }
    return NSS_STATUS_SUCCESS;
}
enum nss_status _nss_dgp_getgrnam_r(const char *name, struct group *result, char *buffer, size_t length, int *error) {
    return group_result(lookup("groups", name), result, buffer, length, error);
}
enum nss_status _nss_dgp_getgrgid_r(gid_t gid, struct group *result, char *buffer, size_t length, int *error) {
    char key[32]; snprintf(key, sizeof key, "%ju", (uintmax_t)gid);
    return group_result(lookup("groups", key), result, buffer, length, error);
}

/* glibc owns the group vector; append supplementary IDs without duplicates. */
enum nss_status _nss_dgp_initgroups_dyn(const char *name, gid_t primary, long int *start, long int *size, gid_t **groups, long int limit, int *error) {
    json_object *value = lookup("accounts", name);
    if (!value) { *error = ENOENT; return NSS_STATUS_NOTFOUND; }
    json_object *memberships = json_object_object_get(value, "groups");
    size_t count = memberships ? json_object_array_length(memberships) : 0;
    for (size_t i = 0; i < count; ++i) {
        json_object *group = json_object_array_get_idx(memberships, i);
        gid_t gid = (gid_t)json_object_get_int64(json_object_object_get(group, "gidnumber"));
        int duplicate = gid == primary;
        for (long j = 0; j < *start; ++j) if ((*groups)[j] == gid) duplicate = 1;
        if (duplicate || (limit > 0 && *start >= limit)) continue;
        if (*start >= *size) {
            long next = *size ? *size * 2 : 16;
            if (limit > 0 && next > limit) next = limit;
            if (next <= *size || (size_t)next > SIZE_MAX / sizeof(gid_t)) { json_object_put(value); *error = ENOMEM; return NSS_STATUS_TRYAGAIN; }
            gid_t *expanded = realloc(*groups, (size_t)next * sizeof(gid_t));
            if (!expanded) { json_object_put(value); *error = ENOMEM; return NSS_STATUS_TRYAGAIN; }
            *groups = expanded; *size = next;
        }
        (*groups)[(*start)++] = gid;
    }
    json_object_put(value);
    return NSS_STATUS_SUCCESS;
}

/* Each caller thread gets an independent enumeration cursor. ERANGE retries do not advance. */
static _Thread_local size_t passwd_index;
static _Thread_local size_t group_index;
static json_object *enumerate(const char *kind, size_t index) {
    json_object *request = dgp_request("enumerate", NULL);
    json_object_object_add(request, "kind", json_object_new_string(kind));
    json_object_object_add(request, "index", json_object_new_int64((int64_t)index));
    json_object *result = dgp_call(request);
    json_object_put(request);
    return result;
}
enum nss_status _nss_dgp_setpwent(int stayopen) { (void)stayopen; passwd_index = 0; return NSS_STATUS_SUCCESS; }
enum nss_status _nss_dgp_endpwent(void) { passwd_index = 0; return NSS_STATUS_SUCCESS; }
enum nss_status _nss_dgp_getpwent_r(struct passwd *result, char *buffer, size_t length, int *error) {
    json_object *value = enumerate("accounts", passwd_index);
#ifdef __FreeBSD__
    /* Skip cached locals, which will be enumerated with native expiry metadata. */
    while (value && json_object_get_boolean(json_object_object_get(value, "local"))) {
        json_object_put(value);
        value = enumerate("accounts", ++passwd_index);
    }
#endif
    enum nss_status status = passwd_result(value, result, buffer, length, error);
    if (status == NSS_STATUS_SUCCESS) ++passwd_index;
    return status;
}
enum nss_status _nss_dgp_setgrent(int stayopen) { (void)stayopen; group_index = 0; return NSS_STATUS_SUCCESS; }
enum nss_status _nss_dgp_endgrent(void) { group_index = 0; return NSS_STATUS_SUCCESS; }
enum nss_status _nss_dgp_getgrent_r(struct group *result, char *buffer, size_t length, int *error) {
    enum nss_status status = group_result(enumerate("groups", group_index), result, buffer, length, error);
    if (status == NSS_STATUS_SUCCESS) ++group_index;
    return status;
}
