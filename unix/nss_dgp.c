/* glibc NSS adapter. All returned strings live in the caller's supplied buffer. */
#define _GNU_SOURCE
#include <grp.h>
#include <nss.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include "protocol.h"

/* Query by a name or a decimal ID. The daemon keeps the two lookups separate and
 * every result is checked again against the request before glibc sees it. */
static json_object *lookup(const char *kind, const char *key, const char *by) {
    json_object *request = dgp_request("lookup", NULL);
    json_object_object_add(request, "kind", json_object_new_string(kind));
    json_object_object_add(request, "key", json_object_new_string(key));
    json_object_object_add(request, "by", json_object_new_string(by));
    json_object *value = dgp_call(request);
    json_object_put(request);
    if (value && !json_object_is_type(value, json_type_object)) {
        json_object_put(value);
        return NULL;
    }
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

/* Only a JSON string without embedded NULs; anything else is a malformed record. */
static const char *string_value(json_object *item) {
    if (!json_object_is_type(item, json_type_string)) return NULL;
    const char *value = json_object_get_string(item);
    if (!value || strlen(value) != (size_t)json_object_get_string_len(item)) return NULL;
    return value;
}
static const char *field(json_object *value, const char *key) {
    json_object *item;
    return json_object_object_get_ex(value, key, &item) ? string_value(item) : NULL;
}

/* An integral JSON number that fits uid_t/gid_t, excluding the (id_t)-1 sentinel.
 * A cast would silently turn 4294967296 into 0 (root). */
static int id_field(json_object *value, const char *key, uint32_t *id) {
    json_object *item;
    if (!json_object_object_get_ex(value, key, &item) || !json_object_is_type(item, json_type_int)) return 0;
    errno = 0;
    int64_t number = json_object_get_int64(item);
    if (errno || number < 0 || number >= (int64_t)UINT32_MAX) return 0;
    *id = (uint32_t)number;
    return 1;
}

/* A malformed or mismatched record is absent; never ask glibc to retry it. */
static enum nss_status reject(json_object *value, int *error) {
    json_object_put(value);
    *error = ENOENT;
    return NSS_STATUS_NOTFOUND;
}

/* name/id select a by-name or by-ID request (NULL/-1 for enumeration); a result
 * whose name or number differs from the request is not this caller's entry. */
static enum nss_status passwd_result(json_object *value, struct passwd *result, char *buffer, size_t length, int *error,
                                     const char *name, int64_t id) {
    if (!value) { *error = ENOENT; return NSS_STATUS_NOTFOUND; }
    if (!json_object_is_type(value, json_type_object)) return reject(value, error);
#ifdef __FreeBSD__
    /* Local files lack login-class/expiry fields. Let native files/compat read
     * the complete passwd database rather than synthesize an unexpired user. */
    if (json_object_get_boolean(json_object_object_get(value, "local"))) {
        json_object_put(value); *error = 0; return NSS_STATUS_NOTFOUND;
    }
#endif
    const char *pw_name = field(value, "name"), *gecos = field(value, "display_name");
    const char *home = field(value, "home"), *shell = field(value, "shell");
    uint32_t gid, uid;
    if (!pw_name || !*pw_name || !gecos || !home || !shell || !id_field(value, "gidnumber", &gid))
        return reject(value, error);
    if (json_object_object_get_ex(value, "uidnumber", NULL)) {
        if (!id_field(value, "uidnumber", &uid)) return reject(value, error);
    } else {
        uid = gid;
    }
    if ((name && strcmp(pw_name, name) != 0) || (id >= 0 && (int64_t)uid != id)) return reject(value, error);
#ifdef __FreeBSD__
    result->pw_class = copy_string(&buffer, &length, "");
    result->pw_change = result->pw_expire = 0;
    result->pw_fields = _PWF_NAME | _PWF_PASSWD | _PWF_UID | _PWF_GID |
        _PWF_CHANGE | _PWF_CLASS | _PWF_GECOS | _PWF_DIR | _PWF_SHELL | _PWF_EXPIRE;
    if (!result->pw_class) { json_object_put(value); *error = ERANGE; return NSS_STATUS_TRYAGAIN; }
#endif
    result->pw_name = copy_string(&buffer, &length, pw_name);
    result->pw_passwd = copy_string(&buffer, &length, "x");
    result->pw_gecos = copy_string(&buffer, &length, gecos);
    result->pw_dir = copy_string(&buffer, &length, home);
    result->pw_shell = copy_string(&buffer, &length, shell);
    result->pw_gid = (gid_t)gid;
    result->pw_uid = (uid_t)uid;
    json_object_put(value);
    if (!result->pw_name || !result->pw_passwd || !result->pw_gecos || !result->pw_dir || !result->pw_shell) {
        *error = ERANGE; return NSS_STATUS_TRYAGAIN;
    }
    return NSS_STATUS_SUCCESS;
}

/* Account and group buffers are separate; an account's private group is synthesized by DGP. */
enum nss_status _nss_dgp_getpwnam_r(const char *name, struct passwd *result, char *buffer, size_t length, int *error) {
    return passwd_result(lookup("accounts", name, "name"), result, buffer, length, error, name, -1);
}
enum nss_status _nss_dgp_getpwuid_r(uid_t uid, struct passwd *result, char *buffer, size_t length, int *error) {
    char key[32]; snprintf(key, sizeof key, "%ju", (uintmax_t)uid);
    return passwd_result(lookup("accounts", key, "id"), result, buffer, length, error, NULL, (int64_t)uid);
}

static enum nss_status group_result(json_object *value, struct group *result, char *buffer, size_t length, int *error,
                                    const char *name, int64_t id) {
    if (!value) { *error = ENOENT; return NSS_STATUS_NOTFOUND; }
    if (!json_object_is_type(value, json_type_object)) return reject(value, error);
    json_object *members;
    const char *gr_name = field(value, "name");
    uint32_t gid;
    if (!gr_name || !*gr_name || !id_field(value, "gidnumber", &gid) ||
        !json_object_object_get_ex(value, "members", &members) || !json_object_is_type(members, json_type_array))
        return reject(value, error);
    if ((name && strcmp(gr_name, name) != 0) || (id >= 0 && (int64_t)gid != id)) return reject(value, error);
    size_t count = json_object_array_length(members);
    if (count > 4096) return reject(value, error);
    for (size_t i = 0; i < count; ++i)
        if (!string_value(json_object_array_get_idx(members, i))) return reject(value, error);
    size_t padding = (sizeof(char *) - (uintptr_t)buffer % sizeof(char *)) % sizeof(char *);
    if (padding > length || (count + 1) * sizeof(char *) > length - padding) {
        json_object_put(value); *error = ERANGE; return NSS_STATUS_TRYAGAIN;
    }
    buffer += padding; length -= padding;
    result->gr_mem = (char **)buffer;
    buffer += (count + 1) * sizeof(char *); length -= (count + 1) * sizeof(char *);
    for (size_t i = 0; i < count; ++i) {
        result->gr_mem[i] = copy_string(&buffer, &length, string_value(json_object_array_get_idx(members, i)));
        if (!result->gr_mem[i]) { json_object_put(value); *error = ERANGE; return NSS_STATUS_TRYAGAIN; }
    }
    result->gr_mem[count] = NULL;
    result->gr_name = copy_string(&buffer, &length, gr_name);
    result->gr_passwd = copy_string(&buffer, &length, "x");
    result->gr_gid = (gid_t)gid;
    json_object_put(value);
    if (!result->gr_name || !result->gr_passwd) { *error = ERANGE; return NSS_STATUS_TRYAGAIN; }
    return NSS_STATUS_SUCCESS;
}
enum nss_status _nss_dgp_getgrnam_r(const char *name, struct group *result, char *buffer, size_t length, int *error) {
    return group_result(lookup("groups", name, "name"), result, buffer, length, error, name, -1);
}
enum nss_status _nss_dgp_getgrgid_r(gid_t gid, struct group *result, char *buffer, size_t length, int *error) {
    char key[32]; snprintf(key, sizeof key, "%ju", (uintmax_t)gid);
    return group_result(lookup("groups", key, "id"), result, buffer, length, error, NULL, (int64_t)gid);
}

/* Supplementary groups of exactly the named account; malformed entries are skipped.
 * Returns 0 when the record is not the requested account. */
static int memberships(json_object *value, const char *name, json_object **groups, size_t *count) {
    json_object *list;
    const char *account = field(value, "name");
    *groups = NULL;
    *count = 0;
    if (!account || strcmp(account, name) != 0) return 0;
    if (json_object_object_get_ex(value, "groups", &list) && json_object_is_type(list, json_type_array)) {
        *groups = list;
        *count = json_object_array_length(list);
    }
    return 1;
}
static int membership_gid(json_object *groups, size_t index, gid_t *gid) {
    json_object *group = json_object_array_get_idx(groups, index);
    uint32_t number;
    if (!json_object_is_type(group, json_type_object) || !id_field(group, "gidnumber", &number)) return 0;
    *gid = (gid_t)number;
    return 1;
}

/* glibc owns the group vector; append supplementary IDs without duplicates. */
enum nss_status _nss_dgp_initgroups_dyn(const char *name, gid_t primary, long int *start, long int *size, gid_t **groups, long int limit, int *error) {
    json_object *value = lookup("accounts", name, "name");
    if (!value) { *error = ENOENT; return NSS_STATUS_NOTFOUND; }
    json_object *list;
    size_t count;
    if (!memberships(value, name, &list, &count)) return reject(value, error);
    for (size_t i = 0; i < count; ++i) {
        gid_t gid;
        if (!membership_gid(list, i, &gid)) continue;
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
    enum nss_status status = passwd_result(value, result, buffer, length, error, NULL, -1);
    if (status == NSS_STATUS_SUCCESS) ++passwd_index;
    return status;
}
enum nss_status _nss_dgp_setgrent(int stayopen) { (void)stayopen; group_index = 0; return NSS_STATUS_SUCCESS; }
enum nss_status _nss_dgp_endgrent(void) { group_index = 0; return NSS_STATUS_SUCCESS; }
enum nss_status _nss_dgp_getgrent_r(struct group *result, char *buffer, size_t length, int *error) {
    enum nss_status status = group_result(enumerate("groups", group_index), result, buffer, length, error, NULL, -1);
    if (status == NSS_STATUS_SUCCESS) ++group_index;
    return status;
}
