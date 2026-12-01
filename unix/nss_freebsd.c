/* Native FreeBSD nsswitch ABI over the shared bounded DGP transport/parsers. */
#include <stdarg.h>
#include "nss_dgp.c"

/* The registration data selects the key type without duplicating buffer logic. */
static int passwd_callback(void *retval, void *data, va_list args) {
    intptr_t kind = (intptr_t)data;
    const char *name = NULL; uid_t uid = 0;
    if (kind == 1) name = va_arg(args, const char *);
    if (kind == 2) uid = va_arg(args, uid_t);
    struct passwd *result = va_arg(args, struct passwd *);
    char *buffer = va_arg(args, char *);
    size_t length = va_arg(args, size_t);
    int *error = va_arg(args, int *);
    enum nss_status status;
    *error = 0;
    if (kind == 1) status = _nss_dgp_getpwnam_r(name, result, buffer, length, error);
    else if (kind == 2) status = _nss_dgp_getpwuid_r(uid, result, buffer, length, error);
    else status = _nss_dgp_getpwent_r(result, buffer, length, error);
    *(struct passwd **)retval = status == NSS_STATUS_SUCCESS ? result : NULL;
    return __nss_compat_result(status, *error);
}

static int group_callback(void *retval, void *data, va_list args) {
    intptr_t kind = (intptr_t)data;
    const char *name = NULL; gid_t gid = 0;
    if (kind == 1) name = va_arg(args, const char *);
    if (kind == 2) gid = va_arg(args, gid_t);
    struct group *result = va_arg(args, struct group *);
    char *buffer = va_arg(args, char *);
    size_t length = va_arg(args, size_t);
    int *error = va_arg(args, int *);
    enum nss_status status;
    *error = 0;
    if (kind == 1) status = _nss_dgp_getgrnam_r(name, result, buffer, length, error);
    else if (kind == 2) status = _nss_dgp_getgrgid_r(gid, result, buffer, length, error);
    else status = _nss_dgp_getgrent_r(result, buffer, length, error);
    *(struct group **)retval = status == NSS_STATUS_SUCCESS ? result : NULL;
    return __nss_compat_result(status, *error);
}

/* Reset all configured sources, including the native local passwd database. */
static int reset_callback(void *retval, void *data, va_list args) {
    (void)retval; (void)args;
    if ((intptr_t)data == 1) passwd_index = 0;
    else group_index = 0;
    return NS_UNAVAIL;
}

/* Count beyond capacity so getgrouplist can retry with an adequately sized array. */
static void append_group(gid_t gid, gid_t *groups, int capacity, int *count) {
    for (int i = 0; i < *count && i < capacity; ++i) if (groups[i] == gid) return;
    if (*count < capacity) groups[*count] = gid;
    ++*count;
}

static int membership_callback(void *retval, void *data, va_list args) {
    (void)retval; (void)data;
    const char *name = va_arg(args, const char *);
    gid_t primary = va_arg(args, gid_t);
    gid_t *groups = va_arg(args, gid_t *);
    int capacity = va_arg(args, int);
    int *count = va_arg(args, int *);
    json_object *value = lookup("accounts", name);
    if (!value) return NS_NOTFOUND;
    /* A cached local account has no remote memberships. Preserve the native
     * local group database instead of reporting an empty successful result. */
    if (json_object_get_boolean(json_object_object_get(value, "local"))) {
        json_object_put(value);
        return NS_NOTFOUND;
    }
    append_group(primary, groups, capacity, count);
    json_object *memberships = json_object_object_get(value, "groups");
    size_t size = memberships ? json_object_array_length(memberships) : 0;
    for (size_t i = 0; i < size; ++i) {
        json_object *group = json_object_array_get_idx(memberships, i);
        gid_t gid = (gid_t)json_object_get_int64(json_object_object_get(group, "gidnumber"));
        if (gid != primary) append_group(gid, groups, capacity, count);
    }
    json_object_put(value);
    return NS_SUCCESS;
}

/* FreeBSD loads nss_dgp.so.1 and discovers this symbol, not glibc's ABI. */
ns_mtab *nss_module_register(const char *source, unsigned int *size,
                           nss_module_unregister_fn *unregister) {
    (void)source;
    static ns_mtab methods[] = {
        {NSDB_PASSWD, "getpwnam_r", passwd_callback, (void *)1},
        {NSDB_PASSWD, "getpwuid_r", passwd_callback, (void *)2},
        {NSDB_PASSWD, "getpwent_r", passwd_callback, NULL},
        {NSDB_PASSWD, "setpwent", reset_callback, (void *)1},
        {NSDB_PASSWD, "endpwent", reset_callback, (void *)1},
        {NSDB_GROUP, "getgrnam_r", group_callback, (void *)1},
        {NSDB_GROUP, "getgrgid_r", group_callback, (void *)2},
        {NSDB_GROUP, "getgrent_r", group_callback, NULL},
        {NSDB_GROUP, "setgrent", reset_callback, (void *)2},
        {NSDB_GROUP, "endgrent", reset_callback, (void *)2},
        {NSDB_GROUP, "getgroupmembership", membership_callback, NULL},
    };
    *size = sizeof methods / sizeof methods[0];
    *unregister = NULL;
    return methods;
}
