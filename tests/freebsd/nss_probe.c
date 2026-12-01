/* Exercise native libc retry and enumeration contracts against installed NSS. */
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    struct passwd entry, *found = NULL;
    char tiny[1], buffer[8192];
    if (getpwnam_r(argv[1], &entry, tiny, sizeof tiny, &found) != ERANGE || found) return 3;
    if (getpwnam_r(argv[1], &entry, buffer, sizeof buffer, &found) || !found || strcmp(found->pw_name, argv[1])) return 4;
    if (!found->pw_class || found->pw_change || found->pw_expire) return 5;
    gid_t primary = found->pw_gid, expected = (gid_t)strtoul(argv[2], NULL, 10);
    gid_t small[1]; int count = 1;
    if (getgrouplist(argv[1], primary, small, &count) != -1 || count < 2) return 6;
    gid_t *groups = calloc((size_t)count, sizeof(*groups));
    if (!groups) return 7;
    if (getgrouplist(argv[1], primary, groups, &count) != 0) { free(groups); return 8; }
    int seen = 0;
    for (int i = 0; i < count; ++i) if (groups[i] == expected) ++seen;
    free(groups);
    if (seen != 1) return 9;
    for (int round = 0; round < 2; ++round) {
        int directory = 0, root = 0, bounded = 0;
        setpwent();
        while ((found = getpwent()) != NULL && ++bounded < 10000) {
            if (!strcmp(found->pw_name, argv[1])) ++directory;
            if (!strcmp(found->pw_name, "root")) ++root;
        }
        endpwent();
        if (directory != 1 || root != 1 || bounded >= 10000) return 10;
    }
    puts("native NSS buffer retry, group sizing and enumeration passed");
    return 0;
}
