/* Test stand-in for run_rootless.sh. The namespace knows one user only (the caller, as root), so a service that gives up
 * root for an account of its own (dnsmasq) cannot. These calls then say yes and change nothing. Never part of FAC itself.
 *   gcc -shared -fPIC -o <FAC_TOOLS>/usr/lib/one_user.so tests/agent/one_user.c -ldl */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <unistd.h>
#define TRY(name, sig, arg) int name sig { \
    static int (*real) sig; if (!real) real = dlsym(RTLD_NEXT, #name); \
    int r = real arg; return r && (errno == EINVAL || errno == EPERM) ? (errno = 0) : r; }
TRY(setgroups, (size_t n, const gid_t *g), (n, g))
TRY(setgid, (gid_t g), (g))
TRY(setuid, (uid_t u), (u))
TRY(initgroups, (const char *u, gid_t g), (u, g))
TRY(chown, (const char *p, uid_t u, gid_t g), (p, u, g))
TRY(fchown, (int f, uid_t u, gid_t g), (f, u, g))
