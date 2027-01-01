// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

#include "chelper.h"
#include <bsm/libbsm.h>
#include <sandbox.h>
#include <sys/socket.h>
#include <sys/un.h>

int wherebound_peer(int fd, pid_t *pid, uid_t *uid) {
    audit_token_t t;
    socklen_t n = sizeof t;
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &t, &n) != 0 || n != sizeof t) return -1;
    *pid = audit_token_to_pid(t);
    *uid = audit_token_to_euid(t);
    return 0;
}

int wherebound_confine(void) {
    /* sandbox_init is marked deprecated but is what macOS itself still uses. */
    static const char profile[] =
        "(version 1)(allow default)(deny network*)(deny file-write*)(deny process-exec*)(deny process-fork)(deny signal)"
        "(deny file-read-data (subpath \"/Users\") (subpath \"/Volumes\") (subpath \"/private/var/root\"))";
    char *err = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    int r = sandbox_init(profile, 0, &err);
    if (err) sandbox_free_error(err);
#pragma clang diagnostic pop
    return r;
}
