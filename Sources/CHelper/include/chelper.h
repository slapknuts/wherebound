// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

#ifndef CHELPER_H
#define CHELPER_H
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/types.h>
/* Who is on the other end of a connected local socket, from the kernel's audit token. 0 on success. */
int wherebound_peer(int fd, pid_t *pid, uid_t *uid);
/* Gives up writing files, networking and starting programs for the rest of this process. 0 on success. */
int wherebound_confine(void);
#endif
