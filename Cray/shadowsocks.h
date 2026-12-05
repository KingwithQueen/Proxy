/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CRAY_SHADOWSOCKS_H
#define CRAY_SHADOWSOCKS_H

#include "core.h"

/* RELAY_BUFFER_SIZE bytes can span two AEAD chunks. */
enum { SHADOWSOCKS_WRITE_OVERHEAD = 2 * (2 + 16 + 16) };

typedef struct ShadowsocksSession ShadowsocksSession;
typedef bool (*ShadowsocksSend)(void *stream, const void *data, size_t size);
/* Positive byte count, 0 for EOF, -1 for an error, or -2 to wait. */
typedef int (*ShadowsocksRecv)(void *stream, void *data, size_t size);

bool shadowsocks_configure(Settings *settings, const char *method, const char *password);
ShadowsocksSession *shadowsocks_open(const Settings *settings, const Destination *target,
                                    void *stream, ShadowsocksSend send);
void shadowsocks_close(ShadowsocksSession *session);
bool shadowsocks_send(ShadowsocksSession *session, const unsigned char *data, size_t size);
int shadowsocks_read(ShadowsocksSession *session, unsigned char *output, size_t capacity,
                     ShadowsocksRecv recv);

#endif
