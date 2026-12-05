/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CRAY_CLASSIC_PROXY_H
#define CRAY_CLASSIC_PROXY_H

#include "core.h"

typedef bool (*HandshakeSend)(void *stream, const void *buffer, size_t length, ULONGLONG deadline);
typedef bool (*HandshakeRead)(void *stream, void *buffer, size_t length, ULONGLONG deadline);

bool http_proxy_open(const Settings *settings, const Destination *target,
                     void *stream, HandshakeSend send_data, HandshakeRead read_data,
                     ULONGLONG deadline);
bool socks_proxy_open(const Settings *settings, const Destination *target,
                      void *stream, HandshakeSend send_data, HandshakeRead read_data,
                      ULONGLONG deadline);

#endif
