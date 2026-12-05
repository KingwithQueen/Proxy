/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CRAY_HTTP_UPGRADE_H
#define CRAY_HTTP_UPGRADE_H

#include "core.h"

typedef bool (*UpgradeSend)(void *stream, const void *data, size_t size, ULONGLONG deadline);
typedef bool (*UpgradeRecvExact)(void *stream, void *data, size_t size, ULONGLONG deadline);

/* 握手完成后复用原始数据流，不添加 WebSocket 数据帧。 */
bool http_upgrade_open(const char *host, const char *path, void *stream,
                       UpgradeSend send, UpgradeRecvExact recv_exact, ULONGLONG deadline);

#endif
