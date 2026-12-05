/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CRAY_DNS_STREAM_H
#define CRAY_DNS_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint16_t payload_size;
    uint16_t remaining;
    bool have_length_high;
    bool failed;
} DnsFrame;

/* 每个方向使用独立的零初始化状态；response 指定期望的 DNS QR 位。 */
bool dns_validate(DnsFrame *frame, const unsigned char *data, size_t size, bool response);
/* EOF 只能出现在完整的消息边界。 */
bool dns_frame_finished(const DnsFrame *frame);

#endif
