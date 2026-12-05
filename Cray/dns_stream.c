/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dns_stream.h"

enum {
    DNS_HEADER_SIZE = 12,
    DNS_FLAGS_OFFSET = 2,
    DNS_RESPONSE_FLAG = 0x80
};

bool dns_validate(DnsFrame *frame, const unsigned char *data, size_t size, bool response)
{
    if (frame->failed)
        return false;
    while (size) {
        if (!frame->remaining) {
            if (!frame->have_length_high) {
                frame->payload_size = (uint16_t)((unsigned int)*data++ << 8);
                frame->have_length_high = true;
                --size;
                if (!size)
                    break;
            }

            frame->payload_size |= *data++;
            frame->have_length_high = false;
            --size;
            if (frame->payload_size < DNS_HEADER_SIZE) {
                frame->failed = true;
                return false;
            }
            frame->remaining = frame->payload_size;
        }

        size_t consumed = frame->payload_size - frame->remaining;
        size_t chunk = size < frame->remaining ? size : frame->remaining;
        if (consumed <= DNS_FLAGS_OFFSET && chunk > DNS_FLAGS_OFFSET - consumed &&
            ((data[DNS_FLAGS_OFFSET - consumed] & DNS_RESPONSE_FLAG) != 0) != response) {
            frame->failed = true;
            return false;
        }
        frame->remaining -= (uint16_t)chunk;
        data += chunk;
        size -= chunk;
    }
    return true;
}

bool dns_frame_finished(const DnsFrame *frame)
{
    return !frame->failed && !frame->remaining && !frame->have_length_high;
}
