/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CRAY_SHADOWSOCKS_2022_H
#define CRAY_SHADOWSOCKS_2022_H

#include "core.h"

enum {
    SS2022_REQUEST_FIXED_SIZE = 11,
    SS2022_RESPONSE_FIXED_OVERHEAD = 11,
    SS2022_MAX_PADDING = 900,
    SS2022_IDENTITY_SIZE = 16,
    SS2022_MAX_PAYLOAD = 65535,
    SS2022_MAX_VARIABLE_HEADER = SOCKS_ADDRESS_SIZE + 2 + SS2022_MAX_PADDING
};

bool shadowsocks_2022_configure(Settings *settings, ShadowsocksMethod method, const char *password);
void shadowsocks_2022_session_key(const unsigned char *key, const unsigned char *salt, size_t size,
                                  unsigned char *subkey);
bool shadowsocks_2022_write_identities(const Settings *settings, const unsigned char *salt,
                                        size_t size, unsigned char *output);
bool shadowsocks_2022_make_request(const unsigned char *address, size_t address_size,
                                   unsigned char fixed[SS2022_REQUEST_FIXED_SIZE],
                                   unsigned char variable[SS2022_MAX_VARIABLE_HEADER],
                                   size_t *variable_size);
bool shadowsocks_2022_read_response(const unsigned char *header, const unsigned char *salt,
                                     size_t salt_size, size_t *first_payload_size);

#endif
