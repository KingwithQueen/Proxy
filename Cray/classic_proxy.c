/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "classic_proxy.h"

#include <stdio.h>
#include <string.h>

#include "mbedtls/base64.h"

static bool http_proxy_reply(void *stream, HandshakeRead read_data, ULONGLONG deadline)
{
    char line[64] = { 0 };
    unsigned int ending = 0;
    for (size_t i = 0; i < MAX_HTTP_HEADER; ++i) {
        unsigned char byte;
        if (!read_data(stream, &byte, 1, deadline))
            return false;
        if (i < sizeof(line) - 1)
            line[i] = (char)byte;
        ending = (ending << 8) | byte;
        if (ending == 0x0d0a0d0aU) {
            return (strncmp(line, "HTTP/1.1 ", 9) == 0 || strncmp(line, "HTTP/1.0 ", 9) == 0) &&
                   line[9] == '2' && line[10] >= '0' && line[10] <= '9' &&
                   line[11] >= '0' && line[11] <= '9' && (line[12] == ' ' || line[12] == '\r');
        }
    }
    return false;
}

bool http_proxy_open(const Settings *settings, const Destination *target,
                     void *stream, HandshakeSend send_data, HandshakeRead read_data,
                     ULONGLONG deadline)
{
    char authority[MAX_HOST + 9];
    bool ipv6 = strchr(target->host, ':') != NULL;
    int size = snprintf(authority, sizeof(authority), ipv6 ? "[%s]:%u" : "%s:%u",
                        target->host, target->port);
    if (size <= 0 || (size_t)size >= sizeof(authority))
        return false;

    char request[2 * sizeof(authority) + 768];
    int length = snprintf(request, sizeof(request), "CONNECT %s HTTP/1.1\r\nHost: %s\r\n",
                          authority, authority);
    if (length <= 0 || (size_t)length >= sizeof(request))
        return false;

    bool sent = false;
    if (settings->upstream_username[0]) {
        char pair[2 * MAX_PROXY_CREDENTIAL + 2];
        unsigned char encoded[4 * ((sizeof(pair) + 2) / 3) + 1];
        size_t encoded_size = 0;
        size = snprintf(pair, sizeof(pair), "%s:%s", settings->upstream_username,
                        settings->upstream_password);
        bool encoded_ok = size > 0 && (size_t)size < sizeof(pair) &&
            mbedtls_base64_encode(encoded, sizeof(encoded), &encoded_size,
                                  (const unsigned char *)pair, (size_t)size) == 0;
        SecureZeroMemory(pair, sizeof(pair));
        if (encoded_ok) {
            size = snprintf(request + length, sizeof(request) - (size_t)length,
                            "Proxy-Authorization: Basic %.*s\r\n\r\n",
                            (int)encoded_size, (const char *)encoded);
            if (size > 0 && (size_t)size < sizeof(request) - (size_t)length)
                sent = send_data(stream, request, (size_t)(length + size), deadline);
        }
        SecureZeroMemory(encoded, sizeof(encoded));
    } else {
        memcpy(request + length, "\r\n", 2);
        sent = send_data(stream, request, (size_t)length + 2, deadline);
    }
    SecureZeroMemory(request, sizeof(request));
    return sent && http_proxy_reply(stream, read_data, deadline);
}

static bool socks_userpass(const Settings *settings, void *stream, HandshakeSend send_data,
                           HandshakeRead read_data, ULONGLONG deadline)
{
    size_t user_size = strlen(settings->upstream_username);
    size_t pass_size = strlen(settings->upstream_password);
    unsigned char auth[2 * MAX_PROXY_CREDENTIAL + 3];
    auth[0] = 1;
    auth[1] = (unsigned char)user_size;
    memcpy(auth + 2, settings->upstream_username, user_size);
    auth[2 + user_size] = (unsigned char)pass_size;
    memcpy(auth + 3 + user_size, settings->upstream_password, pass_size);
    bool sent = send_data(stream, auth, 3 + user_size + pass_size, deadline);
    SecureZeroMemory(auth, sizeof(auth));
    unsigned char reply[2];
    return sent && read_data(stream, reply, sizeof(reply), deadline) &&
           reply[0] == 1 && reply[1] == 0;
}

bool socks_proxy_open(const Settings *settings, const Destination *target,
                      void *stream, HandshakeSend send_data, HandshakeRead read_data,
                      ULONGLONG deadline)
{
    unsigned char greeting[] = { 5, 1, settings->upstream_username[0] ? 2 : 0 };
    unsigned char response[MAX_HOST + 2];
    if (!send_data(stream, greeting, sizeof(greeting), deadline) ||
        !read_data(stream, response, 2, deadline) || response[0] != 5 ||
        response[1] != greeting[2])
        return false;
    if (greeting[2] == 2 && !socks_userpass(settings, stream, send_data, read_data, deadline))
        return false;

    unsigned char connect[3 + SOCKS_ADDRESS_SIZE] = { 5, 1, 0 };
    size_t address_size = write_socks_address(connect + 3, target);
    if (!address_size || !send_data(stream, connect, 3 + address_size, deadline) ||
        !read_data(stream, response, 4, deadline) ||
        response[0] != 5 || response[1] != 0 || response[2] != 0)
        return false;

    size_t reply_address_size;
    switch (response[3]) {
    case 1:
        reply_address_size = 4;
        break;
    case 3:
        if (!read_data(stream, response, 1, deadline) || !response[0])
            return false;
        reply_address_size = response[0];
        break;
    case 4:
        reply_address_size = 16;
        break;
    default:
        return false;
    }
    return read_data(stream, response, reply_address_size + 2, deadline);
}
