/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "http_upgrade.h"

#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#include "mbedtls/base64.h"
#include "mbedtls/sha1.h"

enum {
    UPGRADE_LINE_LIMIT = 4096,
    WS_KEY_LENGTH = 24,
    WS_ACCEPT_LENGTH = 28
};

static bool valid_port(const char *port)
{
    unsigned int number = 0;
    size_t size = strlen(port);
    if (!size || size > 5)
        return false;
    for (size_t i = 0; i < size; ++i) {
        if (port[i] < '0' || port[i] > '9')
            return false;
        number = number * 10 + (unsigned int)(port[i] - '0');
    }
    return number != 0 && number <= 65535;
}

static bool format_authority(const char *host, char output[MAX_HOST + 3])
{
    char address[MAX_HOST + 1];
    unsigned char ipv6[16];
    const char *start = host;
    const char *end = host + strlen(host);
    if (end == host || end - host > MAX_HOST)
        return false;
    if (InetPtonA(AF_INET6, host, ipv6) == 1) {
        snprintf(output, MAX_HOST + 3, "[%s]", host);
        return true;
    }
    bool bracketed = *host == '[';
    const char *separator = strchr(host, bracketed ? ']' : ':');
    if (bracketed) {
        if (!separator)
            return false;
        ++start;
    }
    const char *address_end = separator ? separator : end;
    size_t size = (size_t)(address_end - start);
    if (!size)
        return false;
    memcpy(address, start, size);
    address[size] = '\0';
    if (bracketed ? InetPtonA(AF_INET6, address, ipv6) != 1 : !normalize_host(address))
        return false;
    if (separator) {
        const char *port = bracketed ? separator + 1 : separator;
        if (*port && (*port != ':' || !valid_port(port + 1)))
            return false;
    }
    memcpy(output, host, (size_t)(end - host) + 1);
    return true;
}

static bool ascii_alnum(unsigned char byte)
{
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
           (byte >= '0' && byte <= '9');
}

static bool format_path(const char *path, char output[MAX_TRANSPORT_PATH * 3 + 2])
{
    static const char hex[] = "0123456789ABCDEF";
    size_t size = strlen(path);
    size_t written = 0;
    if (size > MAX_TRANSPORT_PATH)
        return false;
    if (*path != '/')
        output[written++] = '/';
    for (size_t i = 0; i < size; ++i) {
        unsigned char byte = (unsigned char)path[i];
        if (byte < 0x20 || byte == 0x7f)
            return false;
        if (ascii_alnum(byte) || strchr("-._~$&+,/:;=@", byte)) {
            output[written++] = (char)byte;
        } else {
            output[written++] = '%';
            output[written++] = hex[byte >> 4];
            output[written++] = hex[byte & 0x0f];
        }
    }
    output[written] = '\0';
    return true;
}

static bool make_websocket_key(unsigned char key[WS_KEY_LENGTH + 1],
                               unsigned char accept[WS_ACCEPT_LENGTH + 1])
{
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char nonce[16], digest[20], joined[WS_KEY_LENGTH + sizeof(guid) - 1];
    size_t size;
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, nonce, sizeof(nonce),
                                       BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ||
        mbedtls_base64_encode(key, WS_KEY_LENGTH + 1, &size, nonce, sizeof(nonce)) ||
        size != WS_KEY_LENGTH)
        return false;
    memcpy(joined, key, WS_KEY_LENGTH);
    memcpy(joined + WS_KEY_LENGTH, guid, sizeof(guid) - 1);
    return mbedtls_sha1(joined, sizeof(joined), digest) == 0 &&
           mbedtls_base64_encode(accept, WS_ACCEPT_LENGTH + 1, &size, digest, sizeof(digest)) == 0 &&
           size == WS_ACCEPT_LENGTH;
}

static bool read_line(void *stream, UpgradeRecvExact recv_exact, ULONGLONG deadline,
                      char line[UPGRADE_LINE_LIMIT + 1], size_t *budget)
{
    size_t size = 0;
    /* 精确读取 CRLF，避免丢失与 101 响应同批到达的第一段负载。 */
    while (*budget) {
        unsigned char byte;
        --*budget;
        if (!recv_exact(stream, &byte, 1, deadline))
            return false;
        if (byte == '\r') {
            if (!*budget)
                return false;
            --*budget;
            if (!recv_exact(stream, &byte, 1, deadline) || byte != '\n')
                return false;
            line[size] = '\0';
            return true;
        }
        if (size == UPGRADE_LINE_LIMIT || (byte < 0x20 && byte != '\t') || byte == 0x7f)
            return false;
        line[size++] = (char)byte;
    }
    return false;
}

static bool http_token(const char *start, const char *end)
{
    if (start == end)
        return false;
    for (; start != end; ++start) {
        unsigned char byte = (unsigned char)*start;
        if (!ascii_alnum(byte) && !strchr("!#$%&'*+-.^`_|~", byte))
            return false;
    }
    return true;
}

static bool space(char byte)
{
    return byte == ' ' || byte == '\t';
}

static bool has_connection_token(const char *value, const char *token)
{
    size_t token_size = strlen(token);
    do {
        const char *comma = strchr(value, ',');
        const char *last = comma ? comma : value + strlen(value);
        while (value < last && space(*value))
            ++value;
        while (last > value && space(last[-1]))
            --last;
        if ((size_t)(last - value) == token_size && !_strnicmp(value, token, token_size))
            return true;
        value = comma ? comma + 1 : NULL;
    } while (value);
    return false;
}

static bool read_response(void *stream, UpgradeRecvExact recv_exact, ULONGLONG deadline,
                          const char *accept)
{
    char line[UPGRADE_LINE_LIMIT + 1];
    size_t budget = MAX_HTTP_HEADER;
    if (!read_line(stream, recv_exact, deadline, line, &budget) ||
        strncmp(line, "HTTP/1.1 101", 12) || (line[12] && line[12] != ' '))
        return false;

    bool connection = false, upgrade = false, have_accept = false;
    while (read_line(stream, recv_exact, deadline, line, &budget)) {
        if (!line[0])
            return connection && upgrade;
        char *value = strchr(line, ':');
        if (!value || !http_token(line, value))
            return false;
        *value++ = '\0';
        while (space(*value))
            ++value;
        char *value_end = value + strlen(value);
        while (value_end > value && space(value_end[-1]))
            *--value_end = '\0';

        if (!_stricmp(line, "Connection")) {
            if (has_connection_token(value, "close"))
                return false;
            connection |= has_connection_token(value, "upgrade");
        } else if (!_stricmp(line, "Upgrade")) {
            if (upgrade || _stricmp(value, "websocket"))
                return false;
            upgrade = true;
        } else if (!_stricmp(line, "Sec-WebSocket-Accept")) {
            if (have_accept || strcmp(value, accept))
                return false;
            have_accept = true;
        } else if (!_stricmp(line, "Transfer-Encoding") ||
                   (!_stricmp(line, "Content-Length") && strcmp(value, "0")) ||
                   !_stricmp(line, "Sec-WebSocket-Extensions") ||
                   !_stricmp(line, "Sec-WebSocket-Protocol")) {
            return false;
        }
    }
    return false;
}

bool http_upgrade_open(const char *host, const char *path, void *stream,
                       UpgradeSend send, UpgradeRecvExact recv_exact, ULONGLONG deadline)
{
    char authority[MAX_HOST + 3], target[MAX_TRANSPORT_PATH * 3 + 2];
    unsigned char key[WS_KEY_LENGTH + 1], accept[WS_ACCEPT_LENGTH + 1];
    if (!format_authority(host, authority) || !format_path(path, target) ||
        !make_websocket_key(key, accept))
        return false;
    char request[sizeof(authority) + sizeof(target) + 160];
    int size = snprintf(request, sizeof(request),
                        "GET %s HTTP/1.1\r\nHost: %s\r\n"
                        "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                        "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
                        target, authority, (const char *)key);
    return size > 0 && (size_t)size < sizeof(request) &&
           send(stream, request, (size_t)size, deadline) &&
           read_response(stream, recv_exact, deadline, (const char *)accept);
}
