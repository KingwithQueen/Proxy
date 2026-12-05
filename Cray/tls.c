/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "core.h"
#include "anytls.h"
#include "classic_proxy.h"
#include "dns_stream.h"
#include "http_upgrade.h"
#include "shadowsocks.h"
#include "vless.h"
#include "vmess.h"

#include <bcrypt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wincrypt.h>

#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/threading.h"
#include "psa/crypto.h"

typedef struct {
    unsigned char data[RELAY_BUFFER_SIZE];
    size_t offset, end;
} RelayBuffer;

typedef struct {
    unsigned char data[RELAY_BUFFER_SIZE + ANYTLS_WRITE_OVERHEAD];
    size_t offset, end;
    size_t record_ends[ANYTLS_MAX_RECORDS];
    unsigned int record, record_count;
} UploadBuffer;

_Static_assert((int)ANYTLS_WRITE_OVERHEAD >= (int)VMESS_WRITE_OVERHEAD,
               "upload buffer must also fit encoded VMess data");
_Static_assert((int)ANYTLS_WRITE_OVERHEAD >= (int)SHADOWSOCKS_WRITE_OVERHEAD,
               "upload buffer must also fit encoded Shadowsocks data");

typedef struct {
    mbedtls_ssl_context context;
    SOCKET socket;
    OutboundProtocol protocol;
    bool use_tls;
    VmessSession *vmess;
    VlessSession vless;
    AnyTlsSession *anytls;
    ShadowsocksSession *shadowsocks;
    DnsFrame dns_query, dns_reply;
    UploadBuffer *output;
    int read_status;
} UpstreamSession;

static void tls_error(const char *action, int code)
{
    char description[192];
    mbedtls_strerror(code, description, sizeof(description));
    fprintf(stderr, "Cray: %s (%s)\n", action, description);
}

static void mutex_init(mbedtls_threading_mutex_t *mutex)
{
    InitializeSRWLock(&mutex->lock);
}

static void mutex_free(mbedtls_threading_mutex_t *mutex)
{
    (void)mutex;
}

static int mutex_lock(mbedtls_threading_mutex_t *mutex)
{
    AcquireSRWLockExclusive(&mutex->lock);
    return 0;
}

static int mutex_unlock(mbedtls_threading_mutex_t *mutex)
{
    ReleaseSRWLockExclusive(&mutex->lock);
    return 0;
}

static int random_bytes(void *ignored, unsigned char *output, size_t size)
{
    (void)ignored;
    if (size > ULONG_MAX ||
        !BCRYPT_SUCCESS(BCryptGenRandom(NULL, output, (ULONG)size,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    return 0;
}

static bool load_ca(TlsConfig *tls, const wchar_t *path)
{
    enum { MAX_CA_FILE = 4 * 1024 * 1024 };
    FILE *file = _wfopen(path, L"rb");
    if (!file) {
        fprintf(stderr, "Cray: could not open the configured CA file\n");
        return false;
    }
    unsigned char *data = malloc(MAX_CA_FILE + 1);
    bool success = false;
    if (data) {
        size_t size = fread(data, 1, MAX_CA_FILE, file);
        if (size && size < MAX_CA_FILE && !ferror(file)) {
            data[size] = '\0';
            int result = mbedtls_x509_crt_parse(&tls->roots, data,
                strstr((const char *)data, "-----BEGIN CERTIFICATE-----") ? size + 1 : size);
            if (result < 0)
                tls_error("cannot parse the configured CA file", result);
            else if (result > 0)
                fprintf(stderr, "Cray: invalid certificate in the configured CA file\n");
            else
                success = true;
        } else {
            fprintf(stderr, "Cray: CA file is empty, unreadable, or too large\n");
        }
        free(data);
    }
    fclose(file);
    return success;
}

bool tls_init(TlsConfig *tls, Settings *settings)
{
    mbedtls_threading_set_alt(mutex_init, mutex_free, mutex_lock, mutex_unlock);
    mbedtls_ssl_config_init(&tls->config);
    mbedtls_x509_crt_init(&tls->roots);
    if (psa_crypto_init() != PSA_SUCCESS) {
        fprintf(stderr, "Cray: cannot initialize TLS cryptography\n");
        tls_free(tls);
        return false;
    }
    int ret = mbedtls_ssl_config_defaults(&tls->config, MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret) {
        tls_error("cannot configure TLS", ret);
        tls_free(tls);
        return false;
    }
    mbedtls_ssl_conf_min_tls_version(&tls->config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_rng(&tls->config, random_bytes, NULL);
    mbedtls_ssl_conf_session_tickets(&tls->config, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
    if (!settings->verify_tls) {
        mbedtls_ssl_conf_authmode(&tls->config, MBEDTLS_SSL_VERIFY_NONE);
        fprintf(stderr, "Cray: TLS certificate verification disabled by config\n");
    } else if (settings->ca_file[0]) {
        if (!load_ca(tls, settings->ca_file)) {
            tls_free(tls);
            return false;
        }
        mbedtls_ssl_conf_ca_chain(&tls->config, &tls->roots, NULL);
        mbedtls_ssl_conf_authmode(&tls->config, MBEDTLS_SSL_VERIFY_REQUIRED);
    } else {
        /* 转发数据前还必须通过 Windows 的证书链校验。 */
        mbedtls_ssl_conf_authmode(&tls->config, MBEDTLS_SSL_VERIFY_OPTIONAL);
    }
    if (settings->alpn[0]) {
        ret = mbedtls_ssl_conf_alpn_protocols(&tls->config, settings->alpn);
        if (ret) {
            tls_error("cannot configure TLS ALPN", ret);
            tls_free(tls);
            return false;
        }
    }
    return true;
}

void tls_free(TlsConfig *tls)
{
    mbedtls_ssl_config_free(&tls->config);
    mbedtls_x509_crt_free(&tls->roots);
    mbedtls_psa_crypto_free();
    mbedtls_threading_free_alt();
}

static bool verify_windows_chain(const char *hostname, const mbedtls_x509_crt *peer)
{
    bool verified = false;
    PCCERT_CONTEXT leaf = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    HCERTSTORE intermediates = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0,
                                            CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!intermediates)
        return false;

    leaf = CertCreateCertificateContext(X509_ASN_ENCODING, peer->raw.p, (DWORD)peer->raw.len);
    if (!leaf)
        goto cleanup;
    for (peer = peer->next; peer; peer = peer->next) {
        if (!CertAddEncodedCertificateToStore(intermediates, X509_ASN_ENCODING, peer->raw.p,
                    (DWORD)peer->raw.len, CERT_STORE_ADD_ALWAYS, NULL))
            goto cleanup;
    }

    char server_auth[] = szOID_PKIX_KP_SERVER_AUTH;
    LPSTR oids[] = { server_auth };
    CERT_CHAIN_PARA params = { 0 };
    params.cbSize = sizeof(params);
    params.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    params.RequestedUsage.Usage.cUsageIdentifier = 1;
    params.RequestedUsage.Usage.rgpszUsageIdentifier = oids;
    if (!CertGetCertificateChain(NULL, leaf, NULL, intermediates, &params,
                                 CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &chain))
        goto cleanup;

    wchar_t name[MAX_HOST + 1];
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_policy = { 0 };
    ssl_policy.cbSize = sizeof(ssl_policy);
    ssl_policy.dwAuthType = AUTHTYPE_SERVER;
    if (hostname) {
        if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, hostname, -1, name, MAX_HOST + 1))
            goto cleanup;
        ssl_policy.pwszServerName = name;
    }
    /* 数字地址在此之前已与证书中的 IP SAN 比对。 */
    CERT_CHAIN_POLICY_PARA policy = { sizeof(policy), 0, &ssl_policy };
    CERT_CHAIN_POLICY_STATUS status = { 0 };
    status.cbSize = sizeof(status);
    if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &status))
        verified = status.dwError == 0;
cleanup:
    if (!verified)
        fprintf(stderr, "Cray: Windows trust policy rejected the TLS certificate\n");
    if (chain)
        CertFreeCertificateChain(chain);
    if (leaf)
        CertFreeCertificateContext(leaf);
    CertCloseStore(intermediates, 0);
    return verified;
}

static bool ip_matches_certificate(const mbedtls_x509_crt *cert, const void *ip, size_t size)
{
    for (const mbedtls_x509_sequence *san = &cert->subject_alt_names; san; san = san->next) {
        if (san->buf.tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_X509_SAN_IP_ADDRESS) &&
            san->buf.len == size && memcmp(san->buf.p, ip, size) == 0)
            return true;
    }
    return false;
}

static SOCKET connect_server(const char *host, unsigned short server_port, ULONGLONG deadline)
{
    ADDRINFOA hints = { 0 };
    ADDRINFOA *addresses = NULL;
    char port[6];
    SOCKET upstream = INVALID_SOCKET;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    snprintf(port, sizeof(port), "%u", server_port);
    if (getaddrinfo(host, port, &hints, &addresses)) {
        fprintf(stderr, "Cray: could not resolve the upstream server\n");
        return INVALID_SOCKET;
    }
    for (ADDRINFOA *addr = addresses; addr && GetTickCount64() < deadline; addr = addr->ai_next) {
        upstream = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
        if (upstream == INVALID_SOCKET)
            continue;
        if (set_nonblocking(upstream)) {
            BOOL nodelay = TRUE;
            setsockopt(upstream, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));
            if (!connect(upstream, addr->ai_addr, (int)addr->ai_addrlen))
                break;
            ULONGLONG try_until = addr->ai_next ? GetTickCount64() + 4000 : deadline;
            int error = 0, size = sizeof(error);
            if (WSAGetLastError() == WSAEWOULDBLOCK &&
                wait_socket(upstream, false, try_until < deadline ? try_until : deadline) > 0 &&
                !getsockopt(upstream, SOL_SOCKET, SO_ERROR, (char *)&error, &size) && !error)
                break;
        }
        closesocket(upstream);
        upstream = INVALID_SOCKET;
    }
    freeaddrinfo(addresses);
    if (upstream == INVALID_SOCKET)
        fprintf(stderr, "Cray: could not connect to the upstream server\n");
    return upstream;
}

static int send_bio(void *opaque, const unsigned char *buffer, size_t size)
{
    SOCKET socket = *(const SOCKET *)opaque;
    int count = send(socket, (const char *)buffer, size <= INT_MAX ? (int)size : INT_MAX, 0);
    if (count >= 0)
        return count;
    int error = WSAGetLastError();
    if (error == WSAEWOULDBLOCK)
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    return error == WSAECONNRESET ? MBEDTLS_ERR_NET_CONN_RESET : MBEDTLS_ERR_NET_SEND_FAILED;
}

static int recv_bio(void *opaque, unsigned char *buffer, size_t size)
{
    SOCKET socket = *(const SOCKET *)opaque;
    int count = recv(socket, (char *)buffer, size <= INT_MAX ? (int)size : INT_MAX, 0);
    if (count >= 0)
        return count;
    int error = WSAGetLastError();
    if (error == WSAEWOULDBLOCK)
        return MBEDTLS_ERR_SSL_WANT_READ;
    return error == WSAECONNRESET ? MBEDTLS_ERR_NET_CONN_RESET : MBEDTLS_ERR_NET_RECV_FAILED;
}

static bool stream_wait(const UpstreamSession *session, int status, ULONGLONG deadline)
{
    return (status == MBEDTLS_ERR_SSL_WANT_READ || status == MBEDTLS_ERR_SSL_WANT_WRITE) &&
           wait_socket(session->socket, status == MBEDTLS_ERR_SSL_WANT_READ, deadline) > 0;
}

static bool stream_connect(UpstreamSession *session, const TlsConfig *tls,
                           const Settings *settings, const Destination *target)
{
    ULONGLONG deadline = GetTickCount64() + HANDSHAKE_TIMEOUT;
    unsigned char ip[16];
    size_t ip_size = 0;
    mbedtls_ssl_init(&session->context);
    session->use_tls = settings->use_tls;
    bool direct = settings->protocol == OUTBOUND_FREEDOM;
    session->socket = connect_server(direct ? target->host : settings->server,
                                     direct ? target->port : settings->server_port, deadline);
    if (session->socket == INVALID_SOCKET || !settings->use_tls)
        return session->socket != INVALID_SOCKET;

    if (InetPtonA(AF_INET, settings->sni, ip) == 1)
        ip_size = 4;
    else if (InetPtonA(AF_INET6, settings->sni, ip) == 1)
        ip_size = 16;
    const char *hostname = ip_size ? NULL : settings->sni;
    int result = mbedtls_ssl_setup(&session->context, &tls->config);
    if (!result)
        result = mbedtls_ssl_set_hostname(&session->context, hostname);
    if (result) {
        tls_error("cannot initialize TLS session", result);
        return false;
    }
    mbedtls_ssl_set_bio(&session->context, &session->socket, send_bio, recv_bio, NULL);
    do {
        result = mbedtls_ssl_handshake(&session->context);
    } while (result && stream_wait(session, result, deadline));
    if (result) {
        if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE)
            fprintf(stderr, "Cray: upstream TLS handshake timed out or disconnected\n");
        else
            tls_error("upstream TLS handshake failed", result);
        return false;
    }
    if (!settings->verify_tls)
        return true;

    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&session->context);
    if (!peer || (ip_size && !ip_matches_certificate(peer, ip, ip_size))) {
        fprintf(stderr, "Cray: missing TLS certificate or IP subject alternative name\n");
        return false;
    }
    uint32_t flags = mbedtls_ssl_get_verify_result(&session->context);
    if (!settings->ca_file[0])
        flags &= ~((uint32_t)MBEDTLS_X509_BADCERT_NOT_TRUSTED);
    if (flags) {
        fprintf(stderr, "Cray: TLS certificate verification failed (flags 0x%lx)\n",
                (unsigned long)flags);
        return false;
    }
    return settings->ca_file[0] || verify_windows_chain(hostname, peer);
}

static void stream_close(UpstreamSession *session)
{
    if (session->vmess)
        vmess_close(session->vmess);
    if (session->anytls)
        anytls_close(session->anytls);
    if (session->shadowsocks)
        shadowsocks_close(session->shadowsocks);
    mbedtls_ssl_free(&session->context);
    if (session->socket != INVALID_SOCKET)
        closesocket(session->socket);
}

static int stream_write(UpstreamSession *session, const unsigned char *data, size_t size)
{
    if (size > RELAY_BUFFER_SIZE)
        size = RELAY_BUFFER_SIZE;
    return session->use_tls ? mbedtls_ssl_write(&session->context, data, size)
                            : send_bio(&session->socket, data, size);
}

static int stream_read(UpstreamSession *session, unsigned char *data, size_t size)
{
    int result = session->use_tls ? mbedtls_ssl_read(&session->context, data, size)
                                 : recv_bio(&session->socket, data, size);
    return result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY ? 0 : result;
}

static int stream_finish(UpstreamSession *session)
{
    if (session->use_tls)
        return mbedtls_ssl_close_notify(&session->context);
    return shutdown(session->socket, SD_SEND) ? MBEDTLS_ERR_NET_SEND_FAILED : 0;
}

static bool handshake_write(void *opaque, const void *data, size_t size, ULONGLONG deadline)
{
    UpstreamSession *session = opaque;
    const unsigned char *cursor = data;
    while (size && GetTickCount64() < deadline) {
        int sent = stream_write(session, cursor, size);
        if (sent > 0) {
            cursor += sent;
            size -= (size_t)sent;
        } else if (!stream_wait(session, sent, deadline)) {
            return false;
        }
    }
    return size == 0;
}

static bool handshake_read(void *opaque, void *data, size_t size, ULONGLONG deadline)
{
    UpstreamSession *session = opaque;
    unsigned char *cursor = data;
    while (size && GetTickCount64() < deadline) {
        int received = stream_read(session, cursor, size);
        if (received > 0) {
            cursor += received;
            size -= (size_t)received;
        } else if (!stream_wait(session, received, deadline)) {
            return false;
        }
    }
    return size == 0;
}

static bool send_upstream(void *opaque, const void *data, size_t size)
{
    UpstreamSession *session = opaque;
    UploadBuffer *output = session->output;
    if (!size)
        return true;
    if (output) {
        if (size > sizeof(output->data) - output->end ||
            (session->anytls && output->record_count == ANYTLS_MAX_RECORDS))
            return false;
        memcpy(output->data + output->end, data, size);
        output->end += size;
        /* AnyTLS 的每次写入对应单独的 TLS 应用数据记录。 */
        if (session->anytls)
            output->record_ends[output->record_count++] = output->end;
        return true;
    }

    return handshake_write(session, data, size, GetTickCount64() + HANDSHAKE_TIMEOUT);
}

static bool send_trojan_request(UpstreamSession *session, const Settings *settings,
                                const Destination *target)
{
    unsigned char request[AUTH_HEX_SIZE + 2 + 1 + SOCKS_ADDRESS_SIZE + 2];
    size_t address_size = write_socks_address(request + AUTH_HEX_SIZE + 3, target);
    if (!address_size)
        return false;
    memcpy(request, settings->password_hash, AUTH_HEX_SIZE);
    size_t length = AUTH_HEX_SIZE;
    request[length++] = '\r';
    request[length++] = '\n';
    request[length++] = 1;
    length += address_size;
    request[length++] = '\r';
    request[length++] = '\n';
    bool success = send_upstream(session, request, length);
    SecureZeroMemory(request, sizeof(request));
    return success;
}

typedef enum { STREAM_READY, STREAM_READ_READY, STREAM_WRITE_READY } Readiness;

static void watch(SOCKET socket, Readiness state, fd_set *reads, fd_set *writes)
{
    if (state == STREAM_READ_READY)
        FD_SET(socket, reads);
    else if (state == STREAM_WRITE_READY)
        FD_SET(socket, writes);
}

static bool ready(SOCKET socket, Readiness state, fd_set *reads, fd_set *writes)
{
    return (state == STREAM_READ_READY && FD_ISSET(socket, reads)) ||
           (state == STREAM_WRITE_READY && FD_ISSET(socket, writes));
}

static Readiness want(int result)
{
    if (result == MBEDTLS_ERR_SSL_WANT_READ)
        return STREAM_READ_READY;
    if (result == MBEDTLS_ERR_SSL_WANT_WRITE)
        return STREAM_WRITE_READY;
    return STREAM_READY;
}

static int recv_upstream(void *opaque, void *data, size_t size)
{
    UpstreamSession *session = opaque;
    int result = stream_read(session, data, size);
    session->read_status = result;
    if (want(result) != STREAM_READY)
        return -2;
    return result < 0 ? -1 : result;
}

static bool await_anytls_open(UpstreamSession *session)
{
    enum { ANYTLS_LEGACY_WAIT = 500 };
    ULONGLONG started = GetTickCount64();
    for (;;) {
        int status = anytls_await_open(session->anytls, recv_upstream);
        if (status == ANYTLS_NEEDS_REPLY) {
            if (!anytls_reply(session->anytls))
                return false;
        } else if (status == ANYTLS_WANT_IO) {
            /* 旧版服务端不发送开流确认，短暂等待后即可开始转发。 */
            bool requires_ack = anytls_requires_ack(session->anytls);
            ULONGLONG deadline = started + (requires_ack ? HANDSHAKE_TIMEOUT : ANYTLS_LEGACY_WAIT);
            Readiness state = want(session->read_status);
            if (state == STREAM_READY)
                return false;
            int ready_count = wait_socket(session->socket, state == STREAM_READ_READY, deadline);
            if (ready_count <= 0)
                return ready_count == 0 && !requires_ack && state == STREAM_READ_READY;
        } else {
            return status > 0;
        }
        if (GetTickCount64() - started >= HANDSHAKE_TIMEOUT)
            return false;
    }
}

static int read_proxy_data(UpstreamSession *session, unsigned char *data, size_t size)
{
    int result;
    switch (session->protocol) {
    case OUTBOUND_VMESS:
        result = vmess_read(session->vmess, data, size, recv_upstream);
        break;
    case OUTBOUND_VLESS:
        result = vless_read(&session->vless, session, data, size, recv_upstream);
        break;
    case OUTBOUND_ANYTLS:
        result = anytls_read(session->anytls, data, size, recv_upstream);
        break;
    case OUTBOUND_SHADOWSOCKS:
        result = shadowsocks_read(session->shadowsocks, data, size, recv_upstream);
        break;
    case OUTBOUND_DNS:
        result = stream_read(session, data, size);
        if ((result > 0 && !dns_validate(&session->dns_reply, data, (size_t)result, true)) ||
            (result == 0 && !dns_frame_finished(&session->dns_reply)))
            return -1;
        return result;
    default:
        return stream_read(session, data, size);
    }
    return result == -2 ? session->read_status : result;
}

static bool queue_upload(UpstreamSession *session, const unsigned char *data, size_t size)
{
    if (session->anytls)
        return anytls_send(session->anytls, data, size);
    if (session->shadowsocks)
        return shadowsocks_send(session->shadowsocks, data, size);
    if (session->protocol == OUTBOUND_DNS && !dns_validate(&session->dns_query, data, size, false))
        return false;
    return session->vmess ? vmess_send(session->vmess, data, size)
                          : send_upstream(session, data, size);
}

static bool queue_finish(UpstreamSession *session)
{
    return session->anytls ? anytls_finish(session->anytls) : vmess_finish(session->vmess);
}

static void relay(SOCKET local, UpstreamSession *session, LocalRequest *request,
                  bool framed_finish)
{
    RelayBuffer to_local = { 0 };
    UploadBuffer to_upstream = { 0 };
    unsigned char from_local[RELAY_BUFFER_SIZE];
    size_t initial_offset = 0;
    SOCKET upstream = session->socket;
    Readiness read_retry = STREAM_READY, write_retry = STREAM_READY;
    bool local_eof = false, upstream_eof = false, close_sent = false;
    bool heartbeat_pending = false;
    ULONGLONG deadline = GetTickCount64() + IDLE_TIMEOUT;
    session->output = &to_upstream;

    while (!upstream_eof || to_local.offset < to_local.end) {
        fd_set reads, writes;
        FD_ZERO(&reads);
        FD_ZERO(&writes);

        bool upload_pending = to_upstream.offset < to_upstream.end;
        if (session->anytls && close_sent && !upload_pending)
            upstream_eof = true;
        if (!upstream_eof && !upload_pending) {
            to_upstream.offset = to_upstream.end = 0;
            to_upstream.record = to_upstream.record_count = 0;
            if (heartbeat_pending) {
                if (!anytls_reply(session->anytls))
                    break;
                heartbeat_pending = false;
            } else if (initial_offset < request->initial_size) {
                size_t size = request->initial_size - initial_offset;
                if (size > RELAY_BUFFER_SIZE)
                    size = RELAY_BUFFER_SIZE;
                if (!queue_upload(session, request->initial + initial_offset, size))
                    break;
                initial_offset += size;
            } else if (local_eof && framed_finish && !close_sent) {
                /* VMess 使用空帧结束发送，AnyTLS 使用 FIN 关闭逻辑流。 */
                if (!queue_finish(session))
                    break;
                close_sent = true;
            }
            upload_pending = to_upstream.end != 0;
        }
        bool send_close = local_eof && !close_sent && !upload_pending;
        if (!upstream_eof && !local_eof && !upload_pending && !body_finished(&request->body))
            FD_SET(local, &reads);
        if (to_local.offset < to_local.end)
            FD_SET(local, &writes);

        /* TLS 写入须使用原缓冲区重试，再继续读取。 */
        bool reading = !upstream_eof && !heartbeat_pending && to_local.offset == to_local.end &&
                       (!session->use_tls || write_retry == STREAM_READY);
        bool writing = !upstream_eof && (upload_pending || send_close) &&
                       read_retry != STREAM_WRITE_READY;
        Readiness read_when = read_retry == STREAM_READY ? STREAM_READ_READY : read_retry;
        Readiness write_when = write_retry == STREAM_READY ? STREAM_WRITE_READY : write_retry;
        if (reading)
            watch(upstream, read_when, &reads, &writes);
        if (writing)
            watch(upstream, write_when, &reads, &writes);
        if (!reads.fd_count && !writes.fd_count)
            break;

        ULONGLONG now = GetTickCount64();
        if (now >= deadline)
            break;
        bool decrypted_pending = session->use_tls && reading && read_when == STREAM_READ_READY &&
                                 mbedtls_ssl_check_pending(&session->context);
        ULONGLONG remaining = decrypted_pending ? 0 : deadline - now;
        struct timeval wait = { (long)(remaining / 1000), (long)((remaining % 1000) * 1000) };
        int ready_count = select(0, &reads, &writes, NULL, &wait);
        if (ready_count < 0 || (!ready_count && !decrypted_pending))
            break;
        bool progress = false;

        if (FD_ISSET(local, &writes)) {
            int sent = send(local, (const char *)to_local.data + to_local.offset,
                            (int)(to_local.end - to_local.offset), 0);
            if (sent > 0) {
                to_local.offset += (size_t)sent;
                progress = true;
            } else if (!sent || WSAGetLastError() != WSAEWOULDBLOCK) {
                break;
            }
        }
        if (FD_ISSET(local, &reads)) {
            int received = recv(local, (char *)from_local, sizeof(from_local), 0);
            if (received > 0) {
                size_t size = (size_t)received;
                if (!next_body_data(&request->body, from_local, &size) ||
                    (size && !queue_upload(session, from_local, size)))
                    break;
                progress = true;
            } else if (!received) {
                if (request->body.mode != BODY_TUNNEL ||
                    (session->protocol == OUTBOUND_DNS && !dns_frame_finished(&session->dns_query)))
                    break;
                local_eof = true;
            } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
                break;
            }
        }

        if (writing && ready(upstream, write_when, &reads, &writes)) {
            size_t record_end = to_upstream.record < to_upstream.record_count ?
                to_upstream.record_ends[to_upstream.record] : to_upstream.end;
            int sent = send_close ? stream_finish(session) :
                stream_write(session, to_upstream.data + to_upstream.offset,
                             record_end - to_upstream.offset);
            write_retry = want(sent);
            if (send_close && sent == 0) {
                close_sent = true;
                progress = true;
            } else if (sent > 0) {
                to_upstream.offset += (size_t)sent;
                if (to_upstream.record < to_upstream.record_count && to_upstream.offset == record_end)
                    ++to_upstream.record;
                progress = true;
            } else if (write_retry == STREAM_READY) {
                break;
            }
        }
        if (reading && (!session->use_tls || write_retry == STREAM_READY) &&
            (decrypted_pending || ready(upstream, read_when, &reads, &writes))) {
            int received = read_proxy_data(session, to_local.data, RELAY_BUFFER_SIZE);
            read_retry = want(received);
            if (received > 0) {
                to_local.offset = 0;
                to_local.end = (size_t)received;
                progress = true;
            } else if (received == ANYTLS_NEEDS_REPLY && session->anytls) {
                heartbeat_pending = true;
                progress = true;
            } else if (read_retry == STREAM_READY) {
                upstream_eof = true;
            }
        }
        if (progress)
            deadline = GetTickCount64() + IDLE_TIMEOUT;
    }
    session->output = NULL;
}

void serve_upstream(SOCKET local, LocalRequest *request, const TlsConfig *tls,
                    const Settings *settings)
{
    if (settings->protocol == OUTBOUND_BLACKHOLE) {
        block_local(local, request->protocol);
        return;
    }
    if (settings->protocol == OUTBOUND_DNS &&
        (request->protocol == LOCAL_HTTP_FORWARD || request->target.port != 53)) {
        block_local(local, request->protocol);
        return;
    }
    UpstreamSession session = { 0 };
    session.protocol = settings->protocol;
    bool connected = stream_connect(&session, tls, settings, &request->target);
    ULONGLONG deadline = GetTickCount64() + HANDSHAKE_TIMEOUT;
    bool needs_http_1 = settings->transport == TRANSPORT_HTTP_UPGRADE ||
                        settings->protocol == OUTBOUND_HTTP;
    if (connected && needs_http_1 && session.use_tls) {
        const char *alpn = mbedtls_ssl_get_alpn_protocol(&session.context);
        if (alpn && strcmp(alpn, "http/1.1") != 0) {
            fprintf(stderr, "Cray: the upstream requires HTTP/1.1 ALPN\n");
            connected = false;
        }
    }
    if (connected && settings->transport == TRANSPORT_HTTP_UPGRADE) {
        const char *host = settings->transport_host[0] ? settings->transport_host
                          : settings->use_tls ? settings->sni : settings->server;
        connected = http_upgrade_open(host, settings->transport_path, &session,
                                      handshake_write, handshake_read, deadline);
        if (!connected)
            fprintf(stderr, "Cray: HTTPUpgrade handshake failed\n");
    }
    if (connected) {
        switch (settings->protocol) {
        case OUTBOUND_VMESS:
            session.vmess = vmess_open(settings, &request->target, &session, send_upstream);
            connected = session.vmess != NULL;
            break;
        case OUTBOUND_VLESS:
            connected = vless_open(&session.vless, settings, &request->target, &session,
                                   send_upstream);
            break;
        case OUTBOUND_ANYTLS:
            session.anytls = anytls_open(settings, &request->target, &session, send_upstream);
            connected = session.anytls && await_anytls_open(&session);
            break;
        case OUTBOUND_TROJAN:
            connected = send_trojan_request(&session, settings, &request->target);
            break;
        case OUTBOUND_HTTP:
            connected = http_proxy_open(settings, &request->target, &session,
                                        handshake_write, handshake_read, deadline);
            break;
        case OUTBOUND_SOCKS:
            connected = socks_proxy_open(settings, &request->target, &session,
                                         handshake_write, handshake_read, deadline);
            break;
        case OUTBOUND_SHADOWSOCKS:
            session.shadowsocks = shadowsocks_open(settings, &request->target, &session,
                                                  send_upstream);
            connected = session.shadowsocks != NULL;
            break;
        case OUTBOUND_FREEDOM:
        case OUTBOUND_BLACKHOLE:
        case OUTBOUND_DNS:
            break;
        }
    }
    if (reply_local(local, request->protocol, connected) && connected)
        relay(local, &session, request,
              session.anytls || (session.vmess && settings->vmess_security != VMESS_SECURITY_ZERO));
    stream_close(&session);
}
