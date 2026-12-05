/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "shadowsocks.h"
#include "shadowsocks_2022.h"

#include <bcrypt.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/chachapoly.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

enum {
    KEY_MAX = 32,
    NONCE_MAX = 24,
    TAG_SIZE = 16,
    LENGTH_SIZE = 2,
    LEGACY_MAX_PAYLOAD = 0x3fff,
    SALT_CACHE_SIZE = 2048
};

typedef struct {
    const char *name;
    ShadowsocksMethod method;
} MethodName;

static const MethodName method_names[] = {
    { "none", SHADOWSOCKS_NONE },
    { "aes-128-gcm", SHADOWSOCKS_AES_128_GCM },
    { "aead_aes_128_gcm", SHADOWSOCKS_AES_128_GCM },
    { "aes-256-gcm", SHADOWSOCKS_AES_256_GCM },
    { "aead_aes_256_gcm", SHADOWSOCKS_AES_256_GCM },
    { "chacha20-poly1305", SHADOWSOCKS_CHACHA20_POLY1305 },
    { "chacha20-ietf-poly1305", SHADOWSOCKS_CHACHA20_POLY1305 },
    { "aead_chacha20_poly1305", SHADOWSOCKS_CHACHA20_POLY1305 },
    { "xchacha20-poly1305", SHADOWSOCKS_XCHACHA20_POLY1305 },
    { "xchacha20-ietf-poly1305", SHADOWSOCKS_XCHACHA20_POLY1305 },
    { "aead_xchacha20_poly1305", SHADOWSOCKS_XCHACHA20_POLY1305 },
    { "2022-blake3-aes-128-gcm", SHADOWSOCKS_2022_AES_128_GCM },
    { "2022-blake3-aes-256-gcm", SHADOWSOCKS_2022_AES_256_GCM },
    { "2022-blake3-chacha20-poly1305", SHADOWSOCKS_2022_CHACHA20_POLY1305 }
};

typedef struct {
    mbedtls_gcm_context gcm;
    mbedtls_chachapoly_context chacha;
    unsigned char key[KEY_MAX], nonce[NONCE_MAX];
} Cipher;

typedef enum { READ_SALT, READ_LENGTH, READ_PAYLOAD, READ_EOF, READ_FAILED } ReadState;

struct ShadowsocksSession {
    void *stream;
    ShadowsocksSend send;
    ShadowsocksMethod method;
    unsigned char master_key[KEY_MAX], request_salt[KEY_MAX], response_salt[KEY_MAX];
    Cipher request, response;
    bool response_authenticated;
    ReadState read_state;
    size_t wire_used, payload_size, payload_offset;
    unsigned char *wire, *payload;
    unsigned char buffers[];
};

/* Keep a bounded process-local cache of authenticated salts for each master key. */
static SRWLOCK salt_cache_lock = SRWLOCK_INIT;
static unsigned char salt_cache[SALT_CACHE_SIZE][32];
static size_t salt_cache_count, salt_cache_next;

static bool is_aes(ShadowsocksMethod method)
{
    return method == SHADOWSOCKS_AES_128_GCM || method == SHADOWSOCKS_AES_256_GCM ||
           method == SHADOWSOCKS_2022_AES_128_GCM || method == SHADOWSOCKS_2022_AES_256_GCM;
}

static size_t key_size(ShadowsocksMethod method)
{
    return method == SHADOWSOCKS_AES_128_GCM || method == SHADOWSOCKS_2022_AES_128_GCM
        ? 16 : KEY_MAX;
}

static bool is_ss2022(ShadowsocksMethod method)
{
    return method == SHADOWSOCKS_2022_AES_128_GCM || method == SHADOWSOCKS_2022_AES_256_GCM ||
           method == SHADOWSOCKS_2022_CHACHA20_POLY1305;
}

static size_t session_buffer_size(ShadowsocksMethod method)
{
    if (method == SHADOWSOCKS_NONE)
        return 0;
    return (is_ss2022(method) ? SS2022_MAX_PAYLOAD : LEGACY_MAX_PAYLOAD) * 2u + TAG_SIZE;
}

static bool derive_master_key(const char *password, unsigned char *key, size_t size)
{
    /* SIP004 retains the legacy OpenSSL EVP_BytesToKey (MD5) derivation. */
    unsigned char digest[16] = { 0 };
    size_t password_size = strlen(password);
    mbedtls_md5_context md5;
    mbedtls_md5_init(&md5);
    bool success = true;
    for (size_t offset = 0; success && offset < size; offset += sizeof(digest)) {
        success = mbedtls_md5_starts(&md5) == 0 &&
            (offset == 0 || mbedtls_md5_update(&md5, digest, sizeof(digest)) == 0) &&
            mbedtls_md5_update(&md5, (const unsigned char *)password, password_size) == 0 &&
            mbedtls_md5_finish(&md5, digest) == 0;
        if (success)
            memcpy(key + offset, digest, sizeof(digest));
    }
    mbedtls_md5_free(&md5);
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return success;
}

bool shadowsocks_configure(Settings *settings, const char *method, const char *password)
{
    if (!method)
        return false;
    for (size_t i = 0; i < sizeof(method_names) / sizeof(method_names[0]); ++i) {
        if (_stricmp(method, method_names[i].name) != 0)
            continue;
        ShadowsocksMethod cipher = method_names[i].method;
        if (is_ss2022(cipher))
            return shadowsocks_2022_configure(settings, cipher, password);
        if (cipher != SHADOWSOCKS_NONE &&
            (!password || !*password ||
             !derive_master_key(password, settings->shadowsocks_key, key_size(cipher)))) {
            mbedtls_platform_zeroize(settings->shadowsocks_key, sizeof(settings->shadowsocks_key));
            return false;
        }
        settings->shadowsocks_method = cipher;
        return true;
    }
    return false;
}

static bool remember_salt(const ShadowsocksSession *session, const unsigned char *salt)
{
    unsigned char identity[2 * KEY_MAX], digest[32];
    size_t size = key_size(session->method);
    memcpy(identity, session->master_key, size);
    memcpy(identity + size, salt, size);
    bool success = mbedtls_sha256(identity, 2 * size, digest, 0) == 0;
    mbedtls_platform_zeroize(identity, sizeof(identity));
    if (success) {
        AcquireSRWLockExclusive(&salt_cache_lock);
        for (size_t i = 0; i < salt_cache_count; ++i) {
            if (memcmp(salt_cache[i], digest, sizeof(digest)) == 0) {
                success = false;
                break;
            }
        }
        if (success) {
            memcpy(salt_cache[salt_cache_next], digest, sizeof(digest));
            salt_cache_next = (salt_cache_next + 1) % SALT_CACHE_SIZE;
            if (salt_cache_count < SALT_CACHE_SIZE)
                ++salt_cache_count;
        }
        ReleaseSRWLockExclusive(&salt_cache_lock);
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return success;
}

static bool set_key(Cipher *cipher, const ShadowsocksSession *session, const unsigned char *salt)
{
    static const unsigned char info[] = "ss-subkey";
    size_t size = key_size(session->method);
    if (is_ss2022(session->method))
        shadowsocks_2022_session_key(session->master_key, salt, size, cipher->key);
    else if (mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), salt, size,
                          session->master_key, size, info, sizeof(info) - 1, cipher->key, size) != 0)
        return false;
    if (is_aes(session->method))
        return mbedtls_gcm_setkey(&cipher->gcm, MBEDTLS_CIPHER_ID_AES, cipher->key,
                                  (unsigned int)(size * 8)) == 0;
    if (session->method != SHADOWSOCKS_XCHACHA20_POLY1305)
        return mbedtls_chachapoly_setkey(&cipher->chacha, cipher->key) == 0;
    /* XChaCha20 derives a packet key from the first 16 nonce bytes. */
    return true;
}

static uint32_t read_le32(const unsigned char *data)
{
    return (uint32_t)data[0] | (uint32_t)data[1] << 8 |
           (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
}

static void write_le32(unsigned char *data, uint32_t value)
{
    for (size_t i = 0; i < 4; ++i)
        data[i] = (unsigned char)(value >> (8 * i));
}

static uint32_t rotate_left(uint32_t value, unsigned int count)
{
    return value << count | value >> (32 - count);
}

static void quarter_round(uint32_t state[16], size_t a, size_t b, size_t c, size_t d)
{
    state[a] += state[b];
    state[d] = rotate_left(state[d] ^ state[a], 16);
    state[c] += state[d];
    state[b] = rotate_left(state[b] ^ state[c], 12);
    state[a] += state[b];
    state[d] = rotate_left(state[d] ^ state[a], 8);
    state[c] += state[d];
    state[b] = rotate_left(state[b] ^ state[c], 7);
}

/* HChaCha20 construction from draft-irtf-cfrg-xchacha, section 2.2. */
static void hchacha20(const unsigned char *key, const unsigned char *nonce, unsigned char *subkey)
{
    uint32_t state[16] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
    for (size_t i = 0; i < 8; ++i)
        state[i + 4] = read_le32(key + 4 * i);
    for (size_t i = 0; i < 4; ++i)
        state[i + 12] = read_le32(nonce + 4 * i);
    for (size_t i = 0; i < 10; ++i) {
        quarter_round(state, 0, 4, 8, 12);
        quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14);
        quarter_round(state, 3, 7, 11, 15);
        quarter_round(state, 0, 5, 10, 15);
        quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13);
        quarter_round(state, 3, 4, 9, 14);
    }
    for (size_t i = 0; i < 4; ++i) {
        write_le32(subkey + 4 * i, state[i]);
        write_le32(subkey + 16 + 4 * i, state[i + 12]);
    }
    mbedtls_platform_zeroize(state, sizeof(state));
}

static bool prepare_chacha(Cipher *cipher, ShadowsocksMethod method, unsigned char nonce[12])
{
    if (method != SHADOWSOCKS_XCHACHA20_POLY1305) {
        memcpy(nonce, cipher->nonce, 12);
        return true;
    }
    unsigned char subkey[KEY_MAX];
    hchacha20(cipher->key, cipher->nonce, subkey);
    memset(nonce, 0, 4);
    memcpy(nonce + 4, cipher->nonce + 16, 8);
    bool success = mbedtls_chachapoly_setkey(&cipher->chacha, subkey) == 0;
    mbedtls_platform_zeroize(subkey, sizeof(subkey));
    return success;
}

static bool advance_nonce(Cipher *cipher, ShadowsocksMethod method)
{
    size_t size = method == SHADOWSOCKS_XCHACHA20_POLY1305 ? NONCE_MAX : 12;
    for (size_t i = 0; i < size; ++i) {
        if (++cipher->nonce[i] != 0)
            return true;
    }
    return false;
}

static bool seal(Cipher *cipher, ShadowsocksMethod method, const unsigned char *input, size_t size,
                 unsigned char *output)
{
    if (is_aes(method))
        return mbedtls_gcm_crypt_and_tag(&cipher->gcm, MBEDTLS_GCM_ENCRYPT, size,
            cipher->nonce, 12, NULL, 0, input, output, TAG_SIZE, output + size) == 0 &&
            advance_nonce(cipher, method);
    unsigned char nonce[12];
    return prepare_chacha(cipher, method, nonce) &&
        mbedtls_chachapoly_encrypt_and_tag(&cipher->chacha, size, nonce, NULL, 0,
                                          input, output, output + size) == 0 &&
        advance_nonce(cipher, method);
}

static bool unseal(Cipher *cipher, ShadowsocksMethod method, const unsigned char *input, size_t size,
                   unsigned char *output)
{
    if (is_aes(method))
        return mbedtls_gcm_auth_decrypt(&cipher->gcm, size, cipher->nonce, 12, NULL, 0,
            input + size, TAG_SIZE, input, output) == 0 && advance_nonce(cipher, method);
    unsigned char nonce[12];
    return prepare_chacha(cipher, method, nonce) &&
        mbedtls_chachapoly_auth_decrypt(&cipher->chacha, size, nonce, NULL, 0, input + size,
                                        input, output) == 0 && advance_nonce(cipher, method);
}

bool shadowsocks_send(ShadowsocksSession *session, const unsigned char *data, size_t size)
{
    if (size == 0)
        return true;
    if (session->method == SHADOWSOCKS_NONE)
        return session->send(session->stream, data, size);
    unsigned char wire[LENGTH_SIZE + TAG_SIZE + LEGACY_MAX_PAYLOAD + TAG_SIZE];
    while (size > 0) {
        size_t chunk = size < LEGACY_MAX_PAYLOAD ? size : LEGACY_MAX_PAYLOAD;
        unsigned char length[LENGTH_SIZE] = { (unsigned char)(chunk >> 8), (unsigned char)chunk };
        if (!seal(&session->request, session->method, length, sizeof(length), wire) ||
            !seal(&session->request, session->method, data, chunk, wire + LENGTH_SIZE + TAG_SIZE) ||
            !session->send(session->stream, wire, LENGTH_SIZE + TAG_SIZE + chunk + TAG_SIZE))
            return false;
        data += chunk;
        size -= chunk;
    }
    return true;
}

static bool write_2022_request(ShadowsocksSession *session, const Settings *settings,
                               const unsigned char *address, size_t address_size, size_t salt_size)
{
    enum {
        REQUEST_MAX = KEY_MAX + SHADOWSOCKS_MAX_IDENTITIES * SS2022_IDENTITY_SIZE +
                      SS2022_REQUEST_FIXED_SIZE + SS2022_MAX_VARIABLE_HEADER + 2 * TAG_SIZE
    };
    unsigned char wire[REQUEST_MAX], fixed[SS2022_REQUEST_FIXED_SIZE];
    unsigned char variable[SS2022_MAX_VARIABLE_HEADER];
    size_t variable_size;
    size_t header_offset = salt_size + settings->shadowsocks_identity_count * SS2022_IDENTITY_SIZE;
    memcpy(wire, session->request_salt, salt_size);
    if (!shadowsocks_2022_write_identities(settings, session->request_salt, salt_size,
                                            wire + salt_size) ||
        !shadowsocks_2022_make_request(address, address_size, fixed, variable, &variable_size) ||
        !seal(&session->request, session->method, fixed, sizeof(fixed), wire + header_offset))
        return false;
    header_offset += sizeof(fixed) + TAG_SIZE;
    return seal(&session->request, session->method, variable, variable_size, wire + header_offset) &&
        session->send(session->stream, wire, header_offset + variable_size + TAG_SIZE);
}

ShadowsocksSession *shadowsocks_open(const Settings *settings, const Destination *target,
                                    void *stream, ShadowsocksSend send)
{
    unsigned char address[SOCKS_ADDRESS_SIZE];
    size_t address_size = write_socks_address(address, target);
    if (!address_size)
        return NULL;
    size_t buffer_size = session_buffer_size(settings->shadowsocks_method);
    ShadowsocksSession *session = calloc(1, sizeof(*session) + buffer_size);
    if (!session)
        return NULL;
    session->stream = stream;
    session->send = send;
    session->method = settings->shadowsocks_method;
    session->wire = session->buffers;
    if (buffer_size)
        session->payload = session->buffers + (buffer_size + TAG_SIZE) / 2;
    mbedtls_gcm_init(&session->request.gcm);
    mbedtls_gcm_init(&session->response.gcm);
    mbedtls_chachapoly_init(&session->request.chacha);
    mbedtls_chachapoly_init(&session->response.chacha);
    bool success;
    if (session->method != SHADOWSOCKS_NONE) {
        size_t size = key_size(session->method);
        memcpy(session->master_key, settings->shadowsocks_key, size);
        success = BCRYPT_SUCCESS(BCryptGenRandom(NULL, session->request_salt, (ULONG)size,
                                                 BCRYPT_USE_SYSTEM_PREFERRED_RNG)) &&
            set_key(&session->request, session, session->request_salt);
        if (success && is_ss2022(session->method))
            success = write_2022_request(session, settings, address, address_size, size);
        else if (success)
            success = remember_salt(session, session->request_salt) &&
                send(stream, session->request_salt, size) &&
                shadowsocks_send(session, address, address_size);
    } else {
        success = shadowsocks_send(session, address, address_size);
    }
    if (!success) {
        shadowsocks_close(session);
        return NULL;
    }
    return session;
}

void shadowsocks_close(ShadowsocksSession *session)
{
    if (!session)
        return;
    mbedtls_gcm_free(&session->request.gcm);
    mbedtls_gcm_free(&session->response.gcm);
    mbedtls_chachapoly_free(&session->request.chacha);
    mbedtls_chachapoly_free(&session->response.chacha);
    size_t buffer_size = session_buffer_size(session->method);
    mbedtls_platform_zeroize(session, sizeof(*session) + buffer_size);
    free(session);
}

static int fill(ShadowsocksSession *session, size_t size, ShadowsocksRecv recv)
{
    while (session->wire_used < size) {
        int received = recv(session->stream, session->wire + session->wire_used,
                            size - session->wire_used);
        if (received <= 0)
            return received;
        session->wire_used += (size_t)received;
    }
    return 1;
}

static int check_frame(ShadowsocksSession *session, int status)
{
    if (status == -2)
        return -2;
    if (status == 0 && session->wire_used == 0 &&
        (session->read_state == READ_SALT ||
         (session->read_state == READ_LENGTH && session->response_authenticated))) {
        session->read_state = READ_EOF;
        return 0;
    }
    session->read_state = READ_FAILED;
    return -1;
}

static int read_2022_header(ShadowsocksSession *session, ShadowsocksRecv recv)
{
    unsigned char fixed[SS2022_RESPONSE_FIXED_OVERHEAD + KEY_MAX];
    size_t salt_size = key_size(session->method);
    size_t fixed_size = SS2022_RESPONSE_FIXED_OVERHEAD + salt_size;
    size_t wire_size = salt_size + fixed_size + TAG_SIZE;
    /* SIP022 delivers the salt and the fixed response header together. */
    int received = recv(session->stream, session->wire, wire_size);
    if (received <= 0)
        return check_frame(session, received);
    if ((size_t)received != wire_size ||
        !set_key(&session->response, session, session->wire) ||
        !unseal(&session->response, session->method, session->wire + salt_size, fixed_size, fixed) ||
        !shadowsocks_2022_read_response(fixed, session->request_salt, salt_size, &session->payload_size))
        return check_frame(session, -1);
    session->response_authenticated = true;
    session->read_state = session->payload_size ? READ_PAYLOAD : READ_LENGTH;
    return 1;
}

int shadowsocks_read(ShadowsocksSession *session, unsigned char *output, size_t capacity,
                     ShadowsocksRecv recv)
{
    if (session->method == SHADOWSOCKS_NONE)
        return recv(session->stream, output, capacity);
    if (session->read_state == READ_EOF)
        return 0;
    if (session->read_state == READ_FAILED || capacity == 0)
        return -1;
    bool ss2022 = is_ss2022(session->method);
    if (ss2022 && session->read_state == READ_SALT) {
        int status = read_2022_header(session, recv);
        if (status <= 0)
            return status;
    }
    while (session->read_state == READ_PAYLOAD || session->payload_offset == session->payload_size) {
        if (session->read_state == READ_SALT) {
            size_t size = key_size(session->method);
            int status = fill(session, size, recv);
            if (status <= 0)
                return check_frame(session, status);
            memcpy(session->response_salt, session->wire, size);
            if (!set_key(&session->response, session, session->response_salt))
                return check_frame(session, -1);
            session->wire_used = 0;
            session->read_state = READ_LENGTH;
        }
        if (session->read_state == READ_LENGTH) {
            unsigned char length[LENGTH_SIZE];
            int status = fill(session, LENGTH_SIZE + TAG_SIZE, recv);
            if (status <= 0)
                return check_frame(session, status);
            if (!unseal(&session->response, session->method, session->wire, LENGTH_SIZE, length))
                return check_frame(session, -1);
            if (!session->response_authenticated) {
                if (!remember_salt(session, session->response_salt))
                    return check_frame(session, -1);
                session->response_authenticated = true;
            }
            session->payload_size = ((size_t)length[0] << 8) | length[1];
            if (!ss2022 && session->payload_size > LEGACY_MAX_PAYLOAD)
                return check_frame(session, -1);
            session->payload_offset = 0;
            session->wire_used = 0;
            session->read_state = READ_PAYLOAD;
        }
        int status = fill(session, session->payload_size + TAG_SIZE, recv);
        if (status <= 0)
            return check_frame(session, status);
        if (!unseal(&session->response, session->method, session->wire, session->payload_size,
                    session->payload))
            return check_frame(session, -1);
        session->wire_used = 0;
        session->read_state = READ_LENGTH;
    }
    size_t available = session->payload_size - session->payload_offset;
    size_t size = capacity < available ? capacity : available;
    memcpy(output, session->payload + session->payload_offset, size);
    session->payload_offset += size;
    return (int)size;
}
