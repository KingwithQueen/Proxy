/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "shadowsocks_2022.h"

#include <bcrypt.h>
#include <string.h>
#include <time.h>

#include "mbedtls/aes.h"
#include "mbedtls/base64.h"
#include "mbedtls/platform_util.h"
#include "vendor/blake3/blake3_impl.h"

/* SIP022/SIP023 inputs fit one complete BLAKE3 block, including key + salt. */
static void hash_block(const uint32_t cv[8], const void *data, size_t size, uint8_t flags,
                        unsigned char *output, size_t output_size)
{
    unsigned char block[BLAKE3_BLOCK_LEN] = { 0 }, digest[64];
    memcpy(block, data, size);
    blake3_compress_xof_portable(cv, block, (uint8_t)size, 0,
                                (uint8_t)(flags | CHUNK_START | CHUNK_END | ROOT), digest);
    memcpy(output, digest, output_size);
    mbedtls_platform_zeroize(block, sizeof(block));
    mbedtls_platform_zeroize(digest, sizeof(digest));
}

static void derive_subkey(const char *context, const unsigned char *key, const unsigned char *salt,
                           size_t size, unsigned char *output)
{
    unsigned char context_key[BLAKE3_KEY_LEN], material[BLAKE3_BLOCK_LEN];
    uint32_t cv[8];
    hash_block(IV, context, strlen(context), DERIVE_KEY_CONTEXT, context_key, sizeof(context_key));
    load_key_words(context_key, cv);
    memcpy(material, key, size);
    memcpy(material + size, salt, size);
    hash_block(cv, material, 2 * size, DERIVE_KEY_MATERIAL, output, size);
    mbedtls_platform_zeroize(cv, sizeof(cv));
    mbedtls_platform_zeroize(context_key, sizeof(context_key));
    mbedtls_platform_zeroize(material, sizeof(material));
}

void shadowsocks_2022_session_key(const unsigned char *key, const unsigned char *salt, size_t size,
                                  unsigned char *subkey)
{
    derive_subkey("shadowsocks 2022 session subkey", key, salt, size, subkey);
}

static bool parse_key(const char *encoded, size_t encoded_size, unsigned char key[32], size_t size)
{
    unsigned char decoded[32];
    size_t decoded_size;
    int status = mbedtls_base64_decode(decoded, sizeof(decoded), &decoded_size,
                                      (const unsigned char *)encoded, encoded_size);
    /* Xray also accepts a raw key when the string cannot be decoded as Base64. */
    bool success = (status == 0 && decoded_size == size) ||
                   (status == MBEDTLS_ERR_BASE64_INVALID_CHARACTER && encoded_size == size);
    if (success)
        memcpy(key, status == 0 ? (const void *)decoded : encoded, size);
    mbedtls_platform_zeroize(decoded, sizeof(decoded));
    return success;
}

bool shadowsocks_2022_configure(Settings *settings, ShadowsocksMethod method, const char *password)
{
    if (!password || !*password)
        return false;
    size_t size = method == SHADOWSOCKS_2022_AES_128_GCM ? 16 : 32;
    const char *key = password;
    const char *separator;
    size_t identities = 0;
    while ((separator = strchr(key, ':')) != NULL) {
        if (method == SHADOWSOCKS_2022_CHACHA20_POLY1305 || identities == SHADOWSOCKS_MAX_IDENTITIES ||
            !parse_key(key, (size_t)(separator - key), settings->shadowsocks_identities[identities],
                       size))
            goto invalid_key;
        ++identities;
        key = separator + 1;
    }
    if (!parse_key(key, strlen(key), settings->shadowsocks_key, size))
        goto invalid_key;
    settings->shadowsocks_identity_count = identities;
    settings->shadowsocks_method = method;
    return true;

invalid_key:
    mbedtls_platform_zeroize(settings->shadowsocks_identities, sizeof(settings->shadowsocks_identities));
    mbedtls_platform_zeroize(settings->shadowsocks_key, sizeof(settings->shadowsocks_key));
    return false;
}

bool shadowsocks_2022_write_identities(const Settings *settings, const unsigned char *salt,
                                        size_t size, unsigned char *output)
{
    unsigned char subkey[BLAKE3_KEY_LEN], next_hash[SS2022_IDENTITY_SIZE];
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    bool success = true;
    for (size_t i = 0; success && i < settings->shadowsocks_identity_count; ++i) {
        const unsigned char *next = i + 1 == settings->shadowsocks_identity_count
            ? settings->shadowsocks_key : settings->shadowsocks_identities[i + 1];
        derive_subkey("shadowsocks 2022 identity subkey", settings->shadowsocks_identities[i],
                      salt, size, subkey);
        hash_block(IV, next, size, 0, next_hash, sizeof(next_hash));
        success = mbedtls_aes_setkey_enc(&aes, subkey, (unsigned int)(size * 8)) == 0 &&
            mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, next_hash,
                                   output + i * SS2022_IDENTITY_SIZE) == 0;
    }
    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(subkey, sizeof(subkey));
    mbedtls_platform_zeroize(next_hash, sizeof(next_hash));
    return success;
}

static void write_uint16(unsigned char *output, size_t value)
{
    output[0] = (unsigned char)(value >> 8);
    output[1] = (unsigned char)value;
}

bool shadowsocks_2022_make_request(const unsigned char *address, size_t address_size,
                                   unsigned char fixed[SS2022_REQUEST_FIXED_SIZE],
                                   unsigned char variable[SS2022_MAX_VARIABLE_HEADER],
                                   size_t *variable_size)
{
    uint16_t random_padding;
    time_t now = time(NULL);
    if (now < 0 || !BCRYPT_SUCCESS(BCryptGenRandom(NULL, (unsigned char *)&random_padding,
                  sizeof(random_padding), BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
        return false;
    size_t padding = 1u + random_padding % SS2022_MAX_PADDING;
    *variable_size = address_size + 2 + padding;
    memcpy(variable, address, address_size);
    write_uint16(variable + address_size, padding);
    /* No initial payload is available yet. SIP022 requires nonempty padding. */
    memset(variable + address_size + 2, 0, padding);
    fixed[0] = 0;
    for (size_t i = 0; i < 8; ++i)
        fixed[1 + i] = (unsigned char)((uint64_t)now >> (56 - 8 * i));
    write_uint16(fixed + 9, *variable_size);
    return true;
}

bool shadowsocks_2022_read_response(const unsigned char *header, const unsigned char *salt,
                                     size_t salt_size, size_t *first_payload_size)
{
    time_t now = time(NULL);
    if (now < 0 || header[0] != 1 || memcmp(header + 9, salt, salt_size) != 0)
        return false;
    uint64_t timestamp = 0;
    for (size_t i = 0; i < 8; ++i)
        timestamp = timestamp << 8 | header[1 + i];
    uint64_t local_time = (uint64_t)now;
    uint64_t difference = timestamp > local_time ? timestamp - local_time : local_time - timestamp;
    if (difference > 30)
        return false;
    *first_payload_size = (size_t)header[9 + salt_size] << 8 | header[10 + salt_size];
    return true;
}
