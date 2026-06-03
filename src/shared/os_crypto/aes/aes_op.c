/* OS_crypto/AES Library
 * Copyright (C) 2015, Wazuh Inc.
 * March 12, 2018.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/conf.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include "aes_op.h"

typedef unsigned char uchar;

/*
 * Security audit fix A1: previously a *single static IV* — the ASCII string
 * ``"FEDCBA0987654321"`` — was reused for every AES-256-CBC encryption with
 * every per-agent key, across reboots, forever. NIST SP 800-38A §6.2
 * explicitly forbids static IV with CBC: identical plaintext prefixes (and
 * Wazuh's wire framing has a long deterministic prefix) yield identical
 * ciphertext prefixes, allowing message-type fingerprinting and XOR-based
 * partial recovery on colliding blocks. We now generate a fresh 16-byte IV
 * for every encryption using ``RAND_bytes`` (CSPRNG) and prepend it to the
 * ciphertext on the wire. Decryption reads the first 16 bytes as the IV.
 *
 * Wire format change (intentional): ciphertext grows by 16 bytes. Peers
 * built before this change will fail to decrypt. The user explicitly opted
 * into the wire-protocol break as part of the audit response.
 */

#define AES_IV_LEN 16

int OS_AES_Str(const char *input, char *output, const char *charkey,
              long size, short int action)
{
    if (action == OS_ENCRYPT) {
        unsigned char iv[AES_IV_LEN];
        if (RAND_bytes(iv, AES_IV_LEN) != 1) {
            return 0;
        }
        memcpy(output, iv, AES_IV_LEN);
        int ct_len = encrypt_AES((const uchar *)input, (int)size,
                                 (uchar *)charkey, iv,
                                 (uchar *)output + AES_IV_LEN);
        if (ct_len <= 0) {
            return 0;
        }
        return ct_len + AES_IV_LEN;
    } else {
        if (size < AES_IV_LEN) {
            return 0;
        }
        unsigned char iv[AES_IV_LEN];
        memcpy(iv, input, AES_IV_LEN);
        return decrypt_AES((const uchar *)input + AES_IV_LEN,
                           (int)(size - AES_IV_LEN),
                           (uchar *)charkey, iv, (uchar *)output);
    }
}

int encrypt_AES(const unsigned char *plaintext, int plaintext_len, unsigned char *key,
	unsigned char *iv, unsigned char *ciphertext)
  {
	EVP_CIPHER_CTX *ctx;
	int len;
	int ciphertext_len = 0;

	if (!(ctx = EVP_CIPHER_CTX_new())) {
        goto end;
    }

	if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) {
        goto end;
    }

	if (1 != EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len)) {
        goto end;
    }

	ciphertext_len = len;

	if(1 != EVP_EncryptFinal_ex(ctx, ciphertext + len, &len)) {
        ciphertext_len = 0;
        goto end;
    }

	ciphertext_len += len;

end:
	EVP_CIPHER_CTX_free(ctx);
	return ciphertext_len;
}

int decrypt_AES(const unsigned char *ciphertext, int ciphertext_len, unsigned char *key,
	unsigned char *iv, unsigned char *plaintext)
  {
	EVP_CIPHER_CTX *ctx;
	int len;
	int plaintext_len = 0;

	if (!(ctx = EVP_CIPHER_CTX_new())) {
        goto end;
    }

	if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) {
        goto end;
    }

	if (1 != EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len)) {
        goto end;
    }

	plaintext_len = len;

	if (1 != EVP_DecryptFinal_ex(ctx, plaintext + len, &len)) {
        plaintext_len = 0;
        goto end;
    }

	plaintext_len += len;

end:
	EVP_CIPHER_CTX_free(ctx);
	return plaintext_len;
}
