/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* OS_crypto/blowfish Library
 * APIs for many crypto operations
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/blowfish.h>
#include <openssl/rand.h>
#include "bf_op.h"

typedef unsigned char uchar;

/*
 * Security audit fix A1: previously this routine reused a single static
 * 8-byte IV (``0xfe..0x10``) for every Blowfish-CBC encryption with every
 * per-agent key. With a 64-bit block size Blowfish is already in
 * Sweet32 territory; static-IV CBC on top of that defeats CBC's semantic
 * security entirely. We now generate a fresh 8-byte IV per call via the
 * OpenSSL CSPRNG and prepend it to the output buffer; decryption reads
 * it back. Wire format changes by 8 bytes — intentional, per the audit
 * response. Note: callers that still use Blowfish-CBC should migrate to
 * AES; this fix only contains the bleeding, it does not make Blowfish
 * safe.
 */

#define BF_IV_LEN 8

int OS_BF_Str(const char *input, char *output, const char *charkey,
              long size, short int action)
{
    BF_KEY key = {.P = {0}};
    unsigned char iv[BF_IV_LEN];

    BF_set_key(&key, (int)strlen(charkey), (const uchar *)charkey);

    if (action == OS_ENCRYPT) {
        if (RAND_bytes(iv, BF_IV_LEN) != 1) {
            return 0;
        }
        memcpy(output, iv, BF_IV_LEN);
        BF_cbc_encrypt((const uchar *)input, (uchar *)output + BF_IV_LEN,
                       (long)size, &key, iv, action);
        return 1;
    } else {
        if (size < BF_IV_LEN) {
            return 0;
        }
        memcpy(iv, input, BF_IV_LEN);
        BF_cbc_encrypt((const uchar *)input + BF_IV_LEN, (uchar *)output,
                       (long)(size - BF_IV_LEN), &key, iv, action);
        return 1;
    }
}
