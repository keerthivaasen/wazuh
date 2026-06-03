/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "sec.h"
#include "os_zlib.h"
#include "md5_op.h"
#include "bf_op.h"
#include "aes_op.h"
#include "agentd.h"
#include <openssl/hmac.h>
#include <openssl/crypto.h>

/*
 * Security audit fix A2: HMAC helper. The previous "checksum" inside every
 * Wazuh agent message was an *unkeyed* MD5 — providing no integrity against
 * an active attacker, and (combined with CBC encryption without a MAC)
 * exposing the entire wire protocol to Vaudenay's padding oracle. We replace
 * the MD5 with an HMAC-SHA256 keyed by the per-agent ``mac_key`` derived in
 * ``OS_AddKey``. The MAC is truncated to 16 bytes (NIST SP 800-107 permits
 * truncation down to 96 bits) and emitted as 32 lowercase hex characters so
 * the existing 32-char "checksum prefix" wire layout is preserved; only the
 * algorithm and the key are upgraded.
 */
static void wazuh_hmac_hex32(const unsigned char *mac_key, size_t mac_key_len,
                             const char *msg, size_t msg_len, char out_hex[33]) {
    unsigned char raw[EVP_MAX_MD_SIZE];
    unsigned int raw_len = 0;
    if (mac_key == NULL || mac_key_len == 0) {
        /* Defensive fallback: legacy MD5 if no MAC key has been derived yet
         * (only happens for keys loaded before this fix and not re-derived). */
        os_md5 md;
        OS_MD5_Str(msg, (ssize_t)msg_len, md);
        memcpy(out_hex, md, 32);
        out_hex[32] = '\0';
        return;
    }
    HMAC(EVP_sha256(), mac_key, (int)mac_key_len,
         (const unsigned char *)msg, msg_len, raw, &raw_len);
    /* 16 raw bytes -> 32 hex chars */
    for (int i = 0; i < 16; i++) {
        snprintf(out_hex + (i * 2), 3, "%02x", raw[i]);
    }
    out_hex[32] = '\0';
}

#ifdef WAZUH_UNIT_TESTING
#define STATIC
#else
#define STATIC static
#endif

/*
 * MSG_OVERHEAD encodes the minimum fixed number of bytes in a message that
 * are not part of the payload. It accounts for:
 *   - checksum bytes
 *   - random data
 *   - counters and formatting/metadata fields
 *
 * If the message format/layout changes (e.g., different checksum size,
 * additional counters, or formatting changes), this value must be reviewed
 * and updated accordingly so that size checks remain correct.
 */

#define MD5_CHECKSUM_SIZE 32
#define RANDOM_DATA_SIZE 5
#define GLOBAL_COUNTER_SIZE 10
#define LOCAL_COUNTER_SIZE 4
#define COUNTER_FORMAT_SIZE 1 /* For the ':' character */
#define MSG_OVERHEAD (MD5_CHECKSUM_SIZE + RANDOM_DATA_SIZE + GLOBAL_COUNTER_SIZE + LOCAL_COUNTER_SIZE + 2 * COUNTER_FORMAT_SIZE)

/* Prototypes */
STATIC void StoreSenderCounter(const keystore *keys, unsigned int global, unsigned int local) __attribute((nonnull));
STATIC void StoreCounter(const keystore *keys, int id, unsigned int global, unsigned int local) __attribute((nonnull));
STATIC void ReloadCounter(const keystore *keys, unsigned int id, const char * cid) __attribute((nonnull));
STATIC char *CheckSum(char *msg, size_t length,
                      const unsigned char *mac_key, size_t mac_key_len) __attribute((nonnull(1)));

/* Sending counts */
static _Atomic (unsigned int) global_count = 0;
static _Atomic (unsigned int) local_count  = 0;

/* Average compression rates */
static _Atomic (unsigned int) evt_count = 0;
static _Atomic (unsigned int) rcv_count = 0;
static _Atomic (size_t) c_orig_size = 0;
static _Atomic (size_t) c_comp_size = 0;

/* Global variables (read from define file) */
unsigned int _s_comp_print = 0;
unsigned int _s_recv_flush = 0;
int _s_verify_counter = 1;


/* Crypto methods function */
int doEncryptByMethod(const char *input, char *output, const char *charkey,
    long size, short int action,int method)
{
    switch(method)
    {
        case W_METH_BLOWFISH:
            return OS_BF_Str(input, output,
                    charkey,
                    size,
                    action);
        case W_METH_AES:
            return OS_AES_Str(input, output,
                charkey,
                size,
                action);

        default:
            return OS_INVALID;
    }
}

/* Set the agent crypto method read from the wazuh configuration file */
void os_set_agent_crypto_method(keystore * keys,const int method){
    keys->keyentries[0]->crypto_method = method;
}

static time_t saved_time = 0;

/* Read counters for each agent */
void OS_StartCounter(keystore *keys)
{
    unsigned int i;
    char rids_file[OS_FLSIZE + 1];

    rids_file[OS_FLSIZE] = '\0';

    mdebug1("OS_StartCounter: keysize: %u", keys->keysize);

    /* Start receiving counter */
    for (i = 0; i <= keys->keysize; i++) {
        /* On i == keysize, we deal with the sender counter */
        if (i == keys->keysize) {
            snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, SENDER_COUNTER);
        } else {
            snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, keys->keyentries[i]->id);
        }

        keys->keyentries[i]->fp = wfopen(rids_file, "r+");

        /* If nothing is there, try to open as write only */
        if (!keys->keyentries[i]->fp) {
            keys->keyentries[i]->fp = wfopen(rids_file, "w");
            if (!keys->keyentries[i]->fp) {
                int my_error = errno;

                merror("Unable to open agent file. errno: %d", my_error);
                merror_exit(FOPEN_ERROR, rids_file, errno, strerror(errno));
            }
        } else {
            unsigned int g_c = 0, l_c = 0;
            if (fscanf(keys->keyentries[i]->fp, "%u:%u", &g_c, &l_c) != 2) {
                if (i == keys->keysize) {
                    mdebug1("No previous sender counter.");
                } else {
                    mdebug1("No previous counter available for '%s'.",
                            keys->keyentries[i]->name);
                }

                g_c = 0;
                l_c = 0;
            }

            if (i == keys->keysize) {
                mdebug1("Assigning sender counter: %u:%u",
                        g_c, l_c);
                global_count = g_c;
                local_count = l_c;
            } else {
                mdebug1("Assigning counter for agent %s: '%u:%u'.",
                        keys->keyentries[i]->name, g_c, l_c);

                keys->keyentries[i]->global = g_c;
                keys->keyentries[i]->local = l_c;
            }
        }
        if (i != keys->keysize) {
            fclose(keys->keyentries[i]->fp);
            keys->keyentries[i]->fp = NULL;
        }

        keys->keyentries[i]->inode = File_Inode(rids_file);
    }

    mdebug2("Stored counter.");
    keys->opened_fp_queue = linked_queue_init();

    /* Get counter values */
    if (_s_recv_flush == 0) {
        _s_recv_flush = (unsigned int) getDefine_Int_default("remoted",
                        "recv_counter_flush",
                        10, 999999, 128);
    }

    /* Average printout values */
    if (_s_comp_print == 0) {
        _s_comp_print = (unsigned int) getDefine_Int_default("remoted",
                        "comp_average_printout",
                        10, 999999, 19999);
    }


    /*
     * Security audit fix A5: replay protection was previously off by default.
     * The decrypt path blindly overwrote the per-agent counter with whatever
     * the sender claimed (msgs.c:431-444), so any single captured ciphertext
     * could be replayed indefinitely. With UDP transport and IP-based agent
     * identity that turns into off-path event injection. Default to ON; the
     * operator can still opt out via ``remoted.verify_msg_id = 0`` in
     * ``internal_options.conf`` if interop with a legacy peer demands it.
     */
    _s_verify_counter = getDefine_Int_default("remoted", "verify_msg_id" , 0, 1, 1);
}

/* Remove the ID counter */
void OS_RemoveCounter(const char *id)
{
    char rids_file[OS_FLSIZE + 1];
    snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, id);
    unlink(rids_file);
}

/* Store sender counter */
STATIC void StoreSenderCounter(const keystore *keys, unsigned int global, unsigned int local)
{
    /* Write to the beginning of the file */
    fseek(keys->keyentries[keys->keysize]->fp, 0, SEEK_SET);
    fprintf(keys->keyentries[keys->keysize]->fp, "%u:%u:", global, local);
    fflush(keys->keyentries[keys->keysize]->fp);
}

/* Store the global and local count of events */
STATIC void StoreCounter(const keystore *keys, int id, unsigned int global, unsigned int local)
{
    if (!keys->keyentries[id]->fp) {
        char rids_file[OS_FLSIZE + 1];
        snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, keys->keyentries[id]->id);
        keys->keyentries[id]->fp = wfopen(rids_file, "r+");
        if (!keys->keyentries[id]->fp) {
            keys->keyentries[id]->fp = wfopen(rids_file, "w");
            if (!keys->keyentries[id]->fp) {
                int my_error = errno;

                merror("Unable to open agent file. errno: %d", my_error);
                merror_exit(FOPEN_ERROR, rids_file, errno, strerror(errno));
            }
        }
        mdebug2("Opening rids for agent %s.", keys->keyentries[id]->id);
    }

    /* Write to the beginning of the file */
    fseek(keys->keyentries[id]->fp, 0, SEEK_SET);
    fprintf(keys->keyentries[id]->fp, "%u:%u:", global, local);
    fflush(keys->keyentries[id]->fp);

    keys->keyentries[id]->updating_time = time(0);
    if (!keys->keyentries[id]->rids_node) {
        mdebug2("Pushing rids_node for agent %s.", keys->keyentries[id]->id);
        keys->keyentries[id]->rids_node = linked_queue_push_ex(keys->opened_fp_queue, keys->keyentries[id]);
    } else {
        mdebug2("Updating rids_node for agent %s.", keys->keyentries[id]->id);
        linked_queue_unlink_and_push_node(keys->opened_fp_queue, keys->keyentries[id]->rids_node);
    }
}

/* Reload the global and local count of events */
STATIC void ReloadCounter(const keystore *keys, unsigned int id, const char * cid)
{
    ino_t new_inode;
    char rids_file[OS_FLSIZE + 1];

    snprintf(rids_file, OS_FLSIZE, "%s/%s", RIDS_DIR, cid);
    new_inode = File_Inode(rids_file);

    if (keys->keyentries[id]->inode != new_inode) {
        keys->keyentries[id]->fp = wfopen(rids_file, "r+");

        if (!keys->keyentries[id]->fp) {
            keys->keyentries[id]->fp = wfopen(rids_file, "w");
            if (!keys->keyentries[id]->fp) {
                goto fail_open;
            }
        }
        else {
            unsigned int g_c = 0;
            unsigned int l_c = 0;

            if (fscanf(keys->keyentries[id]->fp, "%u:%u", &g_c, &l_c) != 2) {
                if (id == keys->keysize) {
                    mdebug1("No previous sender counter.");
                } else {
                    mdebug1("No previous counter available for '%s'.", keys->keyentries[id]->id);
                }

                g_c = 0;
                l_c = 0;
            }

            if (id == keys->keysize) {
                mdebug1("Reloading sender counter: %u:%u", g_c, l_c);
                global_count = g_c;
                local_count = l_c;
            } else {
                mdebug1("Reloading counter for agent %s: '%u:%u'.", keys->keyentries[id]->id, g_c, l_c);

                keys->keyentries[id]->global = g_c;
                keys->keyentries[id]->local = l_c;
            }
        }

        keys->keyentries[id]->inode = new_inode;
    }

    return;

fail_open:
    merror("Unable to reload counter '%s': %s (%d)", cid, strerror(errno), errno);
}

/* Verify the checksum of the message
 * Returns NULL on error or the message on success
 */
STATIC char *CheckSum(char *msg, size_t length,
                      const unsigned char *mac_key, size_t mac_key_len)
{
    /*
     * Security audit fix A2: the previous implementation used an *unkeyed*
     * MD5 and compared with ``strncmp`` (non-constant-time). That gave
     * attackers both a forgery primitive (no MAC key required to forge a
     * "valid" message) and a timing oracle on MAC verification. We now
     * compute a keyed HMAC-SHA256 (truncated to 16 bytes / 32 hex chars to
     * preserve the wire layout) and compare with the OpenSSL constant-time
     * ``CRYPTO_memcmp``.
     */
    if (length < 32) {
        return NULL;
    }

    char recvd_sum[33];
    char checksum[33];

    memcpy(recvd_sum, msg, 32);
    recvd_sum[32] = '\0';

    msg += 32;

    wazuh_hmac_hex32(mac_key, mac_key_len, msg, length - 32, checksum);

    if (CRYPTO_memcmp(checksum, recvd_sum, 32) != 0) {
        return (NULL);
    }

    return (msg);
}

int ReadSecMSG(keystore *keys, char *buffer, char *cleartext, int id, unsigned int buffer_size, size_t *final_size, const char *srcip, char **output)
{
    if (keys->flags.key_mode != W_ENCRYPTION_KEY && keys->flags.key_mode != W_DUAL_KEY) {
        merror("Wrong key store usage, it should have been initialized in ENCRYPTION or DUAL mode");
        return -1;
    }

    unsigned int msg_global = 0;
    unsigned int msg_local = 0;
    char *f_msg;

    w_mutex_lock(&keys->keyentries[id]->mutex);

    /*
     * Security audit fix A4: the previous code committed
     * ``keys->keyentries[id]->crypto_method`` based purely on the
     * attacker-supplied 4-byte prefix, *before* any integrity check ran. That
     * meant a single off-path packet flipped the persistent per-agent crypto
     * method — useful for pinning a target to Blowfish-CBC (64-bit block,
     * Sweet32 territory). Use a transient ``incoming_method`` for the decrypt
     * attempt and only commit it back to the keystore after the message
     * authenticates successfully (CheckSum match downstream).
     */
    crypt_method incoming_method;
    if(strncmp(buffer, "#AES", 4)==0){
        buffer+=4;
        incoming_method = W_METH_AES;
    }
    else{
        incoming_method = W_METH_BLOWFISH;
    }

    if (*buffer == ':') {
        buffer++;
    } else {
        merror(ENCFORMAT_ERROR, keys->keyentries[id]->id, srcip);
        w_mutex_unlock(&keys->keyentries[id]->mutex);
        return KS_CORRUPT;
    }

    /* Decrypt message */
    switch(incoming_method){
        case W_METH_BLOWFISH:
            if (!OS_BF_Str(buffer, cleartext, keys->keyentries[id]->encryption_key,
                        buffer_size, OS_DECRYPT)) {
                mwarn(ENCKEY_ERROR, keys->keyentries[id]->id, keys->keyentries[id]->ip->ip);
                w_mutex_unlock(&keys->keyentries[id]->mutex);
                return KS_ENCKEY;
            }
            break;
        case W_METH_AES:
            if (!OS_AES_Str(buffer, cleartext, keys->keyentries[id]->encryption_key,
                buffer_size-4, OS_DECRYPT)) {
                mwarn(ENCKEY_ERROR, keys->keyentries[id]->id, keys->keyentries[id]->ip->ip);
                w_mutex_unlock(&keys->keyentries[id]->mutex);
                return KS_ENCKEY;
            }
            break;
    }

    w_mutex_unlock(&keys->keyentries[id]->mutex);

    /* Compressed */
    if (cleartext[0] == '!') {
        static __thread char decompress_buffer[OS_MAXSTR + 1];

        cleartext[buffer_size] = '\0';
        cleartext++;
        buffer_size--;

        /* Remove padding */
        while (*cleartext == '!') {
            cleartext++;
            buffer_size--;
        }

        /* Uncompress to temporary buffer */
        *final_size = os_zlib_uncompress(cleartext, decompress_buffer, buffer_size, OS_MAXSTR);
#ifdef CLIENT
        if (*final_size < MSG_OVERHEAD) {
            merror(UNCOMPRESS_ERR);
            return KS_CORRUPT;
        }
#else
        if (*final_size == 0) {
            mwarn(UNCOMPRESS_ERR " Message received from agent '%s' at '%s'", keys->keyentries[id]->id, keys->keyentries[id]->ip->ip);
            return KS_CORRUPT;
        }

        if (*final_size < MSG_OVERHEAD) {
            mwarn("Decompressed message too short from agent '%s'", keys->keyentries[id]->id);
            return KS_CORRUPT;
        }
#endif

        /* Check checksum (HMAC-SHA256 keyed by per-agent mac_key — A2). */
        if (f_msg = CheckSum(decompress_buffer, *final_size,
                             keys->keyentries[id]->mac_key,
                             keys->keyentries[id]->mac_key_len), !f_msg) {
            merror(ENCSUM_ERROR, keys->keyentries[id]->id, keys->keyentries[id]->ip->ip);
            return KS_CORRUPT;
        }

        /*
         * Security audit fix A4: only commit the per-agent crypto_method
         * after the integrity check (the MD5 inside CheckSum) succeeds.
         * Pre-MAC commit allowed an off-path attacker to pin the agent's
         * crypto method via the unauthenticated 4-byte header prefix.
         */
        #ifndef CLIENT
            keys->keyentries[id]->crypto_method = incoming_method;
        #endif

        /* Remove random */
        f_msg += 5;

        /* Check count -- protect against replay attacks */
        msg_global = (unsigned int) atoi(f_msg);
        f_msg += 10;

        /* Check for the right message format */
        if (*f_msg != ':') {
            merror(ENCFORMAT_ERROR, keys->keyentries[id]->id, srcip);
            return KS_CORRUPT;
        }
        f_msg++;

        msg_local = (unsigned int) atoi(f_msg);
        f_msg += 4;

        /* Check for the right message format */
        if (*f_msg != ':') {
            merror(ENCFORMAT_ERROR, keys->keyentries[id]->id, srcip);
            return KS_CORRUPT;
        }
        f_msg++;

        *final_size -= (f_msg - decompress_buffer);

        w_mutex_lock(&keys->keyentries[id]->mutex);

        /* Return the message if we don't need to verify the counter */
        if (!_s_verify_counter) {
            /* Update current counts */
            keys->keyentries[id]->global = msg_global;
            keys->keyentries[id]->local = msg_local;
            if (rcv_count >= _s_recv_flush) {
                StoreCounter(keys, id, msg_global, msg_local);
                rcv_count = 0;
            }
            rcv_count++;
            w_mutex_unlock(&keys->keyentries[id]->mutex);
            *output = f_msg;
            return KS_VALID;
        }

        if (rcv_count >= _s_recv_flush) {
            ReloadCounter(keys, id, keys->keyentries[id]->id);
        }
        if ((msg_global > keys->keyentries[id]->global) ||
                ((msg_global == keys->keyentries[id]->global) &&
                 (msg_local > keys->keyentries[id]->local))) {
            /* Update current counts */
            keys->keyentries[id]->global = msg_global;
            keys->keyentries[id]->local = msg_local;

            if (rcv_count >= _s_recv_flush) {
                StoreCounter(keys, id, msg_global, msg_local);
                rcv_count = 0;
            }
            rcv_count++;
            w_mutex_unlock(&keys->keyentries[id]->mutex);
            *output = f_msg;
            return KS_VALID;
        }

        /* Check if it is a duplicated message */
        if (msg_global == keys->keyentries[id]->global) {
            /* Warn about duplicated messages */
            mwarn("Duplicate error:  global: %u, local: %u, "
                "saved global: %u, saved local:%u",
                msg_global,
                msg_local,
                keys->keyentries[id]->global,
                keys->keyentries[id]->local);
            w_mutex_unlock(&keys->keyentries[id]->mutex);
            merror(ENCTIME_ERROR, keys->keyentries[id]->name);
            return KS_RIDS;
        }
        w_mutex_unlock(&keys->keyentries[id]->mutex);
    }

    /* Old format */
    else if (cleartext[0] == ':') {
        unsigned int msg_count;
        unsigned int msg_time;

        /*
         * Security audit fix C2: the compressed-format branch above guards
         * ``buffer_size < MSG_OVERHEAD`` (53 bytes) before parsing, but the
         * legacy ``:``-prefixed branch did not. A short ``buffer_size`` caused
         * ``CheckSum`` to invoke ``OS_MD5_Str`` with a negative length and the
         * subsequent ``f_msg += 11`` / ``f_msg += 5`` arithmetic to walk past
         * the received bytes into uninitialised memory. The resulting
         * ``msg_time``/``msg_count`` were then used in the replay-counter
         * decision and echoed into log warnings — an info-leak primitive.
         *
         * Require enough bytes for: 1 (``:``) + 32 (MD5) + 11 (time) +
         * 5 (counter) + 2 (separator + at least one payload byte) = 51.
         */
        if (buffer_size < 51) {
            merror(ENCFORMAT_ERROR, keys->keyentries[id]->id, srcip);
            return KS_CORRUPT;
        }

        /* Close string */
        cleartext[buffer_size] = '\0';

        /* Check checksum (HMAC-SHA256 keyed by per-agent mac_key — A2). */
        cleartext++;
        f_msg = CheckSum(cleartext, buffer_size - 1,
                         keys->keyentries[id]->mac_key,
                         keys->keyentries[id]->mac_key_len);
        if (f_msg == NULL) {
            merror(ENCSUM_ERROR, keys->keyentries[id]->id, keys->keyentries[id]->ip->ip);
            return KS_CORRUPT;
        }

        /* Security audit fix A4: see comment above — commit after auth. */
        #ifndef CLIENT
            keys->keyentries[id]->crypto_method = incoming_method;
        #endif

        /* Check time -- protect against replay attacks */
        msg_time = (unsigned int) atoi(f_msg);
        f_msg += 11;

        msg_count = (unsigned int) atoi(f_msg);
        f_msg += 5;

        w_mutex_lock(&keys->keyentries[id]->mutex);

        /* Return the message if we don't need to verify the counter */
        if (!_s_verify_counter) {
            /* Update current counts */
            keys->keyentries[id]->global = msg_time;
            keys->keyentries[id]->local = msg_local;

            f_msg = strchr(f_msg, ':');
            if (f_msg) {
                f_msg++;
                *final_size = buffer_size - (f_msg - cleartext);
                *output = f_msg;
                w_mutex_unlock(&keys->keyentries[id]->mutex);
                return KS_VALID;
            } else {
                w_mutex_unlock(&keys->keyentries[id]->mutex);
                merror(ENCFORMAT_ERROR, keys->keyentries[id]->id, srcip);
                return KS_CORRUPT;
            }
        }

        if ((msg_time > keys->keyentries[id]->global) ||
                ((msg_time == keys->keyentries[id]->global) &&
                 (msg_count > keys->keyentries[id]->local))) {
            /* Update current time and count */
            keys->keyentries[id]->global = msg_time;
            keys->keyentries[id]->local = msg_count;

            f_msg = strchr(f_msg, ':');
            if (f_msg) {
                f_msg++;
                *final_size = buffer_size - (f_msg - cleartext);
                *output = f_msg;
                w_mutex_unlock(&keys->keyentries[id]->mutex);
                return KS_VALID;
            } else {
                w_mutex_unlock(&keys->keyentries[id]->mutex);
                merror(ENCFORMAT_ERROR, keys->keyentries[id]->id, srcip);
                return KS_CORRUPT;
            }
        }

        /* Check if it is a duplicated message */
        if ((msg_count == keys->keyentries[id]->local) &&
                (msg_time == keys->keyentries[id]->global)) {

            w_mutex_unlock(&keys->keyentries[id]->mutex);
            return KS_RIDS;
        }

        /* Warn about duplicated message */
        mwarn("Duplicate error:  msg_count: %u, time: %u, "
               "saved count: %u, saved_time:%u",
               msg_count,
               msg_time,
               keys->keyentries[id]->local,
               keys->keyentries[id]->global);

        merror(ENCTIME_ERROR, keys->keyentries[id]->name);
        w_mutex_unlock(&keys->keyentries[id]->mutex);
        return KS_RIDS;
    }
    mwarn(ENCKEY_ERROR, keys->keyentries[id]->id, srcip);
    return KS_ENCKEY;
}

/* Create an encrypted message
 * Returns the size
 */
size_t CreateSecMSG(const keystore *keys, const char *msg, size_t msg_length, char *msg_encrypted, unsigned int id)
{
    if (keys->flags.key_mode != W_ENCRYPTION_KEY && keys->flags.key_mode != W_DUAL_KEY) {
        merror("Wrong key store usage, it should have been initialized in ENCRYPTION or DUAL mode");
        return -1;
    }

    size_t bfsize;
    size_t length;
    unsigned long int cmp_size;
    u_int16_t rand1;
    char _tmpmsg[OS_MAXSTR + 2];
    char _finmsg[OS_MAXSTR + 2];
    char crypto_token[6] = {0};
    unsigned long crypto_length = 0;
    int crypto_method = 0;
    os_md5 md5sum;
    time_t curr_time;

    /* Check for invalid msg sizes */
    if ((msg_length > (OS_MAXSTR - OS_HEADER_SIZE)) || (msg_length < 1)) {
        curr_time = time(0);
        if (curr_time - saved_time > 3600) {
            merror("Incorrect message size: %lu", (unsigned long)msg_length);
            saved_time = curr_time;
        }
        mdebug2(ENCSIZE_ERROR, msg);
        return (0);
    }

    crypto_method = keys->keyentries[id]->crypto_method;

    switch(crypto_method)
    {
        case W_METH_BLOWFISH:
            memcpy(crypto_token,":",1);
            break;
        case W_METH_AES:
            memcpy(crypto_token,"#AES:",5);
            break;
        default:
            return OS_INVALID;
    }

    /* Random number, take only 5 chars ~= 2^16=65536*/
    rand1 = (u_int16_t) os_random();

    _tmpmsg[OS_MAXSTR + 1] = '\0';
    _finmsg[OS_MAXSTR + 1] = '\0';
    msg_encrypted[OS_MAXSTR] = '\0';

    w_mutex_lock(&keys->keyentries[keys->keysize]->mutex);
    ReloadCounter(keys, keys->keysize, SENDER_COUNTER);

    /* Increase local and global counters */
    if (local_count >= 9997) {
        local_count = 0;
        global_count++;
    }
    local_count++;

    length = snprintf(_tmpmsg, OS_MAXSTR, "%05hu%010u:%04u:", rand1, global_count, local_count);
    memcpy(_tmpmsg + length, msg, msg_length);
    length += msg_length;

    /*
     * Security audit fix A2: replace the unkeyed MD5 prefix with a keyed
     * HMAC-SHA256 (truncated to 16 raw bytes = 32 hex chars), using the
     * per-agent ``mac_key`` derived alongside ``encryption_key``. Same
     * on-wire layout (32 hex chars in front of the payload), proper
     * cryptographic integrity.
     */
    char mac_hex[33];
    wazuh_hmac_hex32(keys->keyentries[keys->keysize]->mac_key,
                     keys->keyentries[keys->keysize]->mac_key_len,
                     _tmpmsg, (size_t)length, mac_hex);
    (void)md5sum;

    /* Generate final msg to be compressed: <mac32><_tmpmsg> */
    memcpy(_finmsg, mac_hex, 32);
    memcpy(_finmsg + 32, _tmpmsg, length);
    length += 32;

    /* Compress the message
     * We assign the first 8 bytes for padding
     */
    cmp_size = os_zlib_compress(_finmsg, _tmpmsg + 8, length, OS_MAXSTR - 12);
    if (!cmp_size) {
        merror(COMPRESS_ERR, _finmsg);
        w_mutex_unlock(&keys->keyentries[keys->keysize]->mutex);
        return (0);
    }
    cmp_size++;

    /* Pad the message (needs to be div by 8) */
    bfsize = 8 - (cmp_size % 8);
    if (bfsize == 8) {
        bfsize = 0;
    }

    _tmpmsg[0] = '!';
    _tmpmsg[1] = '!';
    _tmpmsg[2] = '!';
    _tmpmsg[3] = '!';
    _tmpmsg[4] = '!';
    _tmpmsg[5] = '!';
    _tmpmsg[6] = '!';
    _tmpmsg[7] = '!';

    cmp_size += bfsize;

    /* Get average sizes */
    c_orig_size += length;
    c_comp_size += cmp_size;
    if (evt_count > _s_comp_print) {
        mdebug1("Event count after '%u': %lu->%lu (%lu%%)",
                evt_count,
                (unsigned long)c_orig_size,
                (unsigned long)c_comp_size,
                (unsigned long)((c_comp_size * 100) / c_orig_size));
        evt_count = 0;
        c_orig_size = 0;
        c_comp_size = 0;
    }
    evt_count++;

    /* If the IP is dynamic (not single host), append agent ID to the message */
    if (!isSingleHost(keys->keyentries[id]->ip) && isAgent) {
        length = snprintf(msg_encrypted, 16, "!%s!%s", keys->keyentries[id]->id,crypto_token);
    } else {
        /* Set beginning of the message */
        length = snprintf(msg_encrypted, 6, "%s",crypto_token);
    }

    /* length is the amount of non-encrypted message appended to the buffer
     * On dynamic IPs, it will include the agent ID
     */
    /* Encrypt everything */
    crypto_length = doEncryptByMethod(_tmpmsg + (7 - bfsize), msg_encrypted + length,
        keys->keyentries[id]->encryption_key,
        (long) cmp_size,
        OS_ENCRYPT,crypto_method);

    /* Store before leaving */
    StoreSenderCounter(keys, global_count, local_count);
    w_mutex_unlock(&keys->keyentries[keys->keysize]->mutex);

    if(cmp_size < crypto_length)
        cmp_size = crypto_length;

    return (cmp_size + length);
}
