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
#include "md5_op.h"
#include "bf_op.h"
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/hmac.h>

/* Prototypes */
static void __memclear(char *id, char *name, char *ip, char *key, size_t size) __attribute((nonnull));

/*
 * Security audit fix A3: HKDF-SHA256 helper used to derive the per-agent
 * symmetric key from the raw key material in ``client.keys``. Previously the
 * derivation used iterated MD5 over public identifiers (name + id + raw key)
 * with no salt and no iteration count — MD5 is collision-broken and GPU-fast.
 * HKDF (RFC 5869) gives us a proper extract-and-expand KDF; we feed
 * ``name || ":" || id`` as the salt (operator-stable but unique per agent)
 * and the raw key as the IKM. Output length matches the legacy 48-byte
 * encoded key so downstream code keeps working.
 */
static int derive_agent_key_hkdf(const char *name, const char *id,
                                 const char *raw_key,
                                 unsigned char *out, size_t out_len) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!pctx) {
        return 0;
    }

    char salt[512];
    snprintf(salt, sizeof(salt), "wazuh-agent-key|%s|%s", name ? name : "", id ? id : "");
    const char *info = "wazuh-agent-symmetric-key/v1";

    int ok = 0;
    if (EVP_PKEY_derive_init(pctx) <= 0) goto done;
    if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0) goto done;
    if (EVP_PKEY_CTX_set1_hkdf_salt(pctx,
                                    (const unsigned char *)salt,
                                    (int)strlen(salt)) <= 0) goto done;
    if (EVP_PKEY_CTX_set1_hkdf_key(pctx,
                                   (const unsigned char *)raw_key,
                                   (int)strlen(raw_key)) <= 0) goto done;
    if (EVP_PKEY_CTX_add1_hkdf_info(pctx,
                                    (const unsigned char *)info,
                                    (int)strlen(info)) <= 0) goto done;
    if (EVP_PKEY_derive(pctx, out, &out_len) <= 0) goto done;
    ok = 1;
done:
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

static int pass_empty_keyfile = 0;

/* Clear keys entries */
static void __memclear(char *id, char *name, char *ip, char *key, size_t size)
{
    memset(id, '\0', size);
    memset(name, '\0', size);
    memset(key, '\0', size);
    memset(ip, '\0', size);
}

static void move_netdata(keystore *keys, const keystore *old_keys)
{
    unsigned int i;
    int keyid;
    char strsock[16];

    for (i = 0; i < old_keys->keysize; i++) {
        keyid = OS_IsAllowedID(keys, old_keys->keyentries[i]->id);

        if (keyid >= 0 && !strcmp(keys->keyentries[keyid]->ip->ip, old_keys->keyentries[i]->ip->ip)) {
            keys->keyentries[keyid]->rcvd = old_keys->keyentries[i]->rcvd;
            keys->keyentries[keyid]->sock = old_keys->keyentries[i]->sock;
            memcpy(&keys->keyentries[keyid]->peer_info, &old_keys->keyentries[i]->peer_info, sizeof(struct sockaddr_storage));

            snprintf(strsock, sizeof(strsock), "%d", keys->keyentries[keyid]->sock);
            rbtree_insert(keys->keytree_sock, strsock, keys->keyentries[keyid]);
        }
    }
}

static void save_removed_key(keystore *keys, const char *key) {
    os_realloc(keys->removed_keys, (keys->removed_keys_size + 1) * sizeof(char*), keys->removed_keys);
    keys->removed_keys[keys->removed_keys_size++] = strdup(key);
}

/* Create the final key */
int OS_AddKey(keystore *keys, const char *id, const char *name, const char *ip, const char *key, time_t time_added)
{
    os_md5 filesum1;
    os_md5 filesum2;

    char *tmp_str;
    char _finalstr[KEYSIZE];

    /* Allocate for the whole structure */
    keys->keyentries = (keyentry **)realloc(keys->keyentries,
                                            (keys->keysize + 2) * sizeof(keyentry *));
    if (!keys->keyentries) {
        merror_exit(MEM_ERROR, errno, strerror(errno));
    }

    keys->keyentries[keys->keysize + 1] = keys->keyentries[keys->keysize];
    os_calloc(1, sizeof(keyentry), keys->keyentries[keys->keysize]);

    /* Set configured values for id */
    os_strdup(id, keys->keyentries[keys->keysize]->id);
    rbtree_insert(keys->keytree_id,
               keys->keyentries[keys->keysize]->id,
               keys->keyentries[keys->keysize]);

    /* Agent IP */
    os_calloc(1, sizeof(os_ip), keys->keyentries[keys->keysize]->ip);
    if (OS_IsValidIP(ip, keys->keyentries[keys->keysize]->ip) == 0) {
        merror_exit(INVALID_IP, ip);
    }

    /* We need to remove the "/" from the CIDR */
    if ((tmp_str = strchr(keys->keyentries[keys->keysize]->ip->ip, '/')) != NULL) {
        *tmp_str = '\0';
    }

    rbtree_insert(keys->keytree_ip,
               keys->keyentries[keys->keysize]->ip->ip,
               keys->keyentries[keys->keysize]);

    /* Agent name */
    os_strdup(name, keys->keyentries[keys->keysize]->name);

    /* Initialize the variables */
    keys->keyentries[keys->keysize]->post_startup = false;
    keys->keyentries[keys->keysize]->rcvd = 0;
    keys->keyentries[keys->keysize]->local = 0;
    keys->keyentries[keys->keysize]->keyid = keys->keysize;
    keys->keyentries[keys->keysize]->global = 0;
    keys->keyentries[keys->keysize]->fp = NULL;
    keys->keyentries[keys->keysize]->inode = 0;
    keys->keyentries[keys->keysize]->sock = -1;
    keys->keyentries[keys->keysize]->time_added = time_added;
    keys->keyentries[keys->keysize]->updating_time = 0;
    keys->keyentries[keys->keysize]->rids_node = NULL;
    w_mutex_init(&keys->keyentries[keys->keysize]->mutex, NULL);

    if (keys->flags.key_mode == W_RAW_KEY || keys->flags.key_mode == W_DUAL_KEY) {
        os_strdup(key, keys->keyentries[keys->keysize]->raw_key);
    }

    if (keys->flags.key_mode == W_ENCRYPTION_KEY || keys->flags.key_mode == W_DUAL_KEY) {
        /*
         * Security audit fix A3: derive the per-agent symmetric key via
         * HKDF-SHA256 instead of the previous MD5-based concatenation. The
         * MD5 scheme produced ~62 bits of effective entropy because the
         * inputs were mostly public identifiers; HKDF properly extracts
         * randomness from the raw key in ``client.keys`` and expands it.
         * We still emit a 48-byte hex-encoded string so the rest of the
         * codebase (which passes the encryption key as a C string into
         * BF_set_key / AES key schedule) keeps working without a wider
         * refactor. 24 raw bytes -> 48 hex chars.
         */
        unsigned char derived[24];
        if (!derive_agent_key_hkdf(name, id, key, derived, sizeof(derived))) {
            merror_exit("HKDF derivation failed for agent %s", id ? id : "?");
        }
        for (size_t i = 0; i < sizeof(derived); i++) {
            snprintf(_finalstr + (i * 2), 3, "%02x", derived[i]);
        }
        _finalstr[48] = '\0';
        memset(derived, 0, sizeof(derived));

        os_strdup(_finalstr, keys->keyentries[keys->keysize]->encryption_key);

        /*
         * Security audit fix A2: derive a separate 32-byte MAC key alongside
         * the encryption key, using a distinct HKDF ``info`` string so the
         * two streams are domain-separated. Stored as raw bytes for direct
         * use with ``HMAC()`` later.
         */
        unsigned char mac_raw[32];
        EVP_PKEY_CTX *mctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
        if (!mctx) {
            merror_exit("HKDF mac-key context allocation failed for agent %s",
                        id ? id : "?");
        }
        char salt[512];
        snprintf(salt, sizeof(salt), "wazuh-agent-mac|%s|%s",
                 name ? name : "", id ? id : "");
        const char *mac_info = "wazuh-agent-mac-key/v1";
        size_t mac_len = sizeof(mac_raw);
        if (EVP_PKEY_derive_init(mctx) <= 0 ||
            EVP_PKEY_CTX_set_hkdf_md(mctx, EVP_sha256()) <= 0 ||
            EVP_PKEY_CTX_set1_hkdf_salt(mctx, (const unsigned char *)salt,
                                        (int)strlen(salt)) <= 0 ||
            EVP_PKEY_CTX_set1_hkdf_key(mctx, (const unsigned char *)key,
                                       (int)strlen(key)) <= 0 ||
            EVP_PKEY_CTX_add1_hkdf_info(mctx, (const unsigned char *)mac_info,
                                        (int)strlen(mac_info)) <= 0 ||
            EVP_PKEY_derive(mctx, mac_raw, &mac_len) <= 0) {
            EVP_PKEY_CTX_free(mctx);
            merror_exit("HKDF mac-key derivation failed for agent %s",
                        id ? id : "?");
        }
        EVP_PKEY_CTX_free(mctx);

        os_malloc(mac_len, keys->keyentries[keys->keysize]->mac_key);
        memcpy(keys->keyentries[keys->keysize]->mac_key, mac_raw, mac_len);
        keys->keyentries[keys->keysize]->mac_key_len = mac_len;
        memset(mac_raw, 0, sizeof(mac_raw));

        /* Clean final string from memory */
        memset_secure(_finalstr, '\0', sizeof(_finalstr));
        (void)filesum1;
        (void)filesum2;
    }

    /* Ready for next */
    return keys->keysize++;
}

/* Check if the authentication key file is present */
int OS_CheckKeys()
{
    FILE *fp;

    if (File_DateofChange(KEYS_FILE) < 0) {
        merror(NO_AUTHFILE, KEYS_FILE);
        merror(NO_CLIENT_KEYS);
        return (0);
    }

    fp = wfopen(KEYS_FILE, "r");
    if (!fp) {
        /* We can leave from here */
        merror(FOPEN_ERROR, KEYS_FILE, errno, strerror(errno));
        merror(NO_AUTHFILE, KEYS_FILE);
        merror(NO_CLIENT_KEYS);
        return (0);
    }

    fclose(fp);

    /* Authentication keys are present */
    return (1);
}

/* Read the authentication keys */
void OS_ReadKeys(keystore *keys, key_mode_t key_mode, int save_removed)
{
    FILE *fp;

    const char *keys_file = KEYS_FILE;
    char buffer[OS_BUFFER_SIZE + 1];
    char name[KEYSIZE + 1];
    char ip[KEYSIZE + 1];
    char id[KEYSIZE + 1];
    char key[KEYSIZE + 1];
    char *end;
    int id_number;

    /* Check if the keys file is present and we can read it */
    if ((keys->file_change = File_DateofChange(keys_file)) < 0) {
        if (pass_empty_keyfile) {
            mdebug1(NO_AUTHFILE, keys_file);
        } else {
            merror(NO_AUTHFILE, keys_file);
            merror_exit(NO_CLIENT_KEYS);
        }
    }

    keys->inode = File_Inode(keys_file);
    fp = wfopen(keys_file, "r");
    if (!fp) {
        if (!pass_empty_keyfile) {
            /* We can leave from here */
            merror(FOPEN_ERROR, keys_file, errno, strerror(errno));
            merror_exit(NO_CLIENT_KEYS);
        }
    }

    /* Initialize hashes */
    keys->keytree_id = rbtree_init();
    keys->keytree_ip = rbtree_init();
    keys->keytree_sock = rbtree_init();

    if (!(keys->keytree_id && keys->keytree_ip && keys->keytree_sock)) {
        merror_exit(MEM_ERROR, errno, strerror(errno));
    }

    /* Initialize structure */
    os_calloc(1, sizeof(keyentry*), keys->keyentries);
    keys->keysize = 0;
    keys->id_counter = 0;
    keys->flags.key_mode = key_mode;
    keys->flags.save_removed = save_removed;
    w_mutex_init(&keys->keytree_sock_mutex, NULL);

    /* Zero the buffers */
    __memclear(id, name, ip, key, KEYSIZE + 1);
    memset(buffer, '\0', OS_BUFFER_SIZE + 1);

    /* Add additional entry for sender == keysize */
    os_calloc(1, sizeof(keyentry), keys->keyentries[keys->keysize]);
    w_mutex_init(&keys->keyentries[keys->keysize]->mutex, NULL);

    if(fp) {
        /* Read each line. Lines are divided as "id name ip key" */
        while (fgets(buffer, OS_BUFFER_SIZE, fp) != NULL) {
            char *tmp_str;
            char *valid_str;

            if ((buffer[0] == '#') || (buffer[0] == ' ')) {
                continue;
            }

            /* Get ID */
            valid_str = buffer;
            tmp_str = strchr(buffer, ' ');
            if (!tmp_str) {
                merror(INVALID_KEY, buffer);
                continue;
            }

            *tmp_str = '\0';
            tmp_str++;
            const int bytes_written = snprintf(id, sizeof(id), "%s", valid_str);

            if (bytes_written < 0) {
                merror(INVALID_KEY " Error %d (%s).", id, errno, strerror(errno));
            }
            else if ((size_t)bytes_written >= sizeof(id)) {
                merror(INVALID_KEY, id);
            }

            /* Update counter */

            id_number = strtol(id, &end, 10);

            if (!*end && id_number > keys->id_counter)
                keys->id_counter = id_number;

            /* Removed entry */
            if (*tmp_str == '#' || *tmp_str == '!') {
                if (save_removed) {
                    tmp_str[-1] = ' ';
                    tmp_str = strchr(tmp_str, '\n');

                    if (tmp_str) {
                        *tmp_str = '\0';
                    }

                    save_removed_key(keys, buffer);
                }

                continue;
            }

            /* Get name */
            valid_str = tmp_str;
            tmp_str = strchr(tmp_str, ' ');
            if (!tmp_str) {
                merror(INVALID_KEY, buffer);
                continue;
            }

            *tmp_str = '\0';
            tmp_str++;
            strncpy(name, valid_str, KEYSIZE - 1);

            /* Get IP address */
            valid_str = tmp_str;
            tmp_str = strchr(tmp_str, ' ');
            if (!tmp_str) {
                merror(INVALID_KEY, buffer);
                continue;
            }

            *tmp_str = '\0';
            tmp_str++;
            strncpy(ip, valid_str, KEYSIZE - 1);

            /* Get key */
            valid_str = tmp_str;
            tmp_str = strchr(tmp_str, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            }

            strncpy(key, valid_str, KEYSIZE - 1);

            /* Generate the key hash */
            OS_AddKey(keys, id, name, ip, key, 0);

            /* Clear the memory */
            __memclear(id, name, ip, key, KEYSIZE + 1);

            continue;
        }

        fclose(fp);
        fp = NULL;

        /* Clear one last time before leaving */
        __memclear(id, name, ip, key, KEYSIZE + 1);
    }

    /* Check if there are any agents available */
    if (keys->keysize == 0) {
        if (pass_empty_keyfile) {
            mdebug1(NO_CLIENT_KEYS);
        } else {
            merror_exit(NO_CLIENT_KEYS);
        }
    }

    return;
}

void OS_FreeKey(keyentry *key) {
    if (key->ip) {
        w_free_os_ip(key->ip);
    }

    if (key->id) {
        free(key->id);
    }

    if (key->raw_key) {
        free(key->raw_key);
    }

    if (key->encryption_key) {
        free(key->encryption_key);
    }

    /* Security audit fix A2: scrub and free the MAC key. */
    if (key->mac_key) {
        memset_secure(key->mac_key, 0, key->mac_key_len);
        free(key->mac_key);
        key->mac_key = NULL;
        key->mac_key_len = 0;
    }

    if (key->name) {
        free(key->name);
    }

    /* Close counter */
    if (key->fp) {
        fclose(key->fp);
    }

    if (key->rids_node) {
        free(key->rids_node);
    }

    w_mutex_destroy(&key->mutex);
    free(key);
}

/* Free the auth keys */
void OS_FreeKeys(keystore *keys)
{
    unsigned int i;

    /* Free the hashes */

    rbtree_destroy(keys->keytree_id);
    rbtree_destroy(keys->keytree_ip);
    rbtree_destroy(keys->keytree_sock);

    for (i = 0; i <= keys->keysize; i++) {
        if (keys->keyentries[i]) {
            OS_FreeKey(keys->keyentries[i]);
            keys->keyentries[i] = NULL;
        }
    }

    /* Zero the entries */
    keys->keysize = 0;
    keys->keytree_id = NULL;
    keys->keytree_ip = NULL;
    keys->keytree_sock = NULL;

    if (keys->removed_keys) {
        for (i = 0; i < keys->removed_keys_size; i++)
            free(keys->removed_keys[i]);

        free(keys->removed_keys);
        keys->removed_keys = NULL;
        keys->removed_keys_size = 0;
    }

    linked_queue_free(keys->opened_fp_queue);

    /* Free structure */
    free(keys->keyentries);
    keys->keyentries = NULL;
    keys->keysize = 0;
    w_mutex_destroy(&keys->keytree_sock_mutex);
}

/* Check if key changed */
int OS_CheckUpdateKeys(const keystore *keys)
{
    return keys->file_change != File_DateofChange(KEYS_FILE) || keys->inode != File_Inode(KEYS_FILE);
}

/* Update the keys if changed */
void OS_UpdateKeys(keystore *keys)
{
    keystore *old_keys;

    mdebug1("Reloading keys");

    mdebug2("OS_DupKeys");
    old_keys = OS_DupKeys(keys);

    mdebug2("Freekeys");
    OS_FreeKeys(keys);

    /* Read keys */
    mdebug2("OS_ReadKeys");
    minfo(ENC_READ);
    OS_ReadKeys(keys, keys->flags.key_mode, keys->flags.save_removed);

    mdebug2("OS_StartCounter");
    OS_StartCounter(keys);

    mdebug2("move_netdata");
    move_netdata(keys, old_keys);

    OS_FreeKeys(old_keys);
    free(old_keys);

    mdebug1("Key reloading completed");
}

/* Check if an IP address is allowed to connect */
int OS_IsAllowedIP(keystore *keys, const char *srcip)
{
    keyentry *entry;

    if (srcip == NULL) {
        return (-1);
    }

    entry = (keyentry *) rbtree_get(keys->keytree_ip, srcip);
    if (entry) {
        return ((int)entry->keyid);
    }

    return (-1);
}

/* Check if the agent name is valid */
int OS_IsAllowedName(const keystore *keys, const char *name)
{
    unsigned int i = 0;

    for (i = 0; i < keys->keysize; i++) {
        if (strcmp(keys->keyentries[i]->name, name) == 0) {
            return ((int)i);
        }
    }

    return (-1);
}

int OS_IsAllowedID(keystore *keys, const char *id)
{
    keyentry *entry;

    if (id == NULL) {
        return (-1);
    }

    entry = (keyentry *) rbtree_get(keys->keytree_id, id);
    if (entry) {
        return ((int)entry->keyid);
    }
    return (-1);
}


/* Used for dynamic IP addresses */
int OS_IsAllowedDynamicID(keystore *keys, const char *id, const char *srcip)
{
    keyentry *entry;

    if (id == NULL) {
        return (-1);
    }

    entry = (keyentry *) rbtree_get(keys->keytree_id, id);
    if (entry) {
        if (OS_IPFound(srcip, entry->ip)) {
            return ((int)entry->keyid);
        }
    }

    return (-1);
}

/* Configure to pass if keys file is empty */
void OS_PassEmptyKeyfile() {
    pass_empty_keyfile = 1;
}

/* Delete a key */
int OS_DeleteKey(keystore *keys, const char *id, int purge) {
    if (keys->flags.key_mode != W_RAW_KEY && keys->flags.key_mode != W_DUAL_KEY) {
        merror("Wrong key store usage, it should have been initialized in RAW or DUAL mode");
        return -1;
    }

    int i = OS_IsAllowedID(keys, id);

    if (i < 0)
        return -1;

    /* Save removed key */

    if (keys->flags.save_removed && !purge) {
        char buffer[OS_BUFFER_SIZE + 1];
        keyentry *entry = keys->keyentries[i];
        snprintf(buffer, OS_BUFFER_SIZE, "%s !%s %s %s", entry->id, entry->name, entry->ip->ip, entry->raw_key);
        save_removed_key(keys, buffer);
    }

    rbtree_delete(keys->keytree_id, id);
    rbtree_delete(keys->keytree_ip, keys->keyentries[i]->ip->ip);

    if (keys->keyentries[i]->sock >= 0) {
        char strsock[16] = "";
        snprintf(strsock, sizeof(strsock), "%d", keys->keyentries[i]->sock);
        w_mutex_lock(&keys->keytree_sock_mutex);
        rbtree_delete(keys->keytree_sock, strsock);
        w_mutex_unlock(&keys->keytree_sock_mutex);
    }

    OS_FreeKey(keys->keyentries[i]);
    keys->keysize--;

    if (i < (int)keys->keysize) {
        keys->keyentries[i] = keys->keyentries[keys->keysize];
        keys->keyentries[i]->keyid = i;
    }

    keys->keyentries[keys->keysize] = keys->keyentries[keys->keysize + 1];
    return i;
}

/* Write keystore on client keys file */
int OS_WriteKeys(const keystore *keys) {
    if (keys->flags.key_mode != W_RAW_KEY && keys->flags.key_mode != W_DUAL_KEY) {
        merror("Wrong key store usage, it should have been initialized in RAW or DUAL mode");
        return -1;
    }

    unsigned int i;
    File file;
    char cidr[IPSIZE + 1];

    if (TempFile(&file, KEYS_FILE, 0) < 0)
        return -1;

   for (i = 0; i < keys->keysize; i++) {
        keyentry *entry = keys->keyentries[i];

        if (fprintf(file.fp, "%s %s %s %s\n", entry->id, entry->name, OS_CIDRtoStr(entry->ip, cidr, IPSIZE) ? entry->ip->ip : cidr, entry->raw_key) < 0) {
            merror(FWRITE_ERROR, file.name, errno, strerror(errno));
            fclose(file.fp);
            goto error;
        }
    }

    /* Write saved removed keys */

    for (i = 0; i < keys->removed_keys_size; i++) {
        if (fprintf(file.fp, "%s\n", keys->removed_keys[i]) < 0) {
            merror(FWRITE_ERROR, file.name, errno, strerror(errno));
            fclose(file.fp);
            goto error;
        }
    }

    if (fclose(file.fp) != 0) {
        merror(FCLOSE_ERROR, file.name, errno, strerror(errno));
        goto error;
    }

    if (OS_MoveFile(file.name, KEYS_FILE) < 0) {
        goto error;
    }

    free(file.name);
    return 0;

error:
    unlink(file.name);
    free(file.name);
    return -1;
}

/* Duplicate keystore except key hashes and file pointer */
keystore* OS_DupKeys(const keystore *keys) {
    keystore *copy;
    unsigned int i;

    os_calloc(1, sizeof(keystore), copy);
    os_calloc(keys->keysize + 1, sizeof(keyentry *), copy->keyentries);

    copy->keysize = keys->keysize;
    copy->file_change = keys->file_change;
    copy->inode = keys->inode;
    copy->id_counter = keys->id_counter;
    w_mutex_init(&copy->keytree_sock_mutex, NULL);

    for (i = 0; i <= keys->keysize; i++) {
        copy->keyentries[i] = OS_DupKeyEntry(keys->keyentries[i]);
    }

    if (keys->removed_keys) {
        copy->removed_keys_size = keys->removed_keys_size;
        os_calloc(keys->removed_keys_size, sizeof(char*), copy->removed_keys);

        for (i = 0; i < keys->removed_keys_size; i++)
            copy->removed_keys[i] = strdup(keys->removed_keys[i]);
    }

    return copy;
}

/* Duplicate key entry except key hashes and file pointer */
keyentry * OS_DupKeyEntry(const keyentry * key) {
    keyentry * copy;

    os_calloc(1, sizeof(keyentry), copy);

    copy->post_startup = key->post_startup;
    copy->rcvd = key->rcvd;
    copy->local = key->local;
    copy->keyid = key->keyid;
    copy->global = key->global;

    if (key->id)
        copy->id = strdup(key->id);

    if (key->raw_key)
        copy->raw_key = strdup(key->raw_key);

    if (key->encryption_key)
        copy->encryption_key = strdup(key->encryption_key);

    /* Security audit fix A2: also clone the MAC key when duplicating a key entry. */
    if (key->mac_key && key->mac_key_len) {
        os_malloc(key->mac_key_len, copy->mac_key);
        memcpy(copy->mac_key, key->mac_key, key->mac_key_len);
        copy->mac_key_len = key->mac_key_len;
    }

    if (key->name)
        copy->name = strdup(key->name);

    if (key->ip) {
        os_calloc(1, sizeof(os_ip), copy->ip);
        copy->ip->ip = strdup(key->ip->ip);
        copy->ip->is_ipv6 = key->ip->is_ipv6;
        if (key->ip->is_ipv6) {
            os_calloc(1, sizeof(os_ipv6), copy->ip->ipv6);
            memcpy(copy->ip->ipv6->ip_address, key->ip->ipv6->ip_address, sizeof(copy->ip->ipv6->ip_address));
            memcpy(copy->ip->ipv6->netmask, key->ip->ipv6->netmask, sizeof(copy->ip->ipv6->netmask));

        } else {
            os_calloc(1, sizeof(os_ipv4), copy->ip->ipv4);
            copy->ip->ipv4->ip_address = key->ip->ipv4->ip_address;
            copy->ip->ipv4->netmask = key->ip->ipv4->netmask;
        }
    }

    copy->sock = key->sock;
    copy->time_added = key->time_added;
    w_mutex_init(&copy->mutex, NULL);
    copy->peer_info = key->peer_info;

    return copy;
}

// Add socket number into keystore
int OS_AddSocket(keystore * keys, unsigned int i, int sock) {
    char strsock[16] = "";

    snprintf(strsock, sizeof(strsock), "%d", sock);

    w_mutex_lock(&keys->keytree_sock_mutex);
    int r = rbtree_insert(keys->keytree_sock, strsock, keys->keyentries[i]) ? OS_ADDSOCKET_KEY_ADDED :
            rbtree_replace(keys->keytree_sock, strsock, keys->keyentries[i]) ? OS_ADDSOCKET_KEY_UPDATED :
            OS_ADDSOCKET_ERROR;
    w_mutex_unlock(&keys->keytree_sock_mutex);

    return r;
}

// Delete socket number from keystore
int OS_DeleteSocket(keystore * keys, int sock) {
    char strsock[16] = "";
    keyentry * entry;
    int retval = 0;

    snprintf(strsock, sizeof(strsock), "%d", sock);
    w_mutex_lock(&keys->keytree_sock_mutex);

    if (entry = rbtree_get(keys->keytree_sock, strsock), entry) {
        w_mutex_lock(&entry->mutex);

        if (sock == entry->sock) {
            entry->sock = -1;
        }

        w_mutex_unlock(&entry->mutex);
        rbtree_delete(keys->keytree_sock, strsock);
    } else {
        retval = -1;
    }

    w_mutex_unlock(&keys->keytree_sock_mutex);
    return retval;
}

int w_get_agent_net_protocol_from_keystore(keystore * keys, const char * agent_id) {

    const int key_id = OS_IsAllowedID(keys, agent_id);

    return (key_id >= 0 ? keys->keyentries[key_id]->net_protocol : key_id);
}

// Parse the agent timestamps file into the keystore structure

int OS_ReadTimestamps(keystore * keys) {
    char line[OS_BUFFER_SIZE];

    FILE * fp = wfopen(TIMESTAMP_FILE, "r");

    if (fp == NULL) {
        return errno == ENOENT ? 0 : -1;
    }

    while (fgets(line, OS_BUFFER_SIZE, fp) != NULL) {
        char * sep;
        char * date = line;

        /*
         * Forward to the next character after the third whitespace
         * Example:
         * 001 my-agent any 2021-08-03 10:32:34
         */

        for (int i = 0; i < 3; i++) {
            sep = strchr(date, ' ');

            if (sep != NULL) {
                *sep = '\0';
                date = sep + 1;
            } else {
                break;
            }
        }

        if (sep == NULL) {
            continue;
        }

        int keyid = OS_IsAllowedID(keys, line);

        if (keyid != -1) {
            struct tm tm = { .tm_isdst = -1 };

            if (sscanf(date, "%d-%d-%d %d:%d:%d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec) == 6) {
                tm.tm_year -= 1900;
                tm.tm_mon -= 1;
                keys->keyentries[keyid]->time_added = mktime(&tm);
            }
        }
    }

    fclose(fp);
    return 0;
}

// Write the agent timestamp data into the timestamps file

int OS_WriteTimestamps(keystore * keys) {
    File file;
    int r = 0;

    if (TempFile(&file, TIMESTAMP_FILE, 0) < 0) {
        merror("Couldn't open timestamp file for writing.");
        return -1;
    }

    for (unsigned i = 0; i < keys->keysize; i++) {
        keyentry *entry = keys->keyentries[i];

        if (entry->time_added == 0) {
            continue;
        }

        char timestamp[40];
        char cidr[IPSIZE + 1];
        struct tm tm_result = { .tm_sec = 0 };

        strftime(timestamp, 40, "%Y-%m-%d %H:%M:%S", localtime_r(&entry->time_added, &tm_result));

        if (fprintf(file.fp, "%s %s %s %s\n", entry->id, entry->name, OS_CIDRtoStr(entry->ip, cidr, IPSIZE) ? entry->ip->ip : cidr, timestamp) < 0) {
            merror(FWRITE_ERROR, file.name, errno, strerror(errno));
            r = -1;
            break;
        }
    }

    if (fclose(file.fp) != 0) {
        merror(FCLOSE_ERROR, file.name, errno, strerror(errno));
        r = -1;
    }

    if (r == 0) {
        r = OS_MoveFile(file.name, TIMESTAMP_FILE);
    }

    if (r != 0) {
        unlink(file.name);
    }

    free(file.name);

    return r;
}

int w_get_key_hash(keyentry *key_entry, os_sha1 output) {
    if (!key_entry || !output) {
        mdebug2("Unable to hash agent's key due to empty parameters.");
        return OS_INVALID;
    }

    if (!key_entry->id || !key_entry->name || !key_entry->raw_key) {
        mdebug2("Unable to hash agent's key due to empty value.");
        return OS_INVALID;
    }

    OS_SHA1_strings(output, key_entry->id, key_entry->name, key_entry->raw_key, NULL);
    return OS_SUCCESS;
}
