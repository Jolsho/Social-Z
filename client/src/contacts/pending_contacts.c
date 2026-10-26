/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "contacts/pending_contacts.h"
#include "crypto/encrypted_blob.h"
#include "sz_client/limits.h"
#include "sz_common/hash.h"
#include <string.h>
#include <stdlib.h>
#include <sodium.h>

void pending_contacts_label(HashT* label) {
    static const uint8_t prefix[] = "sz/pending-contacts";

    Hasher hasher = new_hasher();
    hash_update(&hasher, prefix, sizeof(prefix) - 1);
    *label = hash_finalize(&hasher);
}

Perm* pending_contact_find(PendingContacts* pending, const Key* peer) {
    for (size_t i = 0; i < pending->size; i++) {
        if (memcmp(pending->permissions[i].recipient.b, peer->b, KEY_SIZE) == 0) {
            return &pending->permissions[i];
        }
    }

    return NULL;
}

void pending_contacts_prune(PendingContacts* pending, ContactList* contacts) {
    size_t retained = 0;

    for (size_t i = 0; i < pending->size; i++) {
        const Perm* permission = &pending->permissions[i];
        const Contact* contact = contact_list_find_by_key(contacts, &permission->recipient);
        bool completed = false;

        if (contact) {
            HashT hash = hash_perm(permission);
            completed = hash_is_equal(&hash, &contact->issued_contact_permission_hash);
        }

        if (!completed) {
            pending->permissions[retained++] = *permission;
        }
    }

    pending->size = retained;
}

static int compare_pending_peers(const void* left, const void* right) {
    const Perm* a = left;
    const Perm* b = right;

    return memcmp(a->recipient.b, b->recipient.b, KEY_SIZE);
}

int marshal_pending_contacts(Buffer* out, const PendingContacts* pending) {
    uint64_t size = PENDING_CONTACTS_HEADER_SIZE +
        (uint64_t)pending->size * CONTACT_PERMISSION_SIZE;
    if (pending->size > UINT32_MAX || size > out->cap) {
        return CLIENT_ERR;
    }

    // Version:u16=1, kind:u16=6, then big-endian count:u32.
    uint8_t header[8] = {0, 1, 0, 6};
    for (size_t i = 0; i < 4; i++) {
        header[7 - i] = (uint8_t)(pending->size >> (i * 8));
    }

    for (size_t i = 0; i < pending->size; i++) {
        if (pending->permissions[i].kind != PERMISSION_CONTACT) {
            return CLIENT_ERR;
        }
    }

    memcpy(out->b, header, sizeof(header));
    for (size_t i = 0; i < pending->size; i++) {
        marshal_perm(out->b + sizeof(header) + i * CONTACT_PERMISSION_SIZE,
                     &pending->permissions[i]);
    }
    out->size = (uint32_t)size;

    return CLIENT_OK;
}

int parse_pending_contacts(
    PendingContacts* out, const uint8_t* bytes, size_t size, const Key* owner
) {
    if (!bytes || size < PENDING_CONTACTS_HEADER_SIZE || bytes[0] != 0 || bytes[1] != 1 ||
        bytes[2] != 0 || bytes[3] != 6) {
        return CLIENT_ERR;
    }

    uint32_t count = 0;
    for (size_t i = 4; i < 8; i++) {
        count = (count << 8) | bytes[i];
    }
    if ((size - PENDING_CONTACTS_HEADER_SIZE) % CONTACT_PERMISSION_SIZE != 0 ||
        count != (size - PENDING_CONTACTS_HEADER_SIZE) / CONTACT_PERMISSION_SIZE) {
        return CLIENT_ERR;
    }

    Perm* permissions = count ? calloc(count, sizeof(Perm)) : NULL;
    if (count && !permissions) {
        return CLIENT_ERR;
    }

    // Stage the whole list before replacing state; malformed input leaves the old list intact.
    for (size_t i = 0; i < count; i++) {
        Perm* permission = &permissions[i];
        if (unmarshal_perm(bytes + PENDING_CONTACTS_HEADER_SIZE + i * CONTACT_PERMISSION_SIZE,
                           CONTACT_PERMISSION_SIZE, permission) != CONTACT_PERMISSION_SIZE ||
            permission->kind != PERMISSION_CONTACT ||
            memcmp(permission->giver.b, owner->b, KEY_SIZE) != 0) {
            free(permissions);
            return CLIENT_ERR;
        }
    }

    if (count) {
        qsort(permissions, count, sizeof(Perm), compare_pending_peers);
    }
    for (size_t i = 1; i < count; i++) {
        if (compare_pending_peers(&permissions[i - 1], &permissions[i]) == 0) {
            free(permissions);
            return CLIENT_ERR;
        }
    }

    free(out->permissions);
    *out = (PendingContacts){.permissions = permissions, .size = count};

    return CLIENT_OK;
}

static void pending_contacts_stored(struct Client* cli, ContextID id, int result, void* context) {
    (void)context;
    PendingContacts* pending = &cli->pending_contacts;
    BlobPutCallback ready = pending->ready;
    void* owner = pending->context;

    pending->request = 0;
    pending->ready = NULL;
    pending->context = NULL;

    if (ready) {
        ready(cli, id, result, owner);
    }
}

int pending_contacts_put(
    struct Client* cli, BlobPutCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !id) {
        return CLIENT_ERR;
    }

    PendingContacts* pending = &cli->pending_contacts;
    if (pending->request) {
        return CLIENT_CONN_BUSY;
    }

    pending_contacts_prune(pending, &cli->contacts);
    uint64_t plaintext = PENDING_CONTACTS_HEADER_SIZE +
        (uint64_t)pending->size * CONTACT_PERMISSION_SIZE;
    if (plaintext > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }

    size_t requested = encrypted_blob_size((size_t)plaintext);
    if (!requested || requested > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }

    // Snapshot and encrypt in the same allocation; the uploader owns it after successful queuing.
    size_t capacity = requested;
    Buffer buffer = {.b = buffer_pool_pop(&cli->pool, &capacity)};
    BufferPool* pool = buffer.b ? &cli->pool : NULL;
    if (!buffer.b) {
        capacity = requested;
        buffer.b = malloc(capacity);
    }
    buffer.cap = (uint32_t)capacity;
    if (!buffer.b) {
        return CLIENT_ERR;
    }

    int result = CLIENT_ERR;
    HashT label, hash;
    pending_contacts_label(&label);
    if (marshal_pending_contacts(&buffer, pending) == CLIENT_OK &&
        blob_encrypt_in_place(&buffer, &cli->account.data_key, &hash) == CLIENT_OK) {
        result = blob_put_buffer(cli, &label, &buffer, &hash, pool, id);
    }

    if (result == CLIENT_OK) {
        pending->request = *id;
        pending->ready = ready;
        pending->context = context;
        blob_put_on_complete(cli, *id, pending_contacts_stored, NULL);
    } else {
        sodium_memzero(buffer.b, buffer.cap);
        if (pool) {
            buffer_pool_push(pool, buffer.b, buffer.cap);
        } else {
            free(buffer.b);
        }
    }

    return result;
}
