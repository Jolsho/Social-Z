/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "contacts/contact_page_requests.h"
#include "contacts/contact_page_codec.h"
#include "blob/blob_get.h"
#include "blob/blob_put.h"
#include "sz_client/limits.h"
#include "blob/encrypted_blob_load.h"
#include "networking/dispatch.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include <stdlib.h>
#include <sodium.h>

typedef struct ContactPageLoad {
    EncryptedBlobLoad blob;
    Buffer plaintext;
    bool plaintext_pooled; // Heap fallback only when the pool cannot supply this page.
    uint64_t page_number;
    ContactList* destination; // Borrowed; parsing appends only after the whole blob is verified.
} ContactPageLoad;

typedef struct ContactSave {
    Contact updated; // Owned draft; moved into the live list only after STORED.
    bool adding;
    size_t contact_count; // Reserved insertion slot assumes membership stays unchanged until completion.
    BlobPutCallback ready;
    void* context;
} ContactSave;

void contact_page_label(HashT* label, uint64_t page_number) {
    static const uint8_t prefix[] = "sz/contact-page";
    uint8_t index[8];
    for (size_t i = sizeof(index); i > 0; page_number >>= 8) {
        index[--i] = (uint8_t)page_number;
    }
    Hasher hasher = new_hasher();
    hash_update(&hasher, prefix, sizeof(prefix) - 1);
    hash_update(&hasher, index, sizeof(index));
    *label = hash_finalize(&hasher);
}

CleanupResult contact_page_cleanup(struct Client* cli, ContextID id) {
    ContactPageLoad* load = cli->net.states[id].context;
    if (load) {
        encrypted_blob_clear(cli, id, &load->blob);
        if (load->plaintext.b) {
            sodium_memzero(load->plaintext.b, load->plaintext.cap);
            if (load->plaintext_pooled) {
                buffer_pool_push(&cli->pool, load->plaintext.b, load->plaintext.cap);
            } else {
                free(load->plaintext.b);
            }
        }
        sodium_memzero(load, sizeof(*load));
        free(load);
    }
    return CLEANUP_DONE;
}

static int contact_page_plaintext(
    struct Client* cli, ContextID id, const uint8_t* bytes, size_t size
) {
    ContactPageLoad* load = cli->net.states[id].context;
    Buffer* plaintext = &load->plaintext;
    if (!size) {
        return CLIENT_OK;
    }
    if (!plaintext->b) {
        // Plaintext cannot exceed ciphertext minus one envelope and one chunk's framing.
        // Reserve once; additional chunks only make this upper bound more conservative.
        uint64_t maximum = load->blob.total_size -
            ENCRYPTED_BLOB_HEADER_SIZE - ENCRYPTED_CHUNK_OVERHEAD;
        if (maximum > UINT32_MAX) {
            return CLIENT_ERR;
        }
        size_t capacity = (size_t)maximum;
        plaintext->b = buffer_pool_pop(&cli->pool, &capacity);
        load->plaintext_pooled = plaintext->b != NULL;
        if (!plaintext->b) {
            capacity = (size_t)maximum;
            plaintext->b = malloc(capacity);
        }
        if (!plaintext->b) {
            return CLIENT_ERR;
        }
        plaintext->cap = (uint32_t)capacity;
    }
    if (size > plaintext->cap - plaintext->size) {
        return CLIENT_ERR;
    }
    memcpy(plaintext->b + plaintext->size, bytes, size);
    plaintext->size += (uint32_t)size;
    return CLIENT_OK;
}

int contact_page_get(
    struct Client* cli, uint64_t page_number, ContactList* destination, ContextID* id
) {
    if (!cli || !cli->logged_in || !destination || !id) {
        return CLIENT_ERR;
    }
    ContextID context = networker_new_context(&cli->net);
    if (!valid_id(context)) {
        return CLIENT_CONN_BUSY;
    }
    RequestContext* state = &cli->net.states[context];
    state->handler_id = HANDLER_ID_CONTACT_PAGE;
    ContactPageLoad* load = calloc(1, sizeof(*load));
    state->context = load;
    if (!load) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }
    load->blob.key = cli->account.data_key;
    load->page_number = page_number;
    load->destination = destination;

    HashT label;
    contact_page_label(&label, page_number);
    *id = context;
    return blob_send_get(cli, context, &cli->keys.pub, &label);
}

int contact_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    ContactPageLoad* load = cli->net.states[id].context;
    int result = encrypted_blob_read(cli, id, &load->blob, bytes, size, contact_page_plaintext);
    if (result == CLIENT_OK) {
        return result;
    }

    if (result == CLIENT_PARSE_DONE) {
        // Check the requested page before the parser can append anything to the live list.
        uint64_t number = 0;
        if (load->plaintext.size >= CONTACT_PAGE_HEADER_SIZE) {
            for (size_t i = 4; i < 12; i++) {
                number = (number << 8) | load->plaintext.b[i];
            }
        }
        if (load->plaintext.size < CONTACT_PAGE_HEADER_SIZE || number != load->page_number ||
            parse_contact_page(
                load->destination, &number, load->plaintext.b, load->plaintext.size, &cli->keys.pub
            ) != 0) {
            result = CLIENT_ERR;
        }
    }
    networker_close_context(&cli->net, id);
    return result;
}

int contact_page_put(
    struct Client* cli, uint64_t page_number, const ContactList* contacts,
    const Contact* replacement, ContextID* id
) {
    if (!cli || !cli->logged_in || !contacts || !id) {
        return CLIENT_ERR;
    }
    size_t plaintext_size = contact_page_size(contacts, page_number, replacement);
    size_t capacity = encrypted_blob_size(plaintext_size);
    if (!capacity || capacity > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }

    // Snapshot and encrypt within one allocation; the list is never borrowed by the upload.
    size_t requested = capacity;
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
    size_t written;
    int result = CLIENT_ERR;
    if (marshal_contact_page(buffer.b, buffer.cap, &written, contacts, page_number, replacement) == 0) {
        buffer.size = (uint32_t)written;
        HashT hash, label;
        contact_page_label(&label, page_number);
        if (blob_encrypt_in_place(&buffer, &cli->account.data_key, &hash) == CLIENT_OK) {
            result = blob_put_buffer(cli, &label, &buffer, &hash, pool, id);
        }
    }
    // Successful queuing moved the allocation to the uploader; errors leave it here.
    if (buffer.b) {
        sodium_memzero(buffer.b, buffer.cap);
        if (pool) {
            buffer_pool_push(pool, buffer.b, buffer.cap);
        } else {
            free(buffer.b);
        }
    }
    return result;
}

static void contact_save_complete(struct Client* cli, ContextID id, int result, void* context) {
    ContactSave* save = context;
    if (result == CLIENT_PARSE_DONE) {
        Contact* live = contact_list_find_by_key(&cli->contacts, &save->updated.public_key);
        if (save->adding && (live || cli->contacts.size != save->contact_count)) {
            live = NULL; // Membership changed while saving; do not consume an unreserved slot.
        } else if (save->adding) {
            size_t index = 0;
            while (index < cli->contacts.size && memcmp(
                cli->contacts.contacts[index].public_key.b, save->updated.public_key.b, KEY_SIZE
            ) < 0) {
                index++;
            }
            memmove(cli->contacts.contacts + index + 1, cli->contacts.contacts + index,
                    (cli->contacts.size - index) * sizeof(Contact));
            live = &cli->contacts.contacts[index];
            *live = (Contact){0};
            cli->contacts.size++;
        }
        if (live) {
            free(live->name);
            free(live->issued_feed_permission_hashes);
            *live = save->updated;
            save->updated.name = NULL;
            save->updated.issued_feed_permission_hashes = NULL;
        } else {
            result = CLIENT_ERR;
        }
    }
    BlobPutCallback ready = save->ready;
    void* owner = save->context;
    free(save->updated.name);
    free(save->updated.issued_feed_permission_hashes);
    free(save);
    if (ready) {
        ready(cli, id, result, owner);
    }
}

int contact_save(
    struct Client* cli, const Contact* draft,
    BlobPutCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !draft || !id) {
        return CLIENT_ERR;
    }
    Contact* live = contact_list_find_by_key(&cli->contacts, &draft->public_key);
    if (live == draft ||
        memcmp(draft->received_permission.recipient.b, cli->keys.pub.b, KEY_SIZE) != 0) {
        return CLIENT_ERR;
    }
    Contact candidate = *draft;
    candidate.page_number = live ? live->page_number : cli->account.current_contact_page;
    ContactList single = {.contacts = &candidate, .size = 1};
    size_t size = contact_page_size(&single, candidate.page_number, NULL);
    if (!size || size > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }

    ContactSave* save = calloc(1, sizeof(*save));
    if (!save) {
        return CLIENT_ERR;
    }
    save->updated = candidate;
    save->adding = live == NULL;
    save->contact_count = cli->contacts.size;
    save->updated.issued_feed_permission_hashes = NULL;
    save->updated.name = malloc((size_t)candidate.name_size + 1);
    int result = CLIENT_ERR;
    if (!save->updated.name) {
        goto failed;
    }
    memcpy(save->updated.name, candidate.name, candidate.name_size);
    save->updated.name[candidate.name_size] = '\0';
    size_t hashes_size = (size_t)candidate.issued_feed_permission_count * HASH_SIZE;
    if (hashes_size) {
        save->updated.issued_feed_permission_hashes = malloc(hashes_size);
        if (!save->updated.issued_feed_permission_hashes) {
            goto failed;
        }
        memcpy(save->updated.issued_feed_permission_hashes,
               candidate.issued_feed_permission_hashes, hashes_size);
    }
    save->ready = ready;
    save->context = context;

    if (save->adding) {
        if (cli->contacts.size >= SIZE_MAX / sizeof(Contact)) {
            goto failed;
        }
        Contact* contacts = realloc(cli->contacts.contacts,
                                    (cli->contacts.size + 1) * sizeof(Contact));
        if (!contacts) {
            goto failed;
        }
        cli->contacts.contacts = contacts; // Reserve capacity now; membership changes only after STORED.
    }
    result = contact_page_put(cli, candidate.page_number, &cli->contacts, &save->updated, id);
    if (result == CLIENT_OK) {
        blob_put_on_complete(cli, *id, contact_save_complete, save);
        return result;
    }

failed:
    free(save->updated.name);
    free(save->updated.issued_feed_permission_hashes);
    free(save);
    return result;
}
