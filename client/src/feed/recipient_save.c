/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/recipient_save.h"
#include "feed/recipient_page_requests.h"
#include "crypto/encrypted_blob.h"
#include "sz_common/hash.h"
#include "sz_common/crypto.h"
#include "sz_client/limits.h"
#include <sodium.h>
#include <stdlib.h>

int feed_invitation_reply_source(
    struct Client* cli, const FeedInvitation* invitation, const Perm* permission,
    uint64_t now, HashT* source
) {
    if (!cli || !cli->logged_in || !invitation || !permission || !source) {
        return CLIENT_ERR;
    }
    const Contact* contact = contact_list_find_by_key(&cli->contacts, &permission->giver);
    if (!contact) {
        return CLIENT_DENIED;
    }

    // Alice sent with tx; Bob's permission returns with rx. Neither key survives this call.
    Key rx = {0}, tx = {0};
    FeedInvitationBody body = {0};
    HashT destination;
    int result = CLIENT_ERR;
    if (auth_session_keys(&rx, &tx, &cli->keys, &permission->giver, false) != 0) {
        goto done;
    }
    FeedInvitationResult opened = open_feed_invitation_reply(
        &destination, permission, invitation, &cli->keys.pub, &body, now, &tx, &rx
    );
    if (opened != FEED_INVITATION_OK) {
        result = opened == FEED_INVITATION_DENIED ? CLIENT_DENIED : CLIENT_ERR;
        goto done;
    }

    // Each direction has its own CONTACT permission. Both must still describe this relationship.
    HashT received_contact_hash = hash_perm(&contact->received_permission);
    if (!feed_collection_find(&cli->feeds, &body.source_feed_id) ||
        !hash_is_equal(&body.contact_hash, &contact->issued_contact_permission_hash) ||
        !hash_is_equal(&permission->contact_hash, &received_contact_hash)) {
        result = CLIENT_DENIED;
        goto done;
    }
    *source = body.source_feed_id;
    result = CLIENT_OK;

done:
    sodium_memzero(&rx, sizeof(rx));
    sodium_memzero(&tx, sizeof(tx));
    sodium_memzero(&body, sizeof(body));
    sodium_memzero(&destination, sizeof(destination));
    return result;
}

int feed_invitation_accept(
    struct Client* cli, const FeedInvitation* invitation, const Perm* permission, uint64_t now,
    BlobPutCallback ready, void* context, ContextID* id
) {
    if (!id) {
        return CLIENT_ERR;
    }
    HashT source;
    int result = feed_invitation_reply_source(cli, invitation, permission, now, &source);
    if (result != CLIENT_OK) {
        return result;
    }
    return recipient_permission_save(cli, &source, permission, ready, context, id);
}

typedef struct RecipientPermissionSave {
    RecipientPage page; // Owned draft; move into the live list only after acknowledgement.
    RecipientList* destination;
    size_t index;
    BlobPutCallback ready;
    void* context;
} RecipientPermissionSave;

static void recipient_permission_stored(struct Client* cli, ContextID id, int result, void* context) {
    RecipientPermissionSave* save = context;
    if (result == CLIENT_PARSE_DONE) {
        RecipientList* destination = save->destination;
        if (save->index < destination->size) {
            recipient_page_destroy(&destination->pages[save->index]);
        } else {
            destination->size++;
        }
        destination->pages[save->index] = save->page;
        save->page = (RecipientPage){0};
    }

    BlobPutCallback ready = save->ready;
    void* owner = save->context;
    recipient_page_destroy(&save->page);
    free(save);
    if (ready) {
        ready(cli, id, result, owner);
    }
}

int recipient_permission_save(
    struct Client* cli, const HashT* feed_id, const Perm* permission,
    BlobPutCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !feed_id || !permission || !id ||
        permission->kind != PERMISSION_FEED ||
        memcmp(permission->recipient.b, cli->keys.pub.b, KEY_SIZE) != 0 ||
        !contact_list_find_by_key(&cli->contacts, &permission->giver)) {
        return CLIENT_ERR;
    }
    Feed* feed = feed_collection_find(&cli->feeds, feed_id);
    if (!feed) {
        return CLIENT_ERR;
    }
    const FeedDirectoryEntry* entry = &cli->feeds.directory.entries[feed - cli->feeds.items];
    RecipientList* list = &feed->recipients;
    RecipientPage* current = list->size ? &list->pages[list->size - 1] : NULL;
    if ((!current && (entry->first_recipient_page || entry->current_recipient_page)) ||
        (current && (list->size - 1 != entry->current_recipient_page - entry->first_recipient_page ||
                     list->pages[0].page_number != entry->first_recipient_page ||
                     current->page_number != entry->current_recipient_page))) {
        return CLIENT_ERR;
    }

    // Deduplicate permission identities, not invitations: one invitation may authorize several replies.
    HashT hash = hash_perm(permission);
    for (size_t i = 0; i < list->size; i++) {
        const RecipientPage* page = &list->pages[i];
        for (size_t j = 0; j < page->size; j++) {
            const FeedRecipient* recipient = &page->recipients[j];
            if (memcmp(recipient->public_key.b, permission->giver.b, KEY_SIZE) != 0) {
                continue;
            }
            for (size_t k = 0; k < recipient->permission_count; k++) {
                HashT stored = hash_perm(&recipient->permissions[k]);
                if (hash_is_equal(&hash, &stored)) {
                    *id = 0;
                    return CLIENT_PARSE_DONE;
                }
            }
        }
    }

    size_t recipients = current ? current->size : 0;
    size_t permission_count = 0, target = SIZE_MAX;
    for (size_t i = 0; i < recipients; i++) {
        const FeedRecipient* recipient = &current->recipients[i];
        permission_count += recipient->permission_count;
        if (memcmp(recipient->public_key.b, permission->giver.b, KEY_SIZE) == 0) {
            target = i;
        }
    }
    size_t plaintext = current ? recipient_page_size(current) : RECIPIENT_PAGE_HEADER_SIZE;
    // A new recipient adds its key:32 and count:u32 before the first permission.
    size_t extra = FEED_PERMISSION_SIZE + (target == SIZE_MAX ? KEY_SIZE + 4 : 0);
    if (!plaintext || plaintext > SZ_PACKAGE_CIPHERTEXT_MAX - extra ||
        encrypted_blob_size(plaintext + extra) > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }

    // Copy one page into owned typed arrays. The uploader separately owns its encrypted snapshot.
    RecipientPermissionSave* save = calloc(1, sizeof(*save));
    if (!save) {
        return CLIENT_ERR;
    }
    save->page = (RecipientPage){.feed_id = *feed_id, .page_number = entry->current_recipient_page,
        .size = recipients + (target == SIZE_MAX)};
    save->page.recipients = malloc(save->page.size * sizeof(FeedRecipient));
    save->page.permission_storage = malloc((permission_count + 1) * sizeof(Perm));
    int result = CLIENT_ERR;
    if (!save->page.recipients || !save->page.permission_storage) {
        goto failed;
    }
    Perm* cursor = save->page.permission_storage;
    for (size_t i = 0; i < recipients; i++) {
        const FeedRecipient* original = &current->recipients[i];
        save->page.recipients[i] = (FeedRecipient){.public_key = original->public_key,
            .permissions = cursor, .permission_count = original->permission_count + (i == target)};
        memcpy(cursor, original->permissions, original->permission_count * sizeof(Perm));
        cursor += original->permission_count;
        if (i == target) {
            *cursor++ = *permission;
        }
    }
    if (target == SIZE_MAX) {
        save->page.recipients[recipients] = (FeedRecipient){.public_key = permission->giver,
            .permissions = cursor, .permission_count = 1};
        *cursor = *permission;
    }

    // Reserve an empty list's first slot now, so acknowledgement only moves ownership.
    if (!list->size) {
        RecipientPage* pages = realloc(list->pages, sizeof(RecipientPage));
        if (!pages) {
            goto failed;
        }
        list->pages = pages;
    }
    save->destination = list;
    save->index = list->size ? list->size - 1 : 0;
    save->ready = ready;
    save->context = context;
    result = recipient_page_put(cli, &save->page, id);
    if (result == CLIENT_OK) {
        blob_put_on_complete(cli, *id, recipient_permission_stored, save);
        return CLIENT_OK;
    }

failed:
    recipient_page_destroy(&save->page);
    free(save);
    return result;
}
