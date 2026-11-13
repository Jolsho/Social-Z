/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "contacts/contact_remove.h"
#include "contacts/contact_page_requests.h"
#include "feed/recipient_page_requests.h"
#include "permissions/permission_requests.h"
#include <stdlib.h>

static void contact_remove_completed(struct Client* cli, ContextID id, int result, void* context);

static void contact_remove_finish(struct Client* cli, ContactRemoval* removal, int result) {
    recipient_list_destroy(&removal->recipients);
    removal->request = 0;
    removal->phase = CONTACT_REMOVE_IDLE;
    if (removal->ready) {
        removal->ready(cli, removal, result, removal->context);
    }
}

static bool recipient_page_remove_peer(RecipientPage* page, const Key* peer) {
    size_t count = 0;
    Perm* permissions = page->permission_storage;
    for (size_t i = 0; i < page->size; i++) {
        FeedRecipient* recipient = &page->recipients[i];
        if (memcmp(recipient->public_key.b, peer->b, KEY_SIZE) == 0) {
            continue;
        }

        // Compact toward the start of the existing allocations; future source entries stay untouched.
        memmove(permissions, recipient->permissions, recipient->permission_count * sizeof(Perm));
        page->recipients[count] = *recipient;
        page->recipients[count].permissions = permissions;
        permissions += recipient->permission_count;
        count++;
    }
    bool changed = count != page->size;
    page->size = count;
    if (!count) {
        free(page->recipients);
        free(page->permission_storage);
        page->recipients = NULL;
        page->permission_storage = NULL;
    }
    return changed;
}

static int contact_remove_advance(struct Client* cli, ContactRemoval* removal) {
    Contact* contact = contact_list_find_by_key(&cli->contacts, &removal->public_key);
    for (;;) {
        if (removal->phase == CONTACT_REMOVE_ROOT) {
            return permissions_update(cli, REQUEST_REVOKE_PERMISSIONS,
                &contact->issued_contact_permission_hash, 1,
                contact_remove_completed, removal, &removal->request);
        }

        if (removal->phase == CONTACT_REMOVE_PERMISSIONS) {
            uint32_t remaining = contact->issued_feed_permission_count - removal->revoked_count;
            if (remaining) {
                uint32_t capacity = (cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size -
                    HASH_BATCH_REQUEST_BASE_SIZE) / HASH_SIZE;
                if (capacity > PERMISSION_BATCH_MAX_COUNT) {
                    capacity = PERMISSION_BATCH_MAX_COUNT;
                }
                removal->batch_count = remaining < capacity ? remaining : capacity;
                return permissions_update(cli, REQUEST_REVOKE_PERMISSIONS,
                    contact->issued_feed_permission_hashes + removal->revoked_count, removal->batch_count,
                    contact_remove_completed, removal, &removal->request);
            }
            removal->phase = CONTACT_REMOVE_LOAD;
        }

        if (removal->phase == CONTACT_REMOVE_LOAD) {
            if (removal->feed_index < cli->feeds.directory.size) {
                // Use the acknowledged remote pages, including changes made by an earlier failed attempt.
                return recipient_list_get(cli, &cli->feeds.directory.entries[removal->feed_index],
                    &removal->recipients, contact_remove_completed, removal, &removal->request);
            }
            removal->phase = CONTACT_REMOVE_SAVE_CONTACT;
        }

        if (removal->phase == CONTACT_REMOVE_SCAN) {
            while (removal->page_index < removal->recipients.size) {
                RecipientPage* page = &removal->recipients.pages[removal->page_index];
                if (recipient_page_remove_peer(page, &removal->public_key)) {
                    int result = recipient_page_put(cli, page, &removal->request);
                    if (result == CLIENT_OK) {
                        removal->phase = CONTACT_REMOVE_SAVE_RECIPIENT;
                        blob_put_on_complete(cli, removal->request, contact_remove_completed, removal);
                    }
                    return result;
                }
                removal->page_index++;
            }

            // No fallible work remains for this feed; move the cleaned range into live state.
            RecipientList* live = &cli->feeds.items[removal->feed_index].recipients;
            recipient_list_destroy(live);
            *live = removal->recipients;
            removal->recipients = (RecipientList){0};
            removal->feed_index++;
            removal->phase = CONTACT_REMOVE_LOAD;
            continue;
        }

        // SAVE_CONTACT is the remaining phase: every feed range has been cleaned and acknowledged.
        // Snapshot this page; names and hash arrays are borrowed only until PUT copies them.
        ContactList page = {0};
        for (size_t i = 0; i < cli->contacts.size; i++) {
            Contact* entry = &cli->contacts.contacts[i];
            if (entry->page_number == contact->page_number && entry != contact) {
                page.size++;
            }
        }
        page.contacts = page.size ? malloc(page.size * sizeof(Contact)) : NULL;
        if (page.size && !page.contacts) {
            return CLIENT_ERR;
        }
        size_t index = 0;
        for (size_t i = 0; i < cli->contacts.size; i++) {
            Contact* entry = &cli->contacts.contacts[i];
            if (entry->page_number == contact->page_number && entry != contact) {
                page.contacts[index++] = *entry;
            }
        }
        int result = contact_page_put(cli, contact->page_number, &page, NULL, &removal->request);
        free(page.contacts);
        if (result == CLIENT_OK) {
            blob_put_on_complete(cli, removal->request, contact_remove_completed, removal);
        }
        return result;
    }
}

static void contact_remove_completed(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    ContactRemoval* removal = context;
    removal->request = 0;
    if (result != CLIENT_PARSE_DONE) {
        contact_remove_finish(cli, removal, result);
        return;
    }

    switch (removal->phase) {
        case CONTACT_REMOVE_ROOT:
            removal->phase = CONTACT_REMOVE_PERMISSIONS;
            break;
        case CONTACT_REMOVE_PERMISSIONS:
            removal->revoked_count += removal->batch_count;
            break;
        case CONTACT_REMOVE_LOAD:
            removal->page_index = 0;
            removal->phase = CONTACT_REMOVE_SCAN;
            break;
        case CONTACT_REMOVE_SAVE_RECIPIENT:
            removal->page_index++;
            removal->phase = CONTACT_REMOVE_SCAN;
            break;
        case CONTACT_REMOVE_SAVE_CONTACT: {
            ContactList* contacts = &cli->contacts;
            Contact* contact = contact_list_find_by_key(contacts, &removal->public_key);
            size_t index = (size_t)(contact - contacts->contacts);
            free(contact->name);
            free(contact->issued_feed_permission_hashes);
            memmove(contact, contact + 1, (contacts->size - index - 1) * sizeof(Contact));
            contacts->size--;
            contacts->contacts[contacts->size] = (Contact){0};
            contact_remove_finish(cli, removal, CLIENT_PARSE_DONE);
            return;
        }
        default:
            contact_remove_finish(cli, removal, CLIENT_ERR);
            return;
    }

    result = contact_remove_advance(cli, removal);
    if (result != CLIENT_OK) {
        contact_remove_finish(cli, removal, result);
    }
}

int contact_remove(
    struct Client* cli, ContactRemoval* removal, const Key* public_key,
    ContactRemoveCallback ready, void* context
) {
    if (!cli || !cli->logged_in || !removal || !public_key) {
        return CLIENT_ERR;
    }
    if (removal->request) {
        return CLIENT_CONN_BUSY;
    }
    if (!contact_list_find_by_key(&cli->contacts, public_key)) {
        return CLIENT_NOT_FOUND;
    }

    Key peer = *public_key;
    *removal = (ContactRemoval){
        .public_key = peer, .phase = CONTACT_REMOVE_ROOT, .ready = ready, .context = context,
    };
    int result = contact_remove_advance(cli, removal);
    if (result != CLIENT_OK) {
        removal->phase = CONTACT_REMOVE_IDLE;
    }
    return result;
}
