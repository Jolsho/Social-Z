/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "contacts/contacts.h"
#include <stdlib.h>

void contact_list_destroy(ContactList* list) {
    for (size_t i = 0; i < list->size; i++) {
        free(list->contacts[i].name);
        free(list->contacts[i].issued_feed_permission_hashes);
    }
    free(list->contacts);
    *list = (ContactList){0};
}

const Contact* contact_list_find_by_key(const ContactList* list, const Key* key) {
    size_t first = 0;
    size_t end = list->size;

    while (first < end) {
        size_t middle = first + (end - first) / 2;
        const Contact* contact = &list->contacts[middle];
        int order = memcmp(contact->public_key.b, key->b, KEY_SIZE);
        if (order == 0) {
            return contact;
        }
        if (order < 0) {
            first = middle + 1;
        } else {
            end = middle;
        }
    }
    return NULL;
}

size_t contact_list_find_by_name(
    const ContactList* list, const char* query, size_t query_size, size_t start
) {
    for (size_t i = start; i < list->size; i++) {
        const Contact* contact = &list->contacts[i];
        if (query_size > contact->name_size) {
            continue;
        }
        for (size_t offset = 0; offset <= contact->name_size - query_size; offset++) {
            if (memcmp(contact->name + offset, query, query_size) == 0) {
                return i;
            }
        }
    }
    return SIZE_MAX;
}
