/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "contacts/contact_page_codec.h"
#include <stdlib.h>
#include <stdbool.h>

// Fixed entry fields, including the name-length byte; hashes and name follow variably.
enum { CONTACT_FIXED_SIZE = KEY_SIZE + CONTACT_PERMISSION_SIZE + HASH_SIZE + 4 + 1 };

static uint64_t read_contact_uint(const uint8_t* bytes, size_t size) {
    uint64_t value = 0;
    for (size_t i = 0; i < size; i++) {
        value = (value << 8) | bytes[i];
    }
    return value;
}

static void write_contact_uint(uint8_t* bytes, uint64_t value, size_t size) {
    while (size > 0) {
        bytes[--size] = (uint8_t)value;
        value >>= 8;
    }
}

static int compare_contact_keys(const void* left, const void* right) {
    const Contact* a = left;
    const Contact* b = right;
    return memcmp(a->public_key.b, b->public_key.b, KEY_SIZE);
}

static int valid_contact_name(const uint8_t* bytes, size_t size) {
    if (size > CONTACT_NAME_MAX_SIZE) {
        return 0;
    }
    for (size_t i = 0; i < size;) {
        uint32_t code = bytes[i++];
        if (code == 0) {
            return 0;
        }
        if (code < 0x80) {
            continue;
        }

        size_t trailing;
        uint32_t minimum;
        if (code >= 0xc2 && code <= 0xdf) {
            trailing = 1;
            minimum = 0x80;
            code &= 0x1f;
        } else if (code >= 0xe0 && code <= 0xef) {
            trailing = 2;
            minimum = 0x800;
            code &= 0x0f;
        } else if (code >= 0xf0 && code <= 0xf4) {
            trailing = 3;
            minimum = 0x10000;
            code &= 0x07;
        } else {
            return 0;
        }
        if (trailing > size - i) {
            return 0;
        }
        while (trailing-- > 0) {
            uint8_t next = bytes[i++];
            if ((next & 0xc0) != 0x80) {
                return 0;
            }
            code = (code << 6) | (next & 0x3f);
        }
        // Reject overlong encodings, UTF-16 surrogates, and values beyond Unicode.
        if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
            return 0;
        }
    }
    return 1;
}

size_t contact_page_size(
    const ContactList* list, uint64_t page_number, const Contact* replacement
) {
    if (!list) {
        return 0;
    }

    // Select page members before writing; public-key sorting can scatter them across the array.
    size_t total = CONTACT_PAGE_HEADER_SIZE;
    uint32_t count = 0;
    bool replaced = false;
    for (size_t i = 0; i <= list->size; i++) {
        const Contact* contact;
        if (i == list->size) {
            if (!replacement || replaced) {
                break;
            }
            contact = replacement; // A new contact is encoded after the existing page members.
        } else {
            contact = &list->contacts[i];
        }
        if (contact->page_number != page_number) {
            continue;
        }
        if (replacement && memcmp(contact->public_key.b, replacement->public_key.b, KEY_SIZE) == 0) {
            contact = replacement;
            replaced = true;
        }
        if (!contact->name || !valid_contact_name((const uint8_t*)contact->name, contact->name_size) ||
            contact->received_permission.kind != PERMISSION_CONTACT ||
            memcmp(contact->public_key.b, contact->received_permission.giver.b, KEY_SIZE) != 0 ||
            (contact->issued_feed_permission_count && !contact->issued_feed_permission_hashes)) {
            return 0;
        }
        uint64_t entry_size = CONTACT_FIXED_SIZE + contact->name_size +
            (uint64_t)contact->issued_feed_permission_count * HASH_SIZE;
        if (entry_size > SIZE_MAX - total || count == UINT32_MAX) {
            return 0;
        }
        total += (size_t)entry_size;
        count++;
    }

    return total;
}

int marshal_contact_page(
    uint8_t* out, size_t capacity, size_t* size,
    const ContactList* list, uint64_t page_number, const Contact* replacement
) {
    size_t total = contact_page_size(list, page_number, replacement);
    if (!out || !size || !total || capacity < total) {
        return -1;
    }
    uint32_t count = 0;
    write_contact_uint(out, 1, 2); // Version 1, kind 5 (contact page).
    write_contact_uint(out + 2, 5, 2);
    write_contact_uint(out + 4, page_number, 8);
    uint8_t* cursor = out + CONTACT_PAGE_HEADER_SIZE;
    bool replaced = false;
    for (size_t i = 0; i <= list->size; i++) {
        const Contact* contact;
        if (i == list->size) {
            if (!replacement || replaced) {
                break;
            }
            contact = replacement; // A new contact is encoded after the existing page members.
        } else {
            contact = &list->contacts[i];
        }
        if (contact->page_number != page_number) {
            continue;
        }
        if (replacement && memcmp(contact->public_key.b, replacement->public_key.b, KEY_SIZE) == 0) {
            contact = replacement;
            replaced = true;
        }
        count++;
        memcpy(cursor, contact->public_key.b, KEY_SIZE);
        cursor += KEY_SIZE;
        cursor += marshal_perm(cursor, &contact->received_permission);
        memcpy(cursor, contact->issued_contact_permission_hash.b, HASH_SIZE);
        cursor += HASH_SIZE;
        write_contact_uint(cursor, contact->issued_feed_permission_count, 4);
        cursor += 4;
        size_t hashes_size = (size_t)contact->issued_feed_permission_count * HASH_SIZE;
        if (hashes_size) {
            memcpy(cursor, contact->issued_feed_permission_hashes, hashes_size);
            cursor += hashes_size;
        }
        *cursor++ = contact->name_size;
        memcpy(cursor, contact->name, contact->name_size);
        cursor += contact->name_size;
    }
    write_contact_uint(out + 12, count, 4);
    *size = total;
    return 0;
}

int parse_contact_page(
    ContactList* list, uint64_t* page_number,
    const uint8_t* bytes, size_t size, const Key* owner
) {
    if (!list || !page_number || !bytes || !owner ||
        size < CONTACT_PAGE_HEADER_SIZE ||
        read_contact_uint(bytes, 2) != 1 || read_contact_uint(bytes + 2, 2) != 5) {
        return -1;
    }
    size_t count = (size_t)read_contact_uint(bytes + 12, 4);
    if (count > (size - CONTACT_PAGE_HEADER_SIZE) / CONTACT_FIXED_SIZE) {
        return -1;
    }

    // Build a separate owned page; incomplete input must not change existing contacts.
    ContactList page = {0};
    if (count) {
        page.contacts = calloc(count, sizeof(Contact));
        if (!page.contacts) {
            return -1;
        }
    }
    page.size = count;
    size_t cursor = CONTACT_PAGE_HEADER_SIZE;
    for (size_t i = 0; i < count; i++) {
        Contact* contact = &page.contacts[i];
        contact->page_number = read_contact_uint(bytes + 4, 8);
        if (size - cursor < CONTACT_FIXED_SIZE) {
            goto invalid_page;
        }
        memcpy(contact->public_key.b, bytes + cursor, KEY_SIZE);
        cursor += KEY_SIZE;
        if (unmarshal_perm(bytes + cursor, CONTACT_PERMISSION_SIZE,
                           &contact->received_permission) != CONTACT_PERMISSION_SIZE ||
            contact->received_permission.kind != PERMISSION_CONTACT ||
            memcmp(contact->public_key.b, contact->received_permission.giver.b, KEY_SIZE) != 0 ||
            memcmp(owner->b, contact->received_permission.recipient.b, KEY_SIZE) != 0) {
            goto invalid_page;
        }
        cursor += CONTACT_PERMISSION_SIZE;
        memcpy(contact->issued_contact_permission_hash.b, bytes + cursor, HASH_SIZE);
        cursor += HASH_SIZE;
        contact->issued_feed_permission_count = (uint32_t)read_contact_uint(bytes + cursor, 4);
        cursor += 4;
        // Leave at least the name-length byte after the variable hash list.
        if (contact->issued_feed_permission_count > (size - cursor - 1) / HASH_SIZE) {
            goto invalid_page;
        }
        size_t hashes_size = (size_t)contact->issued_feed_permission_count * HASH_SIZE;
        if (hashes_size) {
            contact->issued_feed_permission_hashes = malloc(hashes_size);
            if (!contact->issued_feed_permission_hashes) {
                goto invalid_page;
            }
            memcpy(contact->issued_feed_permission_hashes, bytes + cursor, hashes_size);
            cursor += hashes_size;
        }
        contact->name_size = bytes[cursor++];
        if (contact->name_size > size - cursor ||
            !valid_contact_name(bytes + cursor, contact->name_size)) {
            goto invalid_page;
        }
        contact->name = malloc((size_t)contact->name_size + 1);
        if (!contact->name) {
            goto invalid_page;
        }
        memcpy(contact->name, bytes + cursor, contact->name_size);
        contact->name[contact->name_size] = '\0';
        cursor += contact->name_size;
    }
    if (cursor != size) {
        goto invalid_page;
    }

    // Detect duplicates before changing the destination or transferring ownership.
    if (count) {
        qsort(page.contacts, count, sizeof(Contact), compare_contact_keys);
    }
    for (size_t i = 0; i < count; i++) {
        if ((i && compare_contact_keys(&page.contacts[i - 1], &page.contacts[i]) == 0) ||
            contact_list_find_by_key(list, &page.contacts[i].public_key)) {
            goto invalid_page;
        }
    }
    if (count) {
        if (count > SIZE_MAX / sizeof(Contact) - list->size) {
            goto invalid_page;
        }
        size_t combined = list->size + count;
        Contact* contacts = realloc(list->contacts, combined * sizeof(Contact));
        if (!contacts) {
            goto invalid_page;
        }
        memcpy(contacts + list->size, page.contacts, count * sizeof(Contact));
        free(page.contacts); // Names and hash lists now belong to the combined list.
        list->contacts = contacts;
        list->size = combined;
        qsort(contacts, combined, sizeof(Contact), compare_contact_keys);
    }
    *page_number = read_contact_uint(bytes + 4, 8);
    return 0;

invalid_page:
    contact_list_destroy(&page);
    return -1;
}
