/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#undef malloc
#undef calloc
#undef realloc
#include "contacts/contact_page_codec.h"
#include <assert.h>
#include <stdlib.h>
static int allocations_left = -1;

static int fail_allocation(void) {
    if (allocations_left < 0) {
        return 0;
    }
    if (allocations_left == 0) {
        return 1;
    }
    allocations_left--;
    return 0;
}

void* contact_test_malloc(size_t size) {
    return fail_allocation() ? NULL : malloc(size);
}
void* contact_test_calloc(size_t count, size_t size) {
    return fail_allocation() ? NULL : calloc(count, size);
}
void* contact_test_realloc(void* pointer, size_t size) {
    return fail_allocation() ? NULL : realloc(pointer, size);
}

static const Key owner = {{0x77}};

static Contact make_contact(uint8_t key, char* name, HashT* hashes, uint32_t count) {
    Contact contact = {
        .public_key = {{key}},
        .name = name,
        .name_size = (uint8_t)strlen(name),
        .issued_contact_permission_hash = {{0x45}},
        .issued_feed_permission_hashes = hashes,
        .issued_feed_permission_count = count,
        .received_permission = {
            .giver = {{key}}, .recipient = owner, .kind = PERMISSION_CONTACT,
            .nonce = {{0x12}}, .signature = {{0x34}},
        },
    };
    return contact;
}

static void page_round_trip(void) {
    HashT hashes[4] = {{{1}}, {{2}}, {{3}}, {{4}}};
    Contact contacts[] = {
        make_contact(3, "Bob", hashes, 4),
        make_contact(1, "Alice", NULL, 0),
    };
    contacts[0].page_number = contacts[1].page_number = 7;
    ContactList source = {.contacts = contacts, .size = 2};
    uint8_t wire[1024];
    size_t size = 0;
    assert(marshal_contact_page(wire, sizeof(wire), &size, &source, 7, NULL) == 0);
    assert(size == 16 + 207 * 2 + 3 + 5 + sizeof(hashes));
    assert(wire[1] == 1 && wire[3] == 5 && wire[11] == 7 && wire[15] == 2);
    assert(wire[16] == 3); // Public key is followed by the 138-byte CONTACT permission.
    assert(wire[16 + 32 + 65] == PERMISSION_CONTACT);
    assert(wire[16 + 32 + 138 + 32 + 3] == 4);
    assert(wire[16 + 206 + sizeof(hashes)] == 3);

    ContactList decoded = {0};
    uint64_t number = 99;
    assert(parse_contact_page(&decoded, &number, wire, size, &owner) == 0);
    assert(number == 7 && decoded.size == 2);
    assert(decoded.contacts[0].page_number == 7 && decoded.contacts[1].page_number == 7);
    memset(wire, 0, sizeof(wire)); // No decoded pointers may borrow page bytes.
    assert(decoded.contacts[0].public_key.b[0] == 1);
    assert(decoded.contacts[1].public_key.b[0] == 3);
    assert(strcmp(decoded.contacts[1].name, "Bob") == 0);
    assert(memcmp(decoded.contacts[1].issued_feed_permission_hashes, hashes, sizeof(hashes)) == 0);
    assert(decoded.contacts[1].received_permission.signature.b[0] == 0x34);

    Key missing = {{2}}, bob = {{3}};
    assert(contact_list_find_by_key(&decoded, &bob) == &decoded.contacts[1]);
    assert(contact_list_find_by_key(&decoded, &missing) == NULL);
    assert(contact_list_find_by_name(&decoded, "li", 2, 0) == 0);
    assert(contact_list_find_by_name(&decoded, "Bob", 3, 0) == 1);
    assert(contact_list_find_by_name(&decoded, "bob", 3, 0) == SIZE_MAX);
    assert(contact_list_find_by_name(&decoded, "", 0, 1) == 1);

    Contact extra = make_contact(2, "Bob", NULL, 0);
    extra.page_number = 8;
    ContactList more = {.contacts = &extra, .size = 1};
    assert(marshal_contact_page(wire, sizeof(wire), &size, &more, 8, NULL) == 0);
    assert(parse_contact_page(&decoded, &number, wire, size, &owner) == 0);
    assert(number == 8 && decoded.size == 3);
    assert(decoded.contacts[0].page_number == 7);
    assert(decoded.contacts[1].page_number == 8);
    assert(decoded.contacts[2].page_number == 7);

    // Page 7 contacts are separated by page 8 after sorting; rewrite only page 7.
    ContactList selected = {0};
    assert(marshal_contact_page(wire, sizeof(wire), &size, &decoded, 7, NULL) == 0);
    assert(parse_contact_page(&selected, &number, wire, size, &owner) == 0);
    assert(selected.size == 2 && selected.contacts[1].public_key.b[0] == 3);
    contact_list_destroy(&selected);
    assert(marshal_contact_page(wire, sizeof(wire), &size, &more, 8, NULL) == 0);
    number = 8;
    assert(contact_list_find_by_name(&decoded, "Bob", 3, 0) == 1);
    assert(contact_list_find_by_name(&decoded, "Bob", 3, 2) == 2);
    assert(contact_list_find_by_name(&decoded, "Bob", 3, 3) == SIZE_MAX);
    // The exact key is unique even though display names need not be.
    Contact* allocation = decoded.contacts;
    assert(parse_contact_page(&decoded, &number, wire, size, &owner) == -1);
    assert(decoded.contacts == allocation && decoded.size == 3 && number == 8);
    contact_list_destroy(&decoded);
    assert(decoded.contacts == NULL && decoded.size == 0);

    ContactList empty = {0};
    assert(marshal_contact_page(wire, sizeof(wire), &size, &empty, 0, NULL) == 0);
    assert(size == CONTACT_PAGE_HEADER_SIZE);
    assert(parse_contact_page(&empty, &number, wire, size, &owner) == 0);
    assert(empty.size == 0 && number == 0);
    contact_list_destroy(&empty);
}

static void malformed_pages(void) {
    HashT hashes[4] = {{{1}}, {{2}}, {{3}}, {{4}}};
    Contact contact = make_contact(3, "Bob", hashes, 4);
    contact.page_number = 7;
    ContactList source = {.contacts = &contact, .size = 1};
    uint8_t valid[1024], wire[1024];
    size_t size;
    assert(marshal_contact_page(valid, sizeof(valid), &size, &source, 7, NULL) == 0);
    assert(size == 16 + 207 + 3 + sizeof(hashes));

    ContactList decoded = {0};
    uint64_t number = 99;
    for (size_t truncated = 0; truncated < size; truncated++) {
        assert(parse_contact_page(&decoded, &number, valid, truncated, &owner) == -1);
        assert(decoded.size == 0 && decoded.contacts == NULL && number == 99);
    }
    memcpy(wire, valid, size);
    wire[size] = 0;
    assert(parse_contact_page(&decoded, &number, wire, size + 1, &owner) == -1);

    const size_t corrupt_offsets[] = {
        1, 3, 12, 16, 16 + 32, 16 + 32 + 32, 16 + 32 + 65,
        16 + 32 + 138 + 32, 16 + 206 + sizeof(hashes),
    };
    for (size_t i = 0; i < sizeof(corrupt_offsets) / sizeof(corrupt_offsets[0]); i++) {
        memcpy(wire, valid, size);
        wire[corrupt_offsets[i]] ^= 0x80;
        assert(parse_contact_page(&decoded, &number, wire, size, &owner) == -1);
        assert(decoded.contacts == NULL && number == 99);
    }
    Key wrong_owner = {{8}};
    assert(parse_contact_page(&decoded, &number, valid, size, &wrong_owner) == -1);

    // Duplicate keys in the same page must fail as well as duplicates across pages.
    contact.page_number = 0;
    Contact duplicates[] = {contact, contact};
    ContactList repeated = {.contacts = duplicates, .size = 2};
    assert(marshal_contact_page(wire, sizeof(wire), &size, &repeated, 0, NULL) == 0);
    assert(parse_contact_page(&decoded, &number, wire, size, &owner) == -1);
    assert(decoded.contacts == NULL);
}

static void display_names(void) {
    char maximum[65];
    memset(maximum, 'a', 64);
    maximum[64] = '\0';
    const char* valid[] = {"", "Zo\xc3\xab", "\xe6\x9d\x8e", "\xf0\x9f\x98\x80", maximum};
    const char* invalid[] = {
        "\x80", "\xc0\xaf", "\xc2", "\xe0\x80\x80", "\xed\xa0\x80",
        "\xf0\x80\x80\x80", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xe2" "ab",
    };
    uint8_t wire[1024];
    size_t size;
    uint64_t number;
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        Contact contact = make_contact(1, (char*)valid[i], NULL, 0);
        ContactList source = {.contacts = &contact, .size = 1}, decoded = {0};
        assert(marshal_contact_page(wire, sizeof(wire), &size, &source, 0, NULL) == 0);
        assert(size == 16 + 207 + strlen(valid[i]));
        assert(parse_contact_page(&decoded, &number, wire, size, &owner) == 0);
        assert(strcmp(decoded.contacts[0].name, valid[i]) == 0);
        contact_list_destroy(&decoded);
    }
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        Contact contact = make_contact(1, (char*)invalid[i], NULL, 0);
        ContactList source = {.contacts = &contact, .size = 1};
        size = 999;
        memset(wire, 0xa5, sizeof(wire));
        assert(marshal_contact_page(wire, sizeof(wire), &size, &source, 0, NULL) == -1);
        assert(size == 999 && wire[0] == 0xa5);

        // The parser applies the same UTF-8 rules at the storage boundary.
        contact.name = "abcde";
        contact.name_size = 5;
        assert(marshal_contact_page(wire, sizeof(wire), &size, &source, 0, NULL) == 0);
        size_t name_offset = 16 + 207;
        memcpy(wire + name_offset, invalid[i], strlen(invalid[i]));
        ContactList decoded = {0};
        assert(parse_contact_page(&decoded, &number, wire, size, &owner) == -1);
    }
    Contact contact = make_contact(1, maximum, NULL, 0);
    ContactList source = {.contacts = &contact, .size = 1};
    contact.name_size = 65;
    assert(marshal_contact_page(wire, sizeof(wire), &size, &source, 0, NULL) == -1);
    contact.name_size = 3;
    contact.name = "a\0b";
    assert(marshal_contact_page(wire, sizeof(wire), &size, &source, 0, NULL) == -1);
}

static void variable_page_size(void) {
    Contact contact = make_contact(1, "Bob", NULL, 0);
    contact.page_number = 9;
    ContactList source = {.contacts = &contact, .size = 1};
    uint8_t small[512];
    size_t size;
    assert(marshal_contact_page(small, sizeof(small), &size, &source, 9, NULL) == 0);
    assert(size == CONTACT_PAGE_HEADER_SIZE + 207 + 3);

    // Growing an existing contact keeps its page, even beyond the old 64 KiB limit.
    contact.issued_feed_permission_count = 4096;
    contact.issued_feed_permission_hashes = calloc(4096, sizeof(HashT));
    size_t capacity = size + 4096 * HASH_SIZE;
    uint8_t* wire = malloc(capacity);
    assert(wire && contact.issued_feed_permission_hashes);
    memset(wire, 0xa5, capacity);
    assert(marshal_contact_page(wire, capacity - 1, &size, &source, 9, NULL) == -1);
    assert(wire[0] == 0xa5);
    assert(marshal_contact_page(wire, capacity, &size, &source, 9, NULL) == 0);
    assert(size == capacity && size > 64 * 1024);

    ContactList decoded = {0};
    uint64_t number;
    assert(parse_contact_page(&decoded, &number, wire, size, &owner) == 0);
    assert(number == 9 && decoded.contacts[0].page_number == 9);
    assert(decoded.contacts[0].issued_feed_permission_count == 4096);
    contact_list_destroy(&decoded);
    free(contact.issued_feed_permission_hashes);
    free(wire);
}

static void allocation_failures(void) {
    HashT hash = {{1}};
    Contact contact = make_contact(3, "Bob", &hash, 1);
    contact.page_number = 1;
    ContactList source = {.contacts = &contact, .size = 1};
    uint8_t wire[1024];
    size_t size;
    assert(marshal_contact_page(wire, sizeof(wire), &size, &source, 1, NULL) == 0);

    for (int failure = 0; failure < 4; failure++) {
        ContactList decoded = {0};
        uint64_t number = 99;
        allocations_left = failure;
        assert(parse_contact_page(&decoded, &number, wire, size, &owner) == -1);
        allocations_left = -1;
        assert(decoded.contacts == NULL && decoded.size == 0 && number == 99);
        contact_list_destroy(&decoded);
    }

    ContactList decoded = {0};
    uint64_t number;
    assert(parse_contact_page(&decoded, &number, wire, size, &owner) == 0);
    Contact* original = decoded.contacts;
    contact.public_key.b[0] = contact.received_permission.giver.b[0] = 4;
    contact.page_number = 2;
    assert(marshal_contact_page(wire, sizeof(wire), &size, &source, 2, NULL) == 0);
    allocations_left = 3; // Fail the combined array growth, retaining the first page.
    assert(parse_contact_page(&decoded, &number, wire, size, &owner) == -1);
    allocations_left = -1;
    assert(decoded.contacts == original && decoded.size == 1 && number == 1);
    assert(strcmp(decoded.contacts[0].name, "Bob") == 0);
    contact_list_destroy(&decoded);
}

int main(void) {
    page_round_trip();
    malformed_pages();
    display_names();
    variable_page_size();
    allocation_failures();
    return 0;
}
