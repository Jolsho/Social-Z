/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "contacts/contacts.h"

#define CONTACT_PAGE_HEADER_SIZE 16

/* Plaintext V1, kind 5: page_number:u64, count:u32, then variable-length contacts.
 * Entry: key:32, CONTACT permission:138, issued CONTACT hash:32,
 * issued FEED count:u32, hashes:count*32, name_length:u8, name:name_length bytes.
 * All integers are big-endian. Names are valid UTF-8 without embedded NULs, at most 64 bytes.
 * No name padding or encoded terminator; empty names are allowed.
 * Pages have variable byte lengths; the caller supplies the output capacity.
 * Marshal selects contacts by their in-memory page_number, regardless of array order.
 * Optional replacement substitutes the same public key or adds it if absent from this page.
 * Encoding never changes the source list.
 * These private codecs handle plaintext only, without signature verification or networking.
 */
// Encoded plaintext size for the selected page, or zero for invalid contacts/overflow.
size_t contact_page_size(
    const ContactList* list, uint64_t page_number, const Contact* replacement
);

int marshal_contact_page(
    uint8_t* out, size_t capacity, size_t* size,
    const ContactList* list, uint64_t page_number, const Contact* replacement
);

/* Append one decoded page to a zero-initialized or already sorted list.
 * Check received grants belong to the named contact and are addressed to owner.
 * Copy all borrowed bytes and assign the header page number to each decoded contact.
 * Reject duplicate public keys and sort the resulting array.
 * Failure leaves the list and page_number unchanged; return 0 on success or -1.
 * Successful appends can invalidate pointers previously borrowed from the list.
 */
int parse_contact_page(
    ContactList* list, uint64_t* page_number,
    const uint8_t* bytes, size_t size, const Key* owner
);
