/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "inbox/voucher_pages.h"
#include <assert.h>
#include <stdlib.h>

VoucherPage* voucher_inbox_find_page(VoucherInbox* inbox, uint64_t block_id) {
    for (size_t i = 0; i < inbox->size; i++) {
        if (inbox->pages[i].block.id == block_id) {
            return &inbox->pages[i];
        }
    }
    return NULL;
}

int voucher_inbox_store_page(VoucherInbox* inbox, VoucherPage* page) {
    size_t index = 0;
    while (index < inbox->size && inbox->pages[index].block.id > page->block.id) {
        index++;
    }
    if (index < inbox->size && inbox->pages[index].block.id == page->block.id) {
        voucher_page_destroy(&inbox->pages[index]);
    } else {
        if (inbox->size == inbox->cap) {
            size_t capacity = inbox->cap ? inbox->cap * 2 : 4;
            if (capacity < inbox->cap || capacity > SIZE_MAX / sizeof(*inbox->pages)) {
                return CLIENT_ERR;
            }
            VoucherPage* pages = realloc(inbox->pages, capacity * sizeof(*pages));
            if (!pages) {
                return CLIENT_ERR;
            }
            inbox->pages = pages;
            inbox->cap = capacity;
        }
        memmove(inbox->pages + index + 1, inbox->pages + index,
                (inbox->size - index) * sizeof(*inbox->pages));
        inbox->size++;
    }

    inbox->pages[index] = *page;
    *page = (VoucherPage){0};
    return CLIENT_OK;
}

void voucher_page_destroy(VoucherPage* page) {
    free(page->vouchers);
    *page = (VoucherPage){0};
}

void voucher_inbox_remove_page(VoucherInbox* inbox, uint64_t block_id) {
    assert(!inbox->request);
    VoucherPage* page = voucher_inbox_find_page(inbox, block_id);
    if (!page) {
        return;
    }
    size_t index = (size_t)(page - inbox->pages);
    voucher_page_destroy(page);
    memmove(page, page + 1, (inbox->size - index - 1) * sizeof(*page));
    inbox->pages[--inbox->size] = (VoucherPage){0};
}

void voucher_inbox_destroy(VoucherInbox* inbox) {
    assert(!inbox->request);
    for (size_t i = 0; i < inbox->size; i++) {
        voucher_page_destroy(&inbox->pages[i]);
    }
    free(inbox->pages);
    *inbox = (VoucherInbox){0};
}
