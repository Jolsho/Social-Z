/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "inbox/inbox.h"
#include <assert.h>
#include <stdlib.h>

InboxPage* inbox_find_page(Inbox* inbox, uint64_t block_id) {
    for (size_t i = 0; i < inbox->size; i++) {
        if (inbox->pages[i].block.id == block_id) {
            return &inbox->pages[i];
        }
    }
    return NULL;
}

int inbox_store_page(Inbox* inbox, InboxPage* page) {
    size_t index = 0;
    while (index < inbox->size && inbox->pages[index].block.id > page->block.id) {
        index++;
    }
    if (index < inbox->size && inbox->pages[index].block.id == page->block.id) {
        inbox_page_destroy(&inbox->pages[index]);
    } else {
        if (inbox->size == inbox->cap) {
            size_t capacity = inbox->cap ? inbox->cap * 2 : 4;
            if (capacity < inbox->cap || capacity > SIZE_MAX / sizeof(*inbox->pages)) {
                return CLIENT_ERR;
            }
            InboxPage* pages = realloc(inbox->pages, capacity * sizeof(*pages));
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
    *page = (InboxPage){0};
    return CLIENT_OK;
}

void inbox_page_destroy(InboxPage* page) {
    free(page->messages);
    *page = (InboxPage){0};
}

void inbox_remove_page(Inbox* inbox, uint64_t block_id) {
    assert(!inbox->request && !inbox->reply_pass);
    InboxPage* page = inbox_find_page(inbox, block_id);
    if (!page) {
        return;
    }
    size_t index = (size_t)(page - inbox->pages);
    inbox_page_destroy(page);
    memmove(page, page + 1, (inbox->size - index - 1) * sizeof(*page));
    inbox->pages[--inbox->size] = (InboxPage){0};
}

void inbox_destroy(Inbox* inbox) {
    assert(!inbox->request && !inbox->reply_pass);
    for (size_t i = 0; i < inbox->size; i++) {
        inbox_page_destroy(&inbox->pages[i]);
    }
    free(inbox->pages);
    *inbox = (Inbox){0};
}
