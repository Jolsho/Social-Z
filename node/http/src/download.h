/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/fs.h"

struct BlobDownload {
    int fd = -1;
    FSBlobRead file{};
    uint64_t sent = 0;

    BlobDownload() = default;
    BlobDownload(const BlobDownload&) = delete;
    BlobDownload& operator=(const BlobDownload&) = delete;
    ~BlobDownload();
    void close_file();
};

// Write one bounded slice. False means the transfer finished or the socket failed.
bool write_blob_download(int socket, BlobDownload& download);
