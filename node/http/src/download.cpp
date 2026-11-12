/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "download.h"
#include <algorithm>
#include <cerrno>
#include <sys/sendfile.h>
#include <unistd.h>

static constexpr uint64_t SEND_LIMIT = 256 * 1024;

BlobDownload::~BlobDownload() {
    close_file();
}

void BlobDownload::close_file() {
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

bool write_blob_download(int socket, BlobDownload& download) {
    off_t offset = download.file.offset + download.sent;
    size_t count = std::min(download.file.size - download.sent, SEND_LIMIT);
    ssize_t n = sendfile(socket, download.fd, &offset, count);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }
    download.sent += n;
    return download.sent < download.file.size;
}
