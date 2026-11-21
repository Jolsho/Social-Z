# Linux builds

The node uses Linux epoll and eventfd.
Build it inside Linux when developing on macOS.
This image supplies the compiler and build tools; the project stays on the host.
Docker Desktop must be running.

Run these commands from the repository root.

```sh
docker build -t sz-linux-build - < Development/linux/Dockerfile

docker run --rm \
    --mount "type=bind,source=$PWD,target=/src,readonly" \
    --mount type=volume,source=sz-linux-build,target=/build \
    sz-linux-build \
    cmake -S /src -B /build/node -G Ninja \
        -DBUILD_CLIENT=OFF -DBUILD_NODE=ON \
        -DCMAKE_BUILD_TYPE=Debug -DCMAKE_INSTALL_PREFIX=/build/install

docker run --rm \
    --mount "type=bind,source=$PWD,target=/src,readonly" \
    --mount type=volume,source=sz-linux-build,target=/build \
    sz-linux-build cmake --build /build/node --parallel 4
```

CMake downloads the project's dependencies into the build volume.
The volume retains dependencies and object files between runs.
It is separate from native macOS build directories.
The build uses Docker's current platform, normally linux/arm64 on Apple Silicon.
Use a separate volume for a different architecture or toolchain.
A successful compilation does not establish that node runtime behavior is correct.

With `-DHTTP=ON`, run `/build/node/node/socialz /build/socialz.conf` inside Linux.
The image includes OpenSSL development headers for the HTTP actor.
The file configures HTTP and FS on loopback.

```ini
http_port = 8080
data_dir = /build/http-data
```

See [Serving a website](../../Docs/node/README.md#serving-a-website) for HTTPS and a static site directory.

Enroll a local account before starting the node.
`/build/node/node/socialz enroll /build/socialz.conf USERNAME ACCOUNT_PUBLIC_KEY_HEX` stores the account in FS.
Use a 64-character hex public key and stop the node with SIGINT or SIGTERM.
Optional `max_put_bytes` and `disk_quota_bytes` settings take decimal byte counts.
They default to 8 GiB per PUT and 512 MiB of total storage, respectively.
Set the disk quota high enough for stored bodies and uploads in progress.
A replacement needs space for both bodies until the new one is committed.

## Tests

Configure the node build with `-DBUILD_TESTING=ON` to enable `node.fs_actor`.
Build `sz_fs_actor_test` and run `ctest --test-dir /build/node -R node.fs_actor --output-on-failure` in the same container.
The test uses a temporary store and covers idle startup, actor message routing, and shutdown.

Add `-DHTTP=ON` to build the loopback HTTP actor and `sz_http_actor_test`.
Run `ctest --test-dir /build/node -R node.http_actor --output-on-failure` in the container.
The test starts the HTTP actor on a temporary loopback port.
The `node.http_executable` test launches `socialz` with a temporary config and checks upload and shutdown.

After configuring the node, reuse its BLAKE3 checkout for the existing common/client tests.

```sh
docker run --rm \
    --mount "type=bind,source=$PWD,target=/src,readonly" \
    --mount type=volume,source=sz-linux-build,target=/build \
    sz-linux-build \
    cmake --preset tests -B /build/tests -G Ninja \
        -DFETCHCONTENT_SOURCE_DIR_BLAKE3=/build/node/_deps/blake3/src

docker run --rm \
    --mount "type=bind,source=$PWD,target=/src,readonly" \
    --mount type=volume,source=sz-linux-build,target=/build \
    sz-linux-build cmake --build /build/tests --parallel 4

docker run --rm \
    --mount "type=bind,source=$PWD,target=/src,readonly" \
    --mount type=volume,source=sz-linux-build,target=/build \
    sz-linux-build ctest --test-dir /build/tests --output-on-failure
```
