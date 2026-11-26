# Running tests

Project tests use CMake and CTest.
You need CMake 3.21 or later and a C and C++ compiler.
Run the following commands from the project root.

```sh
cmake --preset tests
cmake --build --preset tests
ctest --preset tests
```

The tests preset configures a separate build under `build/tests`.
It skips application setup and builds the registered test executables.
The hash test downloads the project's pinned BLAKE3 dependency on first configuration.
The crypto test builds libsodium inside the test build directory on its first build.
Building libsodium requires Make and a shell; Windows users can use WSL.
Other application dependencies are not required.
Rebuild before running tests after changing code.
CTest runs the executables that have already been built.

## Selecting a component

```sh
ctest --preset tests -L '^common$'
ctest --preset tests -L '^client$'
```

The tests-only presets register the common and client tests.
Use a [normal Linux build](../Development/linux/README.md) with `BUILD_TESTING=ON` and `HTTP=ON` for node tests.
Use `ctest --preset tests -N` to list the registered tests after configuring.
An empty selection reports an error rather than a successful test run.
The existing ledger tests are not included in this setup.

The store eviction test prepares its own table storage to isolate eviction behavior.
Store setup and cleanup are covered separately by the client store lifecycle test.
That test also covers buffer ownership, replacement, and failed queue growth.
The common hash table storage test exercises the real allocator, alignment, and cleanup.
The hash test checks published BLAKE3 vectors, incremental updates, and independent state copies.
The crypto test covers signatures, tampering, signing-key conversion, and both exchange directions.
It does not exercise the complete P2P handshake or node key-file loading.
The blob test assembles chunks, verifies the final hash, and covers partial-read and cleanup failures.
Context tests use real networking setup and exercise allocation failures and shutdown.
The client lifecycle test uses the public constructor and destructor with real blob parsing.
It also forces each startup allocation to fail and checks cleanup.

The login test uses a host implementation of the begin/write/end hooks with real marshaling, parsing, and crypto.
It covers chunked retrieval, wrong passwords, identity binding, malformed records, and cancellation.
It overwrites borrowed replies and checks deferred buffer returns and context reuse.
It also covers pool exhaustion, synchronous replies, and password re-encryption preserving the full account header.
It checks that login recovers page metadata and keys together.
Authenticated records with invalid page ranges are rejected without installing account state.
Wrong passwords and identity mismatches preserve pre-existing output values.
The native node executable test covers enrollment and account lookup, plus inbox and voucher delivery between two Linux node processes.
The `client.node_login` test runs in the same Linux build.
It uses a test host to send real client requests to `/social` and verifies login and feed-directory loading.
The `client.node_package` test also loads a feed page and opens a package.
It verifies the payload after a download and on reopening from a temporary file cache.
The `client.node_delete` test deletes one of two labels for the same package bytes.
It verifies that a confirmed miss removes the stale feed entry and the other copy still opens.
The `client.node_publish` test prepares a plaintext package file, publishes it through the client, and reads it back from the node.

The owner-update test checks exact wire bytes and independent signature and locator preimages.
It rejects truncated or trailing data, unknown identifiers, and revision overflow.
It also checks every encoded byte for tampering and rejects a signing key from another owner.
These checks do not exercise FS admission or revision conflicts against stored records.

The account-header test checks exact wire bytes, page ranges, and copied input ownership.
It rejects malformed lengths, unsupported versions, wrong record kinds, and reversed ranges.
It checks that failed calls preserve their outputs and that full u64 indices round-trip.
Encrypted account-header retrieval is covered by the login test through the host hook.
The executable test exercises the node's username lookup and HTTP response.

The feed-page test checks fixed package metadata, exact bytes, and rebuilt entry indices.
It rejects malformed records and preserves the old page on allocation failure.
It checks borrowed and aliased input, empty pages, and a full page containing 606 entries.
It covers the full u32 blob-count range and rejects zero counts.
It checks that metadata storage is wiped before growth, replacement, and destruction.
A full-page append leaves the page unchanged.
The headless tests exercise encrypted feed uploads and node retrieval.

The client blob-crypto test checks the general in-place record helper.
It compares overlapping encryption with independent libsodium output.
It covers empty and 64 KiB records, exact capacity, wrong keys, altered data, and unexpected tags.
Multi-record tests reject reordered and replayed records.
A feed page uses the same helper and parses back into copied client-owned storage.
Existing login tests exercise account-header reuse and unchanged password-encrypted wire format.

## Memory checks

For GCC or Clang builds, use the sanitizer preset.
The compiler and platform must support AddressSanitizer and UndefinedBehaviorSanitizer.

```sh
cmake --preset tests-sanitized
cmake --build --preset tests-sanitized
ctest --preset tests-sanitized
```

This uses a separate build under `build/tests-sanitized`.
The sanitizer option applies only to test targets linked to `sz_test_options`.

## Adding a test

Keep test sources in `common/tests`, `client/tests`, or `node/tests`.
Each component registers its executables in its own `tests/CMakeLists.txt`.
The shared setup discovers those component CMake files when they exist.

Use [the queue test registration](../common/tests/CMakeLists.txt) as an example.
Register a test with `sz_add_test(component name sources...)`.
For example, `sz_add_test(common pqueue pqueue.c ../src/structs/pqueue.c)`.
The shared helper supplies include paths, C11 settings, test options, and the component label.
Add any test-specific libraries or settings after that call.
A failed test must return a nonzero exit status.
The shared options keep assertions enabled in release configurations as well.

Tests using the tests-only configuration must explicitly include their required sources and dependencies.
The normal application library targets are not created in that configuration.
Portable tests can run on different platforms.
Tests of Linux-specific services will need a Linux environment.

## Normal builds

Tests are disabled by default.
Use `BUILD_TESTING=ON` to include them in a normal application configuration.
The presets set `SZ_TESTS_ONLY=ON` to skip that application configuration.
