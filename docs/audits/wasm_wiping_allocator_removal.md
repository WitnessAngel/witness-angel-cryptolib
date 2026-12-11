# Removing the wiping allocator of the WebAssembly module without leaking secrets

Date: 2026-12-10. Status: audit and plan, no code changed by this document.
Scope: `ports/bindings/typescript/rust/wa_flightbox_wasm/src/wiping_allocator.rs`, the global allocator that zeroes
every heap block when it is freed, and what the Rust library (`ports/reimplementations/rust/`: `wa_flightbox` and
`wa_flightbox_backend_rustcrypto`) would have to do so that the allocator can be deleted while the memory scan test
(`ports/bindings/typescript/rust/wa_flightbox_wasm/tests/memory_scan.rs`, task 5.6 of the OpenSpec change
`add-typescript-flightbox-wasm-bindings`) still finds nothing. Complements the design of that change (decision D8,
"Freed memory" and "Review of 2026-11-23").

## Summary

- **Why the allocator exists.** After a run that was fed one chunk and closed, the memory scan found 24 copies of
  random draws (symmetric keys, IVs, nonces, OAEP seeds) of the run in linear memory. A safe overwrite of the unused
  shadow stack (`stack_scrub.rs`) removed 19 of them and left 5, all in freed heap blocks. The wiping allocator
  removed those 5, and would remove any other freed-block residue the scan does not search for.
- **What can be removed, and what cannot.** The allocator is the only `unsafe` code of the bindings workspace, and
  the only thing that depends on no knowledge of the library's internals. It can be removed once the library stops
  leaving secrets in heap blocks that it frees. The stack scrub is safe code and should stay: the stack residues are
  moves of values inside code of third-party crates (`chacha20`, `aes`) that the library cannot wipe.
- **The work is in the library, in three places** (section 3): the nodes of the payload pipeline, the cipher states
  of the backend, and the buffers that grow by reallocation. It benefits every build of the library, not only the
  WebAssembly one, and the native tools get a memory scan too.
- **Cost of keeping the allocator instead.** About 25 lines of `unsafe` code, a `memset` per freed block (the whole
  size of freed buffers, such as an inline ciphertext), and a reallocation that always copies. It is a catch-all, so
  it also covers future regressions, which a library fix does not.
- **Recommendation.** Keep the allocator until the library work below is done and a scan that no longer relies on it
  passes in CI; then remove it in a separate commit, so that it can be put back with one revert.

## 1. What the allocator guarantees today

`WipingAllocator` wraps `std::alloc::System` (`dlmalloc` on `wasm32-unknown-unknown`):

- `dealloc` overwrites the `layout.size()` bytes of the block with `Zeroize` (volatile stores, not removed by the
  optimizer) before giving it back;
- `realloc` keeps the default of `GlobalAlloc` (allocate, copy, free), so the old block is wiped as well;
- on `wasm32` it is the `#[global_allocator]`; host builds keep the default allocator.

Anything freed is therefore zero, whoever freed it, whatever type it had, including bytes that no `Drop`
implementation reaches (padding, unused enum variants, moved-from slots). A secret stays in memory only while its
block is live, which is the state the design accepts for a live encryptor.

## 2. What the scan found without it

Reproduced on 2026-12-10 with the stack scrub and without the allocator: 5 residues, in the runs of
`corpus_2026_current_05` (`CHACHA20_POLY1305` payload layer) and `corpus_2026_cbor_key_ciphertexts_03`
(`AES_CBC` and `CHACHA20_POLY1305` layers):

| Residue | Where it comes from |
| --- | --- |
| payload IV of an `AES_CBC` layer, 16 bytes | freed `Vec<PipelineNode<B>>` buffer |
| `CHACHA20_POLY1305` key, or its tail, 32 bytes | freed `Vec<PipelineNode<B>>` buffer |
| `CHACHA20_POLY1305` nonce, 12 bytes | freed `Vec<PipelineNode<B>>` buffer |

The 5 residues vanish with the allocator, so they lie in freed heap blocks; the attribution to the pipeline nodes
follows the review of 2026-11-23 (design.md), which traced the same kind of residues with a tracing allocator, and
was not re-run for the 5 above:

1. A `PipelineNode` is 1,112 bytes. A `SymmetricCipherStream` is built on the stack, then moved into the vector.
   A move copies the whole size of the enum, so the bytes beyond a smaller variant are whatever the stack slot held
   before (the previous node), and they land in the heap slot.
2. The `Drop` of each node wipes the fields of the active variant only. It cannot reach the stale bytes of the
   other variants, nor the padding.
3. `ChaCha20Poly1305(Option<B::ChaCha20Poly1305>)` is `take`n at finalization, which moves the cipher state out of
   the slot and leaves its bytes in place.
4. The fixsliced AES-256 round keys of the `AES_CBC` payload key (960 bytes, 720 of them found) lie in the same
   slots. They are derived forms of the key: the scan does not search for them, yet the key can be computed from
   them. A scan that stops at raw draws under-reports this.

Residues on the shadow stack (cipher state moves, the `chaining_value` and `nonce` arrays of
`SymmetricCipherStream::start`, the last partial blocks of the input in `RustCryptoChaCha20Poly1305::encrypt`) are
covered by the stack scrub and are not part of this plan.

## 3. Library changes that make the allocator unnecessary

Each item names the code, the change, and how to check it. They are ordered by how much of the residue they
explain.

### 3.1 The payload pipeline nodes (`wa_flightbox/src/core/payload_encryption_pipeline.rs`)

Goal: no stale byte in the heap slots of `nodes`.

- **Preferred: box the stream, and wipe the box before it is freed.** Make the node hold
  `Box<SymmetricCipherStream<B>>`, allocated at the exact size of the enum and filled once, never moved afterwards.
  The stale bytes copied from the previous stack slot then land in a box that the node owns, where its `Drop` can
  reach them: implement `Drop` for `PipelineNode` to overwrite the whole box (for instance by writing a zeroed
  value through a `Zeroize`-implementing wrapper of the enum, which needs the enum to be `repr(C)` or the wrapper
  to be a byte-array view; this is where a small `unsafe` or a derive is hard to avoid, so evaluate it first). The
  vector then holds pointers only, and the 1,112-byte slots with their stale bytes disappear.
- **Cheaper partial fix: build in place.** Construct each stream directly in its vector slot
  (`Vec::push` of a value built by a `const`-like constructor, with the key bytes borrowed, not copied through a
  local), so that no earlier node leaves bytes in the slot that is copied. This removes the stale bytes from the
  stack slot but not the round keys and ChaCha20 state that the stream itself holds, so 3.2 is still needed.
- **Alternative: one fixed-size array of bytes per node,** `Zeroizing<[u8; N]>`, holding the serialized state of the
  stream, and rebuild the stream for each slice. It removes the enum slot entirely but costs a copy per slice and
  needs the backend to export its state, which RustCrypto does not do for its AES and ChaCha20 types.

Check: a unit test in `wa_flightbox` with a counting global allocator that records freed blocks and fails if a
freed block holds any byte of the symkeys of the run. The test runs on the host, with the same deterministic
generator as the scan, so it needs no WebAssembly.

### 3.2 The cipher states of the backend (`wa_flightbox_backend_rustcrypto`)

Goal: the cipher state, key schedule and nonce of a stream are wiped when the stream is dropped, wherever the
stream was moved to.

- Enable the `zeroize` feature of the `aes`, `chacha20` and `cipher` crates (`aes` and `chacha20` implement
  `ZeroizeOnDrop` for their states when the feature is on). Check `Cargo.lock` and the feature graph: a crate that
  was resolved without the feature in one of the two lockfiles of the repository breaks the "same version in both
  lockfiles" check of the bindings build script.
- Wrap each state in a type of the backend that implements `Drop` by zeroing, and take care that `take()` at
  finalization (the `Option` of `ChaCha20Poly1305`) is replaced by a `mem::replace` with a value that is
  immediately zeroed, never by a move that leaves a copy in a slot.
- Where the backend copies a key or nonce into a temporary array (`Array::from(*key)`,
  `Array::from(*nonce)` in `chacha20_poly1305_stream.rs`), build the cipher straight from the borrowed slice, or
  wrap the temporary in `Zeroizing`.

Check: the unit test of 3.1, plus the existing zeroization commits of the backend (`878db3f`, `4cd1ad5` on `dev`),
which already cover part of this.

### 3.3 Buffers grown by reallocation

Goal: no secret is ever written into a `Vec` that may be reallocated.

`Vec::push` and `extend` copy the old contents into a new block and free the old one unwiped. The library already
has the rule "buffers holding secrets are not grown in place" for its own code. The allocator also covers, for
free, the `Vec`s of crates that the library does not control: `serde`-style writers, `bigint` working buffers of
the RSA code (the crypto-bigint 0.7 limitation recorded as RS-14), and the buffers of the wasm-bindgen glue. Without
the allocator each of them must be audited:

- allocate with the final capacity (`try_zeroed_vec` already exists for the scratch blocks) for every buffer that
  can hold a key struct, a shard or a serialization of one;
- for the RSA code, the intermediate values of the exponentiation (including the table of powers of the OAEP
  encoded input) are freed unwiped by `crypto-bigint`. This cannot be fixed in the library without replacing or
  patching that dependency, or accepting the residue. It is the main reason to keep the allocator in builds that
  include `RSA_OAEP`, and the memory scan does not cover it today (its needles are the random draws, not the
  intermediate bigints).

Check: the scan, with its needles extended to the RSA seeds and to the derived forms of 2.4 (round keys, ChaCha20
states).

### 3.4 What stays outside the library

- The `getrandom` temporary arrays on the JavaScript side are not in linear memory and are not touched by this plan.
- The stack scrub (`stack_scrub.rs`) stays: it is safe, small, and the only thing that reaches the moves done by
  code in third-party crates.
- A chunk's plaintext in the scratch buffer of the bindings is already wiped (`Zeroizing`).

## 4. How to remove the allocator, once 3.1 to 3.3 are done

1. Make the scan stricter first, with the allocator still in place, so that it cannot pass by luck:
   - search the derived forms: the 60 round keys of AES-256 (or the whole 960-byte schedule), the ChaCha20 state
     words, the Shamir coefficients and the serialized key structs;
   - search the RSA OAEP seeds and the `crypto-bigint` working values if RSA is in the profiles of the scan.
2. Disable the allocator on the test build only (a cargo feature `no-wiping-allocator`, off by default), run the
   scan, and fix what it finds. The expected end state is zero findings with the allocator off.
3. Delete `wiping_allocator.rs`, the `pub mod` line, the `#![deny(unsafe_code)]` of `lib.rs` (back to
   `#![forbid(unsafe_code)]`) and the `ALLOWED_UNSAFE_FILES` entry of
   `ports/bindings/typescript/scripts/check_no_unsafe_code.py`. In the design, restore the rule "no `unsafe`" in D8 and
   in the spec scenario "No hand-written unsafe code" of `rust-flightbox-wasm`.
4. Replace the control test `the_scan_finds_deliberately_left_secrets`: its freed-block cases assert today that the
   wiping allocator leaves nothing; without it they must again assert that the search finds what a forgotten wipe
   leaves (the version of the test committed before this change, `05036d6`, did exactly that).
5. Re-record the module sizes in `ports/bindings/typescript/README.md`, which the build script checks.
6. Run `tox -e typescript_flightbox` and `tox -e rust_flightbox`.

## 5. Risks and trade-offs

- **Under-reporting.** The scan searches raw draws and eight-byte windows of them. A passing scan without the
  allocator does not prove that derived forms or bigint intermediates are clean, hence step 4.1.
- **Regression risk.** The allocator protects against any future code that forgets a wipe. A library-only fix
  relies on every contributor keeping the rule, and on the scan staying in CI. If the module is ever used with
  untrusted-memory-sharing hosts, keeping the allocator is cheaper than reasoning about each release.
- **Cost of the allocator** is small for the usual sizes. For an inline ciphertext of 100 MiB, freeing it writes
  100 MiB of zeros once, and the growth of a `Vec` copies every time instead of extending in place, so
  `inline` payloads are the case to measure if it matters.
- **What no change here protects against.** Code running in the same JavaScript realm can read all of linear
  memory while an encryptor is live; the design (D8) states it, and neither the allocator nor this plan changes it.
