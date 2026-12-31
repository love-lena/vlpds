# Vendored crates

`vlsync-firehose` is the crate of that name in [vlsync](https://github.com/jazware/vlsync) at the
rev that `Cargo.toml` names, with one fix: a cursor backfill answers its client while it waits
for the bucket. `Cargo.toml` puts it in the place of the git dependency under `[patch]`.

When vlsync's rev moves:

- If the new rev has the fix (`Out::answering` in `src/firehose.rs`, or the test
  `quiet_backfill_answers_and_notices_its_client` passes on it), delete this directory, the
  `[patch]` and the `COPY vendor` in the Dockerfile.
- If not, copy the crate again, apply the fix (`git log -- vendor/vlsync-firehose`) and set the
  rev in `vlsync-firehose/Cargo.toml`. A build with two revs of `vlsync-store` doesn't compile,
  so this can't be forgotten.
