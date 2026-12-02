# Contributing

Contributions are welcome — bug reports, fixes, features, docs.

## License

Velstra is **AGPL-3.0-or-later** (the shared ABI libraries are MIT/Apache and
the eBPF object is GPL/MIT — see [`LICENSING.md`](LICENSING.md)).

Contributions use the license of the component they modify. There is currently
no administered Contributor License Agreement (CLA) or configured CLA-enforcement
process. A pull request is not evidence of consent to additional commercial
relicensing rights. Any future CLA requires a separate, explicit process and
review of existing contributions.

## Development

```sh
make test          # whole workspace (no root)
make e2e           # end-to-end on dummy interfaces (root) — see tests/e2e/
cargo clippy --workspace --exclude velstra-ebpf
cargo fmt --all
```

The eBPF data plane cannot be unit-tested (it needs the kernel verifier at load
time); its logic is mirrored by pure, tested functions in `velstra-common`. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/TESTING.md`](docs/TESTING.md).

## Branches and releases

There are no release branches: open pull requests against `main`, and crate
releases (`vA.B.C`) are cut from `main`. Sentinel pins this repository by
commit; the commit each Sentinel release ships carries a signed
`sentinel-vX.Y.Z` tag. The full policy, including when a maintenance branch
would be cut here, is in Sentinel's [branch policy](https://github.com/Velstra/sentinel/blob/main/docs/branches.md). Release
pull requests may come from velstra[bot] ([what it does](https://github.com/Velstra/sentinel/blob/main/docs/bot.md)).
Branches under `release/` are protected and reserved for the maintainer;
name pull request branches `fix/...`, `feat/...`, `chore/...` or `prep/...`.

## Sign-off

Please write clear commit messages and keep changes focused. New public APIs and
non-obvious behaviour should come with tests and doc comments, matching the
surrounding code.
