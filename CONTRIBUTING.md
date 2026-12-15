# Contributing

Contributions are welcome — bug reports, fixes, features, docs.

## License

Velstra is **AGPL-3.0-or-later** (the shared ABI libraries are MIT/Apache and
the eBPF object is GPL/MIT — see [`LICENSING.md`](LICENSING.md)).

Your contribution is licensed under the license of the component it modifies:
AGPL-3.0-or-later for the control plane and agent, MIT OR Apache-2.0 for
`velstra-common` and `velstra-proto`, GPL-2.0-or-later OR MIT for
`velstra-ebpf`. These are the same terms you received the code under. You keep
the copyright in your contribution.

## Developer Certificate of Origin

Contributions use the [Developer Certificate of Origin](DCO) (DCO 1.1)
instead of a CLA. By signing off a commit you certify that you wrote it, or
otherwise have the right to submit it under the project's license. There is
nothing else to sign.

Sign off every commit with `git commit -s`. Git adds a trailer with the name
and email of the commit author:

    Signed-off-by: Your Name <you@example.org>

The `DCO` check on your pull request fails if a commit lacks it. To fix the
last commit, run `git commit --amend -s --no-edit`; to fix every commit on
your branch, run `git rebase --signoff origin/main`. Then push with
`git push --force-with-lease`.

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

## Commits

Please write clear commit messages and keep changes focused. New public APIs and
non-obvious behaviour should come with tests and doc comments, matching the
surrounding code.
