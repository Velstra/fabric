# Development environment

Choose the lightweight host build for controller and model work. Install the BPF toolchain when you need the host agent or want to exercise the Linux dataplane. Run commands from the repository root.

## Toolchain

The agent embeds a BPF object built with `nightly-2026-12-14` (LLVM 23) and a `bpf-linker` linked against LLVM 23. `velstra-app/build.rs` uses that nightly unless `VELSTRA_EBPF_TOOLCHAIN` names another; CI sets the same value. Use Rustup for both the host compiler and this BPF compiler:

```sh
rustup toolchain install stable --component rustfmt --component clippy
rustup toolchain install nightly-2026-12-14 --component rust-src
rustup run nightly-2026-12-14 rustc --version --verbose
```

Check the reported LLVM major before building the linker. On Debian/Ubuntu with the matching LLVM packages available:

```sh
sudo apt-get install llvm-23-dev libpolly-23-dev
export PATH="/usr/lib/llvm-23/bin:$PATH"
cargo install bpf-linker --locked --no-default-features --features llvm-23
bpf-linker --version
```

The repository’s [CI setup](https://github.com/Velstra/fabric/blob/main/.github/actions/bpf-linker/action.yml) documents its LLVM package source.

LLVM 23 passes the sixth and later arguments of a BPF-to-BPF call on the stack through `r11`, which is not a BPF register, and the kernel refuses such a program with `R11 is invalid` ([#8](https://github.com/Velstra/fabric/issues/8)). The data plane therefore keeps every call within five arguments; keep it that way when adding a non-inlined function. `tests/check-bpf-registers.sh` disassembles the built object and fails on any `r11`, without root, and CI runs it after the release build:

```sh
./tests/check-bpf-registers.sh target
```

The protobuf build uses vendored protoc unless an explicit `PROTOC` is supplied.

## Build

```sh
cargo build --release --locked
./target/release/velstra validate examples/rules.toml
```

The second command prints the parsed policy without loading any programs. For a controller-only binary, follow the [local quickstart](quickstart.md).

## Tests

```sh
cargo fmt --all -- --check
cargo test --workspace --exclude velstra --exclude velstra-ebpf --locked
```

These tests cover host logic. The release binary and a Linux host with root/XDP/TC support are required for [packet tests](TESTING.md). See [CI](https://github.com/Velstra/fabric/blob/main/.github/workflows/ci.yml) for clippy, BPF build and release gates.

`tests/appliance-verifier.sh` builds this tree with the flake of Velstra Sentinel's `main` unless `SENTINEL_REF` names another revision; test the object of a release with the flake of that release.

## Build this handbook

Use mdBook 0.4.52:

```sh
mdbook build
```

Open `book/index.html` locally. The documentation workflow builds pull requests and deploys the built book on pushes to main. GitHub Pages must use **GitHub Actions** as the publishing source.
