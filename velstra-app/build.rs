use anyhow::{Context as _, anyhow};
use aya_build::Toolchain;

fn main() -> anyhow::Result<()> {
    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("MetadataCommand::exec")?;
    let ebpf_package = packages
        .into_iter()
        .find(|cargo_metadata::Package { name, .. }| name.as_str() == "velstra-ebpf")
        .ok_or_else(|| anyhow!("velstra-ebpf package not found"))?;
    let cargo_metadata::Package {
        name,
        manifest_path,
        ..
    } = ebpf_package;
    let ebpf_package = aya_build::Package {
        name: name.as_str(),
        root_dir: manifest_path
            .parent()
            .ok_or_else(|| anyhow!("no parent for {manifest_path}"))?
            .as_str(),
        ..Default::default()
    };
    // Which nightly compiles the data plane.
    //
    // Keep the default aligned with CI's `VELSTRA_EBPF_TOOLCHAIN`, the dated
    // nightly the data plane is verified with. An explicit override still
    // supports controlled compiler upgrades; `tests/check-bpf-registers.sh`
    // says whether the object it produced uses `r11`, which the kernel refuses
    // (Velstra/fabric#8).
    let pinned =
        std::env::var("VELSTRA_EBPF_TOOLCHAIN").unwrap_or_else(|_| "nightly-2026-12-14".to_owned());
    let toolchain = Toolchain::Custom(&pinned);
    println!("cargo:rerun-if-env-changed=VELSTRA_EBPF_TOOLCHAIN");
    // The kernel program also embeds shared ABI/packet logic. Track these
    // explicitly instead of declaring a binary crate as an unused dependency.
    for path in [
        "../velstra-common/src",
        "../velstra-common/Cargo.toml",
        "../Cargo.lock",
        "../Cargo.toml",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    aya_build::build_ebpf([ebpf_package], toolchain)
}
