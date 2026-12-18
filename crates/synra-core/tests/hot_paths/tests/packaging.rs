//! Compare allocation volume across input sizes without measuring fixture creation.
use std::{fs, io::Write, time::Instant};
use synra_testkit_alloc::CounterGuard;

#[test]
#[ignore = "manual component packaging measurements"]
fn package_scaling() -> Result<(), Box<dyn std::error::Error>> {
    super::warm_the_counter();
    let root = tempfile::tempdir()?;
    let input = root.path().join("plugin.wasm");
    let output = root.path().join("guest.synra");
    let manifest = serde_json::json!({
        "id":"@bench/guest", "version":"1.0.0", "title":"Guest",
        "publisher":{"id":"@bench"}, "sdk":{"min":"0.1.0"},
        "wit":synra_plugin_host::host_world(), "capabilities":[],
        "runtime":{"headless":{"artifact":"plugin.wasm","stateful":false}}
    });
    fs::write(root.path().join("manifest.json"), manifest.to_string())?;
    // Packaging treats the component as opaque. Use reproducible, incompressible blocks.
    let mut random = 42_u32;
    let mut block = [0_u8; 65536];
    for byte in &mut block {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        *byte = random.to_le_bytes()[0];
    }
    for mib in [1, 16, 32] {
        let mut file = fs::File::create(&input)?;
        for _ in 0..mib * 16 {
            file.write_all(&block)?;
        }
        drop(file);
        let start = Instant::now();
        let (result, count) =
            CounterGuard::counted(|| synra_core::install::package_directory(root.path(), &output));
        let elapsed = start.elapsed().as_micros();
        result.expect("package the component");
        let mut zip = zip::ZipArchive::new(fs::File::open(&output)?)?;
        assert_eq!(zip.by_name("plugin.wasm")?.size(), mib * 1024 * 1024);
        println!(
            "package mib={mib} elapsed_us={elapsed} allocated_bytes={}",
            count.bytes
        );
    }
    Ok(())
}
