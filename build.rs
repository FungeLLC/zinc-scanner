use std::path::PathBuf;

fn main() {
	// Compile the lightwalletd gRPC client from the bundled proto. Paths are
	// resolved relative to the crate so the repo builds anywhere (no absolute
	// paths baked in).
	let manifest_dir = PathBuf::from(
		std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"),
	);
	let proto_dir = manifest_dir.join("proto");
	let proto_path = proto_dir.join("service.proto");

	println!("cargo:rerun-if-changed={}", proto_path.display());
	println!("cargo:rerun-if-changed=build.rs");

	tonic_build::configure()
		.build_server(false)
		.compile(
			&[proto_path.to_str().expect("proto path is valid UTF-8")],
			&[proto_dir.to_str().expect("proto dir is valid UTF-8")],
		)
		.expect("Failed to compile lightwalletd proto");
}
