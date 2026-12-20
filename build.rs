// Build script: compile the Apple CloudKit and MMCS protobuf schemas with
// prost-build into $OUT_DIR; src/lib.rs includes them as cloudkit_proto and mmcs_proto.
// Set SKIP_PROTOC=1 to skip codegen.
fn main() {
    println!("cargo:rerun-if-changed=proto/apple_cloudkit.proto");
    println!("cargo:rerun-if-changed=proto/apple_mmcs.proto");
    println!("cargo:rerun-if-env-changed=SKIP_PROTOC");
    let needs_protos = std::env::var("CARGO_FEATURE_FULL").is_ok();
    if std::env::var("SKIP_PROTOC").is_ok() || !needs_protos {
        return;
    }
    prost_build::Config::new()
        .compile_protos(
            &["proto/apple_cloudkit.proto", "proto/apple_mmcs.proto"],
            &["proto/"],
        )
        .expect("Failed to compile Apple protobuf schemas");
}
