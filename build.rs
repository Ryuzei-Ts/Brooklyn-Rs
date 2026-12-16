fn main() {
    napi_build::setup();
    println!("cargo:rerun-if-changed=proto/wa.proto");
    prost_build::compile_protos(&["proto/wa.proto"], &["proto/"])
        .expect("Failed to compile proto/wa.proto");
}
