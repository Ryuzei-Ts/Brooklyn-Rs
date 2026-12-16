fn main() {
    napi_build::setup();
    prost_build::compile_protos(&["proto/wa.proto"], &["proto/"]).unwrap();
}
