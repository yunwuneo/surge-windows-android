use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let generated_path = out_dir.join("embedded_webui_assets.rs");

    if env::var_os("CARGO_FEATURE_EMBED_WEBUI").is_none() {
        fs::write(
            &generated_path,
            "pub static EMBEDDED_ASSETS: &[EmbeddedAsset] = &[];\n",
        )
        .expect("failed to write empty embedded asset table");
        return;
    }

    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"));
    let dist_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("surge-server must live at <repo>/crates/surge-server")
        .join("dist");

    println!("cargo:rerun-if-changed={}", dist_dir.display());

    let index_html = dist_dir.join("index.html");
    if !index_html.is_file() {
        panic!(
            "embed-webui feature is enabled, but {} does not exist. Run `pnpm build` first.",
            index_html.display()
        );
    }

    let mut files = Vec::new();
    collect_files(&dist_dir, &dist_dir, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut code = String::new();
    code.push_str("pub static EMBEDDED_ASSETS: &[EmbeddedAsset] = &[\n");

    let assets_out_dir = out_dir.join("embedded_webui_blobs");
    fs::create_dir_all(&assets_out_dir).expect("failed to create embedded_webui_blobs directory");

    for (idx, (web_path, disk_path)) in files.into_iter().enumerate() {
        println!("cargo:rerun-if-changed={}", disk_path.display());
        let raw = fs::read(&disk_path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", disk_path.display()));
        let raw_len = raw.len();
        let etag = compute_etag(&raw);
        let mime = guess_mime(&web_path);

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder
            .write_all(&raw)
            .expect("failed to compress embedded web asset");
        let gzipped = encoder
            .finish()
            .expect("failed to finalize gzipped embedded web asset");

        let blob_name = format!("asset_{idx:04}.gz");
        let blob_path = assets_out_dir.join(&blob_name);
        fs::write(&blob_path, &gzipped)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", blob_path.display()));

        code.push_str(&format!(
            "    EmbeddedAsset {{\n        path: {:?},\n        mime: {:?},\n        etag: {:?},\n        gzip_bytes: include_bytes!(concat!(env!(\"OUT_DIR\"), \"/embedded_webui_blobs/{}\")),\n        raw_len: {},\n    }},\n",
            web_path, mime, etag, blob_name, raw_len
        ));
    }

    code.push_str("];\n");
    fs::write(&generated_path, code).expect("failed to write embedded_webui_assets.rs");
}

fn collect_files(root: &Path, current: &Path, out: &mut Vec<(String, PathBuf)>) {
    let entries = fs::read_dir(current)
        .unwrap_or_else(|err| panic!("failed to read directory {}: {err}", current.display()));
    for entry in entries {
        let entry = entry.expect("failed to read directory entry");
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|err| panic!("failed to stat {}: {err}", path.display()));
        if meta.file_type().is_symlink() {
            panic!("refusing to embed symlink in dist/: {}", path.display());
        }
        if meta.is_dir() {
            println!("cargo:rerun-if-changed={}", path.display());
            collect_files(root, &path, out);
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .expect("asset must reside inside dist/");
            let mut web_path = String::from("/");
            for (i, comp) in rel.components().enumerate() {
                if i > 0 {
                    web_path.push('/');
                }
                web_path.push_str(&comp.as_os_str().to_string_lossy());
            }
            out.push((web_path, path));
        }
    }
}

fn compute_etag(bytes: &[u8]) -> String {
    // Stable FNV-1a 128-bit fingerprint for static asset ETags (zero extra build deps).
    const FNV_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const FNV_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash = FNV_OFFSET;
    for &b in bytes {
        hash ^= b as u128;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("\"{hash:032x}-{}\"", bytes.len())
}

fn guess_mime(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else if lower.ends_with(".woff") {
        "font/woff"
    } else if lower.ends_with(".ttf") {
        "font/ttf"
    } else if lower.ends_with(".wasm") {
        "application/wasm"
    } else if lower.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else if lower.ends_with(".map") {
        "application/json; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}
