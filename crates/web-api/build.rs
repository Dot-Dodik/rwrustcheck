use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    if let Err(err) = run() {
        println!("cargo:warning=web-api build.rs error: {err}");
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=static");

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    let static_dir = manifest_dir.join("static");

    let mut files = Vec::new();
    if static_dir.is_dir() {
        collect_files(&static_dir, &static_dir, &mut files)?;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let out_file = out_dir.join("embedded_ui.rs");
    let mut f = fs::File::create(out_file)?;
    writeln!(
        f,
        "pub fn get_embedded_asset(path: &str) -> Option<(&'static str, &'static [u8])> {{"
    )?;
    if files.is_empty() {
        writeln!(f, "    let _ = path;")?;
        writeln!(f, "    None")?;
    } else {
        writeln!(f, "    match path {{")?;
        for (rel, abs) in files {
            println!("cargo:rerun-if-changed={}", abs.display());
            let mime = mime_for_path(&rel);
            let abs_norm = abs.to_string_lossy().replace('\\', "/");
            writeln!(
                f,
                "        {rel:?} => Some(({mime:?}, include_bytes!({abs_norm:?}))),"
            )?;
        }
        writeln!(f, "        _ => None,")?;
        writeln!(f, "    }}")?;
    }
    writeln!(f, "}}")?;
    Ok(())
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), Box<dyn std::error::Error>> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            println!("cargo:rerun-if-changed={}", path.display());
            collect_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn mime_for_path(rel: &str) -> &'static str {
    let ext = Path::new(rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    match ext {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
