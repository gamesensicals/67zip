mod common;

use std::process::Command;

use common::*;
use zip67_core::{open, OpenOptions};

#[test]
fn reads_iso_images() {
    if Command::new("genisoimage").arg("--version").output().is_err() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = make_tree(tmp.path());
    for (name, flags) in [("rr.iso", vec!["-R"]), ("joliet.iso", vec!["-J"]), ("plain.iso", vec![])] {
        let iso = tmp.path().join(name);
        let mut c = Command::new("genisoimage");
        c.args(&flags).arg("-quiet").arg("-o").arg(&iso).arg(tmp.path().join("data"));
        assert!(c.status().unwrap().success());
        let r = open(&iso, &OpenOptions::default()).unwrap();
        assert_eq!(r.archive_type().id(), "iso");
        let out = tmp.path().join(format!("x-{name}"));
        let rep = extract_all(&iso, &out, None);
        assert!(rep.errors.is_empty(), "{name}: {:?}", rep.errors);
        if name == "rr.iso" {
            // Rock Ridge keeps names, permissions and symlinks exactly.
            assert_same_tree(&src, &out);
        } else {
            // Without Rock Ridge, at least the file contents must survive.
            let n = std::fs::read(out.join(if name == "joliet.iso" { "hello.txt" } else { "HELLO.TXT" })).unwrap();
            assert_eq!(n, std::fs::read(src.join("hello.txt")).unwrap(), "{name}");
        }
    }
}

#[test]
fn names_with_slashes_are_kept_safely() {
    // A Rock Ridge or Joliet name that contains '/' ("../../x" put there by
    // hand) must neither escape nor vanish: it becomes one safe name, as in
    // UDF.
    if Command::new("genisoimage").arg("--version").output().is_err() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::write(data.join("QQ_QQ_iso.txt"), b"kept").unwrap();
    for (flag, old, new) in [
        ("-R", b"QQ_QQ_iso".to_vec(), b"../../iso".to_vec()),
        ("-J", "QQ_QQ_".encode_utf16().flat_map(u16::to_be_bytes).collect(), "../../".encode_utf16().flat_map(u16::to_be_bytes).collect()),
    ] {
        let iso = tmp.path().join(format!("edited{flag}.iso"));
        assert!(Command::new("genisoimage").args([flag, "-quiet", "-input-charset", "utf-8", "-o"]).arg(&iso).arg(&data).status().unwrap().success());
        let mut img = std::fs::read(&iso).unwrap();
        let at = img.windows(old.len()).position(|w| w == old.as_slice()).expect("name in the image");
        img[at..at + old.len()].copy_from_slice(&new);
        std::fs::write(&iso, &img).unwrap();

        let r = open(&iso, &OpenOptions::default()).unwrap();
        let names: Vec<&str> = r.entries().iter().map(|e| e.path.as_str()).collect();
        assert_eq!(names, [".._.._iso.txt"], "{flag}");
        assert!(r.entries().iter().all(|e| !e.unsafe_path));
        let out = tmp.path().join(format!("out{flag}"));
        let rep = extract_all(&iso, &out, None);
        assert!(rep.errors.is_empty(), "{flag}: {rep:?}");
        assert_eq!(std::fs::read(out.join(".._.._iso.txt")).unwrap(), b"kept");
    }
}
