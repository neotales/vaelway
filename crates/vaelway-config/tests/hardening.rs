use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;

use neotales_config::Source;
use tempfile::tempdir;
use vaelway_config::ucl::MAX_UCL_FILE_BYTES;
use vaelway_config::{
    ConfDirSource, ConfigLoadError, ConfigLoader, LoadOptions, UclError, UclSource,
};

#[test]
fn ucl_requires_bounded_regular_files_including_optional_roots() {
    let dir = tempdir().unwrap();
    let large = dir.path().join("large.ucl");
    fs::File::create(&large)
        .unwrap()
        .set_len(MAX_UCL_FILE_BYTES + 1)
        .unwrap();
    for path in [&large, std::path::Path::new("/dev/zero"), dir.path()] {
        assert!(
            UclSource::new(path).optional(true).load_detailed().is_err(),
            "{path:?}"
        );
    }
    let root = dir.path().join("root.ucl");
    fs::write(&root, ".include \"large.ucl\"").unwrap();
    assert!(UclSource::new(&root).load_detailed().is_err());
    fs::write(&root, ".include \"/dev/zero\"").unwrap();
    assert!(
        UclSource::new(&root)
            .allow_outside_root(true)
            .load_detailed()
            .is_err()
    );
    let exact = dir.path().join("exact.ucl");
    let mut content = String::from("version = 1\n#");
    content.extend(std::iter::repeat_n(
        ' ',
        usize::try_from(MAX_UCL_FILE_BYTES).unwrap() - content.len(),
    ));
    fs::write(&exact, content).unwrap();
    assert!(UclSource::new(exact).load_detailed().is_ok());
}

#[test]
#[cfg(unix)]
fn includes_are_jailed_after_canonicalization_and_opt_out_is_explicit() {
    let dir = tempdir().unwrap();
    let base = dir.path().join("base");
    fs::create_dir(&base).unwrap();
    let outside = dir.path().join("outside.ucl");
    fs::write(&outside, "version = 1").unwrap();
    symlink(&outside, base.join("alias.ucl")).unwrap();
    let root = base.join("root.ucl");
    for include in ["../outside.ucl", "alias.ucl", outside.to_str().unwrap()] {
        fs::write(&root, format!(".include \"{include}\"")).unwrap();
        assert!(UclSource::new(&root).load_detailed().is_err(), "{include}");
        assert!(
            UclSource::new(&root)
                .allow_outside_root(true)
                .load_detailed()
                .is_ok()
        );
    }
    symlink(&root, base.join("loop.ucl")).unwrap();
    fs::write(&root, ".include \"loop.ucl\"").unwrap();
    assert!(matches!(
        UclSource::new(&root).load_detailed().unwrap_err().cause(),
        UclError::IncludeCycle { .. }
    ));
}

#[test]
fn loader_keeps_structured_main_include_and_fragment_locations() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("root.ucl");
    let bad = dir.path().join("bad.ucl");
    fs::write(&bad, "version = 1\nbroken = [").unwrap();
    fs::write(&root, ".include \"bad.ucl\"").unwrap();
    for options in [
        LoadOptions::for_file(&bad),
        LoadOptions::for_file(&root),
        LoadOptions::new().with_conf_dir(dir.path()),
    ] {
        let error = ConfigLoader::load(&options.with_env_prefix(None)).unwrap_err();
        let ConfigLoadError::Diagnostic(UclError::File { path, error }) = error else {
            panic!("expected structured filename/line diagnostic");
        };
        assert_eq!(path, bad);
        assert_eq!(error.span().unwrap().line, 2);
        assert!(error.span().unwrap().column > 0);
    }
}

#[test]
fn ucl_and_confdir_watch_transitive_files_globs_and_optional_parents() {
    let dir = tempdir().unwrap();
    let fragments = dir.path().join("conf.d");
    let includes = fragments.join("includes");
    let glob = includes.join("glob");
    fs::create_dir_all(&glob).unwrap();
    let root = fragments.join("00-root.ucl");
    let child = includes.join("child.ucl");
    let leaf = includes.join("leaf.ucl");
    fs::write(&root, ".include \"includes/child.ucl\"").unwrap();
    fs::write(
        &child,
        ".include \"leaf.ucl\"\n.include \"glob/*.ucl\"\n.include(try=true) \"optional/new.ucl\"",
    )
    .unwrap();
    fs::write(&leaf, "version = 1").unwrap();
    let source = UclSource::new(&root);
    let confdir = ConfDirSource::new(&fragments);
    for paths in [source.watch_paths(), confdir.watch_paths()] {
        for expected in [&root, &child, &leaf, &glob, &includes.join("optional")] {
            assert!(paths.contains(expected), "{expected:?} absent in {paths:?}");
        }
    }
    let new = glob.join("new.ucl");
    fs::write(&new, "version = 1").unwrap();
    assert!(source.watch_paths().contains(&new));
    assert!(confdir.watch_paths().contains(&new));
    fs::write(&child, "broken = [").unwrap();
    assert!(source.watch_paths().contains(&leaf));
    assert!(confdir.watch_paths().contains(&leaf));
}
