use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tempfile::tempdir;
use vaelway_core::config::CertStoreConfig;
use vaelway_core::traits::CertificateStore;
use vaelway_tls::{DevCa, FileCertificateStore, certified_key_from_pem};

fn generation(dir: &Path) -> PathBuf {
    let pointer = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .find(|entry| entry.path().extension().is_some_and(|ext| ext == "current"))
        .unwrap();
    #[cfg(unix)]
    assert_eq!(
        pointer.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    dir.join("bundles")
        .join(fs::read_to_string(pointer.path()).unwrap())
}

#[tokio::test]
async fn invalid_pair_and_uncommitted_generation_cannot_replace_active_bundle() {
    let dir = tempdir().unwrap();
    let store = FileCertificateStore::open(dir.path()).unwrap();
    let cert = DevCa::generate_self_signed(&["example.test".into()], 30).unwrap();
    store.put(cert.clone()).await.unwrap();
    let before = generation(dir.path());
    let other = DevCa::generate_self_signed(&["example.test".into()], 30).unwrap();
    let mut invalid = cert.clone();
    invalid.private_key_pem = other.private_key_pem;
    assert!(store.put(invalid).await.is_err());
    assert_eq!(generation(dir.path()), before);
    let orphan = dir.path().join("bundles/uncommitted");
    fs::create_dir(&orphan).unwrap();
    fs::write(orphan.join("cert.pem"), "incomplete").unwrap();
    let reopened = FileCertificateStore::open(dir.path()).unwrap();
    assert_eq!(
        reopened
            .get("example.test")
            .await
            .unwrap()
            .unwrap()
            .metadata
            .serial_hex,
        cert.metadata.serial_hex
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(reopened.delete("example.test").await.unwrap());
    assert_eq!(
        FileCertificateStore::open(dir.path())
            .unwrap()
            .list()
            .await
            .unwrap(),
        Vec::<vaelway_core::traits::CertMetadata>::new()
    );
}

#[tokio::test]
async fn concurrent_same_id_mutations_always_expose_matching_pairs() {
    let dir = tempdir().unwrap();
    let store = Arc::new(FileCertificateStore::open(dir.path()).unwrap());
    let first = DevCa::generate_self_signed(&["example.test".into()], 30).unwrap();
    let second = DevCa::generate_self_signed(&["example.test".into()], 30).unwrap();
    let mut tasks = Vec::new();
    for i in 0..24 {
        let store = Arc::clone(&store);
        let cert = if i % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        tasks.push(tokio::spawn(async move {
            store.put(cert).await.unwrap();
            if let Some(loaded) = store.get("example.test").await.unwrap() {
                #[allow(deprecated)]
                let provider = rustls::crypto::ring::default_provider();
                certified_key_from_pem(&loaded.cert_chain_pem, &loaded.private_key_pem, &provider)
                    .unwrap();
            }
            if i % 3 == 0 {
                store.delete("example.test").await.unwrap();
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    store.put(first).await.unwrap();
    let reopened = FileCertificateStore::open(dir.path()).unwrap();
    assert_eq!(reopened.list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn formerly_colliding_identifiers_have_distinct_pointers_and_survive_restart() {
    let dir = tempdir().unwrap();
    let store = FileCertificateStore::open(dir.path()).unwrap();
    let mut first = DevCa::generate_self_signed(&["one.test".into()], 30).unwrap();
    let mut second = DevCa::generate_self_signed(&["two.test".into()], 30).unwrap();
    first.metadata.id = "a/b".into();
    second.metadata.id = "a_b".into();
    store.put(first.clone()).await.unwrap();
    store.put(second.clone()).await.unwrap();
    let reopened = FileCertificateStore::open(dir.path()).unwrap();
    assert_eq!(
        reopened
            .get("a/b")
            .await
            .unwrap()
            .unwrap()
            .metadata
            .serial_hex,
        first.metadata.serial_hex
    );
    assert_eq!(
        reopened
            .get("a_b")
            .await
            .unwrap()
            .unwrap()
            .metadata
            .serial_hex,
        second.metadata.serial_hex
    );
    assert_eq!(
        fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "current"))
            .count(),
        2
    );
}

#[tokio::test]
async fn readonly_inspection_never_creates_keys_or_directories_and_validates_pairs() {
    let dir = tempdir().unwrap();
    let store_dir = dir.path().join("absent");
    let cfg = CertStoreConfig::File {
        dir: store_dir.clone(),
        age_encrypt: true,
        age_recipient: None,
        age_identity_file: None,
    };
    assert_eq!(
        FileCertificateStore::inspect_readonly(&cfg).unwrap(),
        Vec::<vaelway_core::traits::CertMetadata>::new()
    );
    assert!(!store_dir.exists());
    fs::create_dir(&store_dir).unwrap();
    assert!(FileCertificateStore::inspect_readonly(&cfg).is_err());
    assert!(fs::read_dir(&store_dir).unwrap().next().is_none());
    let plain = CertStoreConfig::File {
        dir: store_dir.clone(),
        age_encrypt: false,
        age_recipient: None,
        age_identity_file: None,
    };
    let store = FileCertificateStore::open(&store_dir).unwrap();
    let cert = DevCa::generate_self_signed(&["example.test".into()], 30).unwrap();
    store.put(cert).await.unwrap();
    let bundle = generation(&store_dir);
    let before = fs::read(bundle.join("key.pem")).unwrap();
    assert_eq!(
        FileCertificateStore::inspect_readonly(&plain)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(fs::read(bundle.join("key.pem")).unwrap(), before);
    let other = DevCa::generate_self_signed(&["other.test".into()], 30).unwrap();
    fs::write(bundle.join("key.pem"), other.private_key_pem.as_bytes()).unwrap();
    assert!(FileCertificateStore::inspect_readonly(&plain).is_err());
    assert!(!store_dir.join(".age-identity.txt").exists());
}
