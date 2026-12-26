use std::time::Duration;

use hypercore::crypto::KeyPair;
use hypercore::encryption::EncryptionOptions;
use hypercore::replicator::PROTOCOL;
use hypercore::storage::Store;
use hypercore::{Core, CoreError, CoreEvent, CoreOptions, FindingPeers, GetOptions};
use protomux::{Mux, StreamInfo, memory};
use tokio::time::timeout;

const T: Duration = Duration::from_secs(10);

fn writer(store: &Store, seed: u8) -> Core {
    Core::open(
        store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[seed; 32])),
            ..Default::default()
        },
    )
    .unwrap()
}

fn reader(store: &Store, key: &[u8; 32]) -> Core {
    Core::open(
        store,
        CoreOptions {
            key: Some(*key),
            ..Default::default()
        },
    )
    .unwrap()
}

/// Two muxes over an in-memory link that look like one secret-stream session.
fn link() -> (Mux, Mux) {
    link_as(None)
}

/// The same link, with each side naming its remote as a transport would.
fn link_as(remote: Option<[u8; 32]>) -> (Mux, Mux) {
    let ((ar, aw), (br, bw)) = memory::duplex(64);
    let hh = Some([7u8; 64]);
    (
        Mux::new(
            ar,
            aw,
            StreamInfo {
                is_initiator: true,
                handshake_hash: hh,
                remote_public_key: remote,
            },
        ),
        Mux::new(
            br,
            bw,
            StreamInfo {
                is_initiator: false,
                handshake_hash: hh,
                remote_public_key: remote,
            },
        ),
    )
}

fn now() -> GetOptions {
    GetOptions {
        wait: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn append_get_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let key = {
        let store = Store::open(dir.path()).unwrap();
        let core = writer(&store, 1);
        assert!(core.writable());
        let head = core
            .append(&[b"a".as_slice(), b"bc", b"def"])
            .await
            .unwrap();
        assert_eq!((head.length, head.byte_length), (3, 6));
        core.append(&[b"ghij"]).await.unwrap();
        assert_eq!(core.byte_range(3).unwrap(), (6, 4));
        assert_eq!(core.seek(5, false).await.unwrap(), Some((2, 2)));
        *core.key()
    };
    let store = Store::open(dir.path()).unwrap();
    let core = reader(&store, &key);
    assert!(
        core.writable(),
        "the key pair is stored with the core, as in JS"
    );
    assert_eq!(core.length(), 4);
    assert_eq!(&core.get(1, now()).await.unwrap().unwrap()[..], b"bc");
    assert_eq!(core.contiguous_length(), 4);
    let w = writer(&store, 1);
    w.append(&[b"k"]).await.unwrap();
    assert_eq!(
        w.length(),
        5,
        "same key pair reopens the stored core writable"
    );
}

fn pair_is_stored(store: &Store, core: &Core) -> bool {
    let auth = store.get_auth(core.discovery_key()).unwrap().unwrap();
    auth.key_pair.is_some()
}

#[tokio::test]
async fn a_pair_passed_to_a_stored_core_is_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let kp = KeyPair::from_seed(&[31; 32]);
    let manifest = hypercore::verifier::default_signer_manifest(kp.public_key);
    let key = {
        let store = Store::open(dir.path()).unwrap();
        let core = Core::open(
            &store,
            CoreOptions {
                manifest: Some(manifest),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!core.writable());
        core.close();

        let core = writer(&store, 31);
        assert!(core.writable());
        core.append(&[b"a".as_slice(), b"b", b"c"]).await.unwrap();
        core.set_user_data("k", Some(b"v")).await.unwrap();
        core.set_group([5; 32]).await.unwrap();
        core.truncate(2, None).await.unwrap();
        assert!(!pair_is_stored(&store, &core));
        core.close();
        *core.key()
    };
    let store = Store::open(dir.path()).unwrap();
    let core = reader(&store, &key);
    assert!(!core.writable());
    assert!(matches!(
        core.append(&[b"d"]).await,
        Err(CoreError::NotWritable)
    ));
    assert_eq!(core.length(), 2);
    assert_eq!(&core.get(1, now()).await.unwrap().unwrap()[..], b"b");
}

#[tokio::test]
async fn an_inconsistent_key_pair_is_rejected_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let signer = KeyPair::from_seed(&[40; 32]);
    let other = KeyPair::from_seed(&[41; 32]);
    let key = hypercore::crypto::manifest_hash(&hypercore::verifier::default_signer_manifest(
        signer.public_key,
    ));
    let discovery_key = hypercore::crypto::discovery_key(&key);

    // The declared public key and the seed disagree.
    let wrong_public = KeyPair {
        public_key: signer.public_key,
        secret_key: other.secret_key,
    };
    assert!(
        matches!(
            Core::open(
                &store,
                CoreOptions {
                    key_pair: Some(wrong_public),
                    ..Default::default()
                },
            ),
            Err(CoreError::BadArgument(_))
        ),
        "a pair whose public field disagrees with its seed is rejected"
    );

    // The secret key's public suffix and the seed disagree.
    let mut secret = signer.secret_key;
    secret[32..].copy_from_slice(&other.public_key);
    let wrong_suffix = KeyPair {
        public_key: signer.public_key,
        secret_key: secret,
    };
    assert!(
        matches!(
            Core::open(
                &store,
                CoreOptions {
                    key_pair: Some(wrong_suffix),
                    ..Default::default()
                },
            ),
            Err(CoreError::BadArgument(_))
        ),
        "a pair whose secret suffix disagrees with its seed is rejected"
    );

    // The public field and the secret suffix agree with each other, but the seed does not derive
    // the public key. Only a check against the seed's derivation catches this pair.
    let mut secret = other.secret_key;
    secret[..32].copy_from_slice(&signer.secret_key[..32]);
    let wrong_seed = KeyPair {
        public_key: other.public_key,
        secret_key: secret,
    };
    assert!(
        matches!(
            Core::open(
                &store,
                CoreOptions {
                    key_pair: Some(wrong_seed),
                    ..Default::default()
                },
            ),
            Err(CoreError::BadArgument(_))
        ),
        "a pair whose seed does not derive its public key is rejected"
    );

    // Neither rejected open wrote a core: the store is unchanged.
    assert!(
        store.resume_core(&discovery_key).unwrap().is_none(),
        "a rejected open leaves the store untouched"
    );
}

#[tokio::test]
async fn a_closed_core_is_not_writable_and_cannot_truncate() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = writer(&store, 50);
    let head = core.append(&[b"a".as_slice(), b"b"]).await.unwrap();
    assert_eq!(head.length, 2);
    let key = *core.key();
    core.close();

    assert!(!core.writable(), "a closed core is not writable");
    assert!(
        matches!(core.truncate(1, None).await, Err(CoreError::Closed)),
        "truncation on a closed core fails"
    );
    assert_eq!(core.length(), 2, "the failed truncation moved no length");

    let again = reader(&store, &key);
    assert_eq!(again.length(), 2, "the stored length did not move");
}

#[tokio::test]
async fn a_passed_pair_overrides_the_stored_signer_only_while_open() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let signer = KeyPair::from_seed(&[60; 32]);
    let other = KeyPair::from_seed(&[61; 32]);
    let core = writer(&store, 60);
    let head = core.append(&[b"a".as_slice(), b"b"]).await.unwrap();
    let key = *core.key();
    core.close();

    // A distinct, unauthorized pair passed to a stored core cannot sign: it
    // must not fall back to the stored signer.
    let override_core = Core::open(
        &store,
        CoreOptions {
            key: Some(key),
            key_pair: Some(other),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        matches!(
            override_core.append(&[b"c"]).await,
            Err(CoreError::NotWritable)
        ),
        "the passed pair must not fall back to the stored signer"
    );
    assert!(
        matches!(
            override_core.truncate(1, None).await,
            Err(CoreError::NotWritable)
        ),
        "the passed pair must not fall back to the stored signer"
    );
    assert_eq!(
        override_core.length(),
        2,
        "the refused writes moved nothing"
    );
    let auth = store
        .get_auth(override_core.discovery_key())
        .unwrap()
        .unwrap();
    assert!(
        auth.key_pair
            .as_ref()
            .is_some_and(|pair| pair.public_key == signer.public_key),
        "the passed pair was not saved over the stored signer"
    );
    override_core.close();

    // Reopening without the override keeps the original signer.
    let reopened = reader(&store, &key);
    assert!(
        reopened.writable(),
        "the stored signer survives the override"
    );
    assert_eq!(reopened.length(), 2);
    let appended = reopened
        .append(&[b"c"])
        .await
        .expect("the stored signer signs again");
    assert_eq!(appended.length, head.length + 1);
    assert_eq!(&reopened.get(2, now()).await.unwrap().unwrap()[..], b"c");
}

fn secret_is_shown(shown: &str, secret: &[u8; 64]) -> bool {
    // Both the whole secret and the signing seed alone, in Debug and in hex: printing only the
    // seed is a disclosure too.
    let lower = shown.to_lowercase();
    let parts: [&[u8]; 2] = [secret, &secret[..32]];
    parts.iter().any(|part| {
        let debug = format!("{part:?}");
        let hex: String = part.iter().map(|b| format!("{b:02x}")).collect();
        shown.contains(&debug) || lower.contains(&hex)
    })
}

#[test]
fn key_pair_debug_never_prints_the_secret() {
    let pair = KeyPair::from_seed(&[0x2b; 32]);
    let shown = format!("{pair:?}");
    assert!(
        !secret_is_shown(&shown, &pair.secret_key),
        "KeyPair Debug printed the secret key"
    );
}

#[tokio::test]
async fn a_rejected_pair_is_never_printed_by_any_error_path() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let signer = KeyPair::from_seed(&[0x70; 32]);
    let other = KeyPair::from_seed(&[0x71; 32]);
    let bad = KeyPair {
        public_key: signer.public_key,
        secret_key: other.secret_key,
    };
    let err = match Core::open(
        &store,
        CoreOptions {
            key_pair: Some(bad.clone()),
            ..Default::default()
        },
    ) {
        Err(err) => err,
        Ok(_) => panic!("an inconsistent key pair must be rejected"),
    };
    let shown = format!("{err:?}");
    assert!(
        !secret_is_shown(&shown, &bad.secret_key),
        "the error printed the secret key"
    );
    let displayed = format!("{err}");
    assert!(
        !secret_is_shown(&displayed, &bad.secret_key),
        "the error's Display printed the secret key"
    );
}

#[tokio::test]
async fn learning_a_manifest_does_not_save_the_passed_pair() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (sa, sb) = (
        Store::open(da.path()).unwrap(),
        Store::open(db.path()).unwrap(),
    );
    let a = writer(&sa, 32);
    a.append(&[b"x".as_slice()]).await.unwrap();
    // Stored by key alone: no manifest and no pair yet.
    reader(&sb, a.key()).close();
    let b = writer(&sb, 32);
    assert_eq!(b.manifest(), None);
    let session = b.session(true);
    let (ma, mb) = link();
    a.replicate(&ma);
    b.replicate(&mb);
    timeout(T, b.get(0, GetOptions::default()))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(b.writable(), "the manifest arrived and the pair signs");
    let auth = sb.get_auth(b.discovery_key()).unwrap().unwrap();
    assert!(auth.manifest.is_some(), "the auth row was written again");
    assert!(auth.key_pair.is_none());
    drop(session);
    b.close();
    let again = reader(&sb, a.key());
    assert!(!again.writable());
    assert_eq!(&again.get(0, now()).await.unwrap().unwrap()[..], b"x");
}

#[tokio::test]
async fn encrypted_blocks_are_stored_ciphertext() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let opts = CoreOptions {
        key_pair: Some(KeyPair::from_seed(&[2; 32])),
        encryption_key: Some([9; 32]),
        encryption: EncryptionOptions::default(),
        ..Default::default()
    };
    let core = Core::open(&store, opts.clone()).unwrap();
    core.append(&[b"secret block".as_slice()]).await.unwrap();
    assert_eq!(core.padding(), 8);
    let raw = core.get_raw_local(0).unwrap().unwrap();
    assert_eq!(raw.len(), 8 + 12);
    assert!(!raw.windows(6).any(|w| w == b"secret"));
    assert_eq!(
        &core.get(0, now()).await.unwrap().unwrap()[..],
        b"secret block"
    );
    assert_eq!(
        core.byte_range(0).unwrap(),
        (0, 12),
        "byte ranges exclude padding"
    );
    drop(core);
    let again = Core::open(&store, opts).unwrap();
    assert_eq!(
        &again.get(0, now()).await.unwrap().unwrap()[..],
        b"secret block"
    );
}

#[tokio::test]
async fn truncate_clear_purge() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = writer(&store, 3);
    let blocks: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i; 100]).collect();
    core.append(&blocks).await.unwrap();

    core.truncate(6, None).await.unwrap();
    assert_eq!((core.length(), core.fork()), (6, 1));
    assert!(core.get(7, now()).await.unwrap().is_none());
    core.append(&[b"new".as_slice()]).await.unwrap();
    assert_eq!(&core.get(6, now()).await.unwrap().unwrap()[..], b"new");
    assert!(matches!(
        core.truncate(9, None).await,
        Err(CoreError::BadArgument(_))
    ));

    core.clear(1, 3).await.unwrap();
    assert!(!core.has(1) && !core.has(2) && core.has(3));
    assert_eq!(core.contiguous_length(), 1);
    assert!(core.get(2, now()).await.unwrap().is_none());
    assert_eq!(core.length(), 7, "clear keeps the log length");

    assert_eq!(store.cores().unwrap().len(), 1);
    core.purge().await.unwrap();
    assert!(store.cores().unwrap().is_empty());
}

#[tokio::test]
async fn sparse_download_and_reorg_between_rust_peers() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (sa, sb) = (
        Store::open(da.path()).unwrap(),
        Store::open(db.path()).unwrap(),
    );
    let a = writer(&sa, 4);
    let blocks: Vec<Vec<u8>> = (0..40u8).map(|i| vec![i; 3000]).collect();
    a.append(&blocks).await.unwrap();
    let b = reader(&sb, a.key());
    let _session = b.session(true);
    let (ma, mb) = link();
    a.replicate(&ma);
    b.replicate(&mb);

    assert!(timeout(T, b.update(None)).await.unwrap().unwrap());
    assert_eq!(b.length(), 40);
    let got = timeout(T, b.get(25, GetOptions::default()))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got, blocks[25]);
    assert!(
        b.has(25) && !b.has(24),
        "only the requested block was fetched"
    );

    // The writer rewrites history after block 30; the reader follows the fork.
    a.truncate(30, None).await.unwrap();
    a.append(&[b"fork".as_slice()]).await.unwrap();
    let mut head = b.subscribe();
    timeout(T, head.wait_for(|h| h.fork == 1 && h.length == 31))
        .await
        .unwrap()
        .unwrap();
    let fork_block = timeout(T, b.get(30, GetOptions::default()))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&fork_block[..], b"fork");
    assert!(b.has(25), "blocks before the fork point survive the reorg");
}

#[tokio::test]
async fn inactive_sessions_let_the_channel_go_idle() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (sa, sb) = (
        Store::open(da.path()).unwrap(),
        Store::open(db.path()).unwrap(),
    );
    let a = writer(&sa, 5);
    a.append(&[b"x".as_slice()]).await.unwrap();
    let b = reader(&sb, a.key());
    let passive = b.session(false);
    assert!(!passive.is_active());
    let (ma, mb) = link();
    a.replicate(&ma);
    b.replicate(&mb);
    let dk = *a.discovery_key();
    // Nobody downloads: after the sync exchange the peers close the channel.
    let opened = |m: &Mux| m.is_opened(PROTOCOL, Some(&dk));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!opened(&ma) && !opened(&mb), "the idle channel was closed");
    assert_eq!(b.length(), 0);

    // An active session reopens replication and downloads.
    let _active = b.session(true);
    assert!(timeout(T, b.update(None)).await.unwrap().unwrap());
    assert_eq!(b.length(), 1);
}

#[tokio::test]
async fn a_downloaded_manifest_survives_reopening() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (sa, sb) = (
        Store::open(da.path()).unwrap(),
        Store::open(db.path()).unwrap(),
    );
    let kp = KeyPair::from_seed(&[9; 32]);
    let manifest = hypercore::verifier::default_signer_manifest(kp.public_key);
    let a = Core::open(
        &sa,
        CoreOptions {
            key_pair: Some(kp),
            manifest: Some(manifest.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    a.append(&[b"x".as_slice()]).await.unwrap();
    let b = reader(&sb, a.key());
    let session = b.session(true);
    let (ma, mb) = link();
    a.replicate(&ma);
    b.replicate(&mb);
    let got = timeout(T, b.get(0, GetOptions::default()))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&got[..], b"x");
    assert_eq!(
        b.manifest(),
        Some(manifest.clone()),
        "the proof carried the manifest"
    );
    drop(session);
    b.close();
    let reopened =
        Core::open_by_discovery_key(&sb, b.discovery_key(), CoreOptions::default()).unwrap();
    assert_eq!(
        reopened.manifest(),
        Some(manifest),
        "the learned manifest is stored, not just remembered"
    );
}

#[tokio::test]
async fn seek_past_the_local_length_waits_for_a_peer() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (sa, sb) = (
        Store::open(da.path()).unwrap(),
        Store::open(db.path()).unwrap(),
    );
    let a = writer(&sa, 11);
    let blocks: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 1000]).collect();
    a.append(&blocks).await.unwrap();
    let b = reader(&sb, a.key());
    let _session = b.session(true);
    let (ma, mb) = link();
    a.replicate(&ma);
    b.replicate(&mb);

    // Nothing is local yet: an empty core asked for a middle offset still resolves, as a peer's
    // seek reply carries the position. Without the wait this is `None` and playback 404s.
    assert_eq!(b.length(), 0);
    let (index, offset) = timeout(T, b.seek(2500, true))
        .await
        .expect("seek waits for the peer")
        .unwrap()
        .expect("the peer's position");
    assert_eq!((index, offset), (2, 500));
    let got = timeout(T, b.get(index, GetOptions::default()))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got, blocks[2]);
}

/// A pending `seek(bytes, true)` beyond the current local tree length must not resolve early
/// to `None` when an unrelated local `clear()` runs before a longer peer tree upgrades the core.
#[tokio::test]
async fn seek_beyond_local_length_survives_unrelated_local_clear_and_resolves_on_upgrade() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (sa, sb) = (
        Store::open(da.path()).unwrap(),
        Store::open(db.path()).unwrap(),
    );
    let a = writer(&sa, 12);
    let initial: Vec<Vec<u8>> = (0..2u8).map(|i| vec![i; 1000]).collect();
    a.append(&initial).await.unwrap();
    let b = reader(&sb, a.key());
    let _session = b.session(true);
    let (ma, mb) = link();
    a.replicate(&ma);
    b.replicate(&mb);

    // Sync reader `b` to length 2 (2000 bytes) with block 0 stored locally.
    let got0 = timeout(T, b.get(0, GetOptions::default()))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got0, initial[0]);
    assert_eq!(b.length(), 2);

    // Start a waiting seek past `b`'s current 2000-byte tree (into block 4, offset 500).
    let b_seek = b.clone();
    let seek_task = tokio::spawn(async move { b_seek.seek(4500, true).await });

    // Wait until the seek is queued in `b`'s replicator, then clear unrelated local block 0.
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.clear(0, 1).await.unwrap();
    // Let Cmd::Cleared process on the replicator actor before the peer appends.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !seek_task.is_finished(),
        "unrelated local clear must not finish a pending seek beyond local length with None"
    );

    // Now the peer appends 4 more blocks (total 6 blocks / 6000 bytes); the pending seek must
    // receive the upgrade and resolve to block 4, offset 500.
    let more: Vec<Vec<u8>> = (2..6u8).map(|i| vec![i; 1000]).collect();
    a.append(&more).await.unwrap();

    let pos = timeout(T, seek_task)
        .await
        .expect("seek resolves once peer upgrades")
        .unwrap()
        .unwrap();
    assert_eq!(pos, Some((4, 500)));
}

/// A download reports the peer that served the block, as JS's `from.remotePublicKey` does, so a
/// node can answer `isSourcePeer`.
#[tokio::test]
async fn a_download_event_names_the_serving_peer() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (sa, sb) = (
        Store::open(da.path()).unwrap(),
        Store::open(db.path()).unwrap(),
    );
    let a = writer(&sa, 8);
    a.append(&[b"block".as_slice()]).await.unwrap();
    let b = reader(&sb, a.key());
    let _session = b.session(true);
    let peer = [0x5a; 32];
    let (ma, mb) = link_as(Some(peer));
    a.replicate(&ma);
    b.replicate(&mb);

    let mut events = b.events();
    let got = timeout(T, b.get(0, GetOptions::default()))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&got[..], b"block");
    let download = loop {
        let event = timeout(T, events.recv())
            .await
            .expect("download event")
            .unwrap();
        if let CoreEvent::Download { index: 0, from, .. } = event {
            break from;
        }
    };
    assert_eq!(download, Some(peer), "the event names the serving peer");
}

/// `findingPeers`: an update does not conclude that no update is available while a guard is
/// held with no peer in sight; releasing the last guard concludes it.
#[tokio::test]
async fn finding_peers_holds_an_update_until_released() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = reader(&store, &[0x42; 32]);

    let guard = core.finding_peers();
    let mut update = Box::pin(core.update(None));
    assert!(
        timeout(Duration::from_millis(200), &mut update)
            .await
            .is_err(),
        "a held findingPeers guard keeps the update waiting"
    );
    guard.release();
    assert!(
        !timeout(T, update).await.expect("concluded").unwrap(),
        "releasing the guard concludes the update"
    );

    // Dropping a guard releases it too.
    let held: FindingPeers = core.finding_peers();
    let mut update = Box::pin(core.update(None));
    assert!(
        timeout(Duration::from_millis(200), &mut update)
            .await
            .is_err()
    );
    drop(held);
    assert!(!timeout(T, update).await.expect("concluded").unwrap());
}
