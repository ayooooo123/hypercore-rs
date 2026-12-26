use hypercore::{
    Core, CoreError, CoreEvent, CoreOptions, GetOptions,
    crypto::KeyPair,
    storage::{Alias, InfoOptions, Store},
};

#[tokio::test]
async fn request_bag_is_sticky_and_scoped() {
    use hypercore::RequestBag;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[7; 32])),
            ..Default::default()
        },
    )
    .unwrap();
    let cancelled = RequestBag::new();
    let other = RequestBag::new();
    let first = core.get(
        0,
        GetOptions {
            bag: Some(cancelled.clone()),
            ..Default::default()
        },
    );
    let second = core.get(
        0,
        GetOptions {
            bag: Some(other),
            ..Default::default()
        },
    );
    tokio::pin!(first, second);
    tokio::select! {
        _ = &mut first => panic!("request completed prematurely"),
        _ = &mut second => panic!("request completed prematurely"),
        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
    }
    cancelled.destroy("stopped");
    cancelled.destroy("ignored");
    assert!(
        matches!(first.await, Err(CoreError::CancelledWithReason(reason)) if reason == "stopped")
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut second)
            .await
            .is_err()
    );
    assert!(matches!(
        core.get(0, GetOptions { bag: Some(cancelled), ..Default::default() }).await,
        Err(CoreError::CancelledWithReason(reason)) if reason == "stopped"
    ));
    let bag = RequestBag::new();
    let range = core.download_with_bag(0, Some(1), false, bag.clone());
    bag.destroy("registration");
    assert!(
        matches!(range.await, Err(CoreError::CancelledWithReason(reason)) if reason == "registration")
    );
}

#[tokio::test]
async fn metadata_hash_events_and_close() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[42; 32])),
            ..Default::default()
        },
    )
    .unwrap();
    let mut events = core.events();
    core.set_user_data("key", Some(b"value")).await.unwrap();
    assert_eq!(core.user_data("key").unwrap().unwrap().as_ref(), b"value");
    core.append(&[b"hello"]).await.unwrap();
    assert_eq!(
        events.recv().await.unwrap(),
        CoreEvent::Append {
            start: 0,
            length: 1
        }
    );
    assert_ne!(
        core.tree_hash(1).await.unwrap(),
        core.tree_hash(0).await.unwrap()
    );
    core.set_user_data("key", None).await.unwrap();
    assert!(core.user_data("key").unwrap().is_none());
    assert_eq!(core.remote_contiguous_length(), 0);
    core.close();
    assert_eq!(events.recv().await.unwrap(), CoreEvent::Close);
    assert!(matches!(
        core.get(0, GetOptions::default()).await,
        Err(CoreError::Closed)
    ));
    assert!(matches!(core.append(&[b"x"]).await, Err(CoreError::Closed)));
}

#[test]
fn manifest_keys_match_js() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/manifest.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let mut manifest = hypercore::verifier::default_signer_manifest([42; 32]);
        manifest.version = case["version"].as_u64().unwrap();
        let hash = hypercore::crypto::manifest_hash(&manifest);
        let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, case["key"].as_str().unwrap());
    }
}

#[test]
fn manifest_version_selects_core_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let pair = KeyPair::from_seed(&[9; 32]);
    for version in [1, 3] {
        let mut manifest = hypercore::verifier::default_signer_manifest(pair.public_key);
        manifest.version = version;
        let core = Core::open(
            &store,
            CoreOptions {
                key_pair: Some(pair.clone()),
                manifest_version: version,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(*core.key(), hypercore::crypto::manifest_hash(&manifest));
    }
}

#[tokio::test]
async fn unsigned_prologue_append_is_bounded() {
    use hypercore::messages::Prologue;
    use hypercore::{AppendOptions, Node, crypto};
    let block = b"anchor";
    let node = Node {
        index: 0,
        size: block.len() as u64,
        hash: crypto::data_hash(block),
    };
    let mut manifest = hypercore::verifier::default_signer_manifest([42; 32]);
    manifest.version = 2;
    manifest.quorum = 0;
    manifest.signers.clear();
    manifest.prologue = Some(Prologue {
        hash: crypto::tree_hash(&[node]),
        length: 1,
    });
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = Core::open(
        &store,
        CoreOptions {
            manifest: Some(manifest),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        core.append(&[block]).await,
        Err(CoreError::NotWritable)
    ));
    let opts = AppendOptions {
        writable: true,
        max_length: Some(1),
    };
    assert_eq!(core.append_with(&[block], opts).await.unwrap().length, 1);
    assert_eq!(core.append_with(&[block], opts).await.unwrap().length, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_activity_changes_keep_session_counts() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[7; 32])),
            ..Default::default()
        },
    )
    .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let core = core.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..100 {
                let mut session = core.session(true);
                session.set_active(false);
                session.set_active(true);
                core.set_active(true);
                core.set_active(false);
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(core.active_session_count(), 0);
}

#[tokio::test]
async fn replication_reports_download_and_raw_ciphertext() {
    use protomux::{Mux, StreamInfo, memory};
    use std::time::Duration;
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a_store = Store::open(a_dir.path()).unwrap();
    let b_store = Store::open(b_dir.path()).unwrap();
    let a = Core::open(
        &a_store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[11; 32])),
            encryption_key: Some([5; 32]),
            ..Default::default()
        },
    )
    .unwrap();
    a.append(&[b"secret".as_slice(), b"second"]).await.unwrap();
    let b = Core::open(
        &b_store,
        CoreOptions {
            key: Some(*a.key()),
            encryption_key: Some([5; 32]),
            ..Default::default()
        },
    )
    .unwrap();
    let _session = b.session(true);
    let mut events = b.events();
    let ((ar, aw), (br, bw)) = memory::duplex(64);
    let info = |initiator| StreamInfo {
        is_initiator: initiator,
        handshake_hash: Some([7; 64]),
        remote_public_key: None,
    };
    let ma = Mux::new(ar, aw, info(true));
    let mb = Mux::new(br, bw, info(false));
    a.replicate(&ma);
    b.replicate(&mb);
    let raw = tokio::time::timeout(
        Duration::from_secs(10),
        b.get(
            0,
            GetOptions {
                raw: true,
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_ne!(raw.as_ref(), b"secret");
    assert_eq!(
        b.get(0, GetOptions::default())
            .await
            .unwrap()
            .unwrap()
            .as_ref(),
        b"secret"
    );
    assert!(!b.has(1));
    let hash = tokio::time::timeout(Duration::from_secs(10), b.tree_hash(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hash, a.tree_hash(2).await.unwrap());
    assert!(b.has(1));
    let mut downloaded = false;
    while let Ok(event) = events.try_recv() {
        if matches!(event, CoreEvent::Download { index: 0, .. }) {
            downloaded = true;
        }
    }
    assert!(downloaded);
}

#[tokio::test]
async fn replication_pairs_synchronously_before_mux_ready() {
    use compact_encoding::encode;
    use hypercore::messages::Handshake;
    use protomux::{ChannelOptions, Event, Mux, StreamInfo, memory};
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[19; 32])),
            ..Default::default()
        },
    )
    .unwrap();
    let ((ar, aw), (br, bw)) = memory::duplex(64);
    let info = |is_initiator| StreamInfo {
        is_initiator,
        handshake_hash: Some([7; 64]),
        remote_public_key: None,
    };
    let remote = Mux::new(ar, aw, info(true));
    let local = Mux::new(br, bw, info(false));
    let mut barrier = local.pair("barrier", None);
    let handshake = encode(&Handshake {
        seeks: true,
        capability: hypercore::crypto::replicate_capability(true, core.key(), &[7; 64]),
    });
    let mut options = ChannelOptions::new("hypercore/alpha");
    options.id = Some(core.discovery_key());
    options.handshake = &handshake;
    let mut channel = remote.open_channel(options).unwrap();
    let _barrier_channel = remote.open_channel(ChannelOptions::new("barrier")).unwrap();
    // Ordered frames prove the core's open is already held before attach.
    let _barrier_request = tokio::time::timeout(Duration::from_secs(5), barrier.recv())
        .await
        .unwrap()
        .unwrap();
    core.replicate(&local);
    local.ready();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), channel.recv())
            .await
            .unwrap(),
        Some(Event::Opened { .. })
    ));
    local.destroy();
    remote.destroy();

    core.close();
    let ((ar, aw), (br, bw)) = memory::duplex(64);
    let remote = Mux::new(ar, aw, info(true));
    let local = Mux::new(br, bw, info(false));
    let mut requests = local.pair("hypercore/alpha", None);
    core.replicate(&local);
    local.ready();
    let mut options = ChannelOptions::new("hypercore/alpha");
    options.id = Some(core.discovery_key());
    let _channel = remote.open_channel(options).unwrap();
    let request = tokio::time::timeout(Duration::from_secs(5), requests.recv())
        .await
        .expect("a closed core must leave discovery opens to corestore")
        .unwrap();
    core.replicate_paired(&local, request);
    local.destroy();
    remote.destroy();
}

#[tokio::test]
async fn storage_close_stops_actors_and_invalidates_handles() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let core = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[13; 32])),
            ..Default::default()
        },
    )
    .unwrap();
    let _session = core.session(true);
    let mut events = core.events();
    core.append(&[b"data"]).await.unwrap();
    let _ = events.recv().await.unwrap();
    store.close();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(10), events.recv())
            .await
            .unwrap()
            .unwrap(),
        CoreEvent::Close
    );
    assert!(matches!(
        core.get(0, GetOptions::default()).await,
        Err(CoreError::Closed)
    ));
    assert!(matches!(
        core.storage().get_head(),
        Err(hypercore::storage::StorageError::Closed)
    ));
    assert!(Store::open(dir.path()).is_ok());
}

#[tokio::test]
async fn a_grouped_core_moves_its_group_row_to_each_new_head() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let topic = [0x77u8; 32];
    let core = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[9; 32])),
            group: Some(topic),
            ..Default::default()
        },
    )
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    core.set_group_update_hook(move |topic, update| {
        let _ = tx.send((topic, update));
    });

    let group = core.storage().get_group().unwrap().unwrap();
    assert_eq!(group.key, Some(topic), "the core joined the group");
    assert_eq!(group.pointer, store.get_group(&topic).unwrap().unwrap());

    core.append(&[b"a"]).await.unwrap();
    let (got, update) = rx.recv().await.unwrap();
    assert_eq!(got, topic);
    assert_eq!(
        (update.key, update.length, update.fork),
        (*core.key(), 1, 0),
        "the hook reports the core and its new head"
    );

    core.append(&[b"b", b"c"]).await.unwrap();
    assert_eq!(rx.recv().await.unwrap().1.length, 3, "batch append reports");
    let head = core.storage().get_head().unwrap().unwrap();
    let rows = store.group_updates(group.pointer, 0).unwrap();
    assert_eq!(rows.len(), 1, "one row per member, moved not accumulated");
    assert_eq!(
        rows[0].timestamp, head.timestamp,
        "keyed by the head timestamp"
    );
    assert_eq!(rows[0].core_pointer, core.storage().core_pointer());
    assert_eq!(rows[0].key, *core.key());

    core.truncate(1, None).await.unwrap();
    let head = core.storage().get_head().unwrap().unwrap();
    let rows = store.group_updates(group.pointer, 0).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].timestamp, head.timestamp);
    assert_eq!(rx.recv().await.unwrap().1.length, 1, "truncate reports too");

    // setGroup refuses a second group and writes nothing the first time.
    assert!(core.set_group([0x88; 32]).await.is_err());
    assert_eq!(store.head().unwrap().groups, 1);

    let solo = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[10; 32])),
            ..Default::default()
        },
    )
    .unwrap();
    solo.append(&[b"x"]).await.unwrap();
    assert_eq!(store.head().unwrap().groups, 1, "no group row without one");
    solo.set_group([0x88; 32]).await.unwrap();
    solo.set_group([0x88; 32]).await.unwrap();
    assert_eq!(store.head().unwrap().groups, 2, "joining allocates once");
    solo.append(&[b"y"]).await.unwrap();
    let pointer = store.get_group(&[0x88; 32]).unwrap().unwrap();
    let rows = store.group_updates(pointer, 0).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].key, *solo.key());
}

#[tokio::test]
async fn a_created_core_carries_its_alias_on_the_row() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let alias = Alias {
        namespace: [3; 32],
        name: "view".into(),
    };
    let core = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[23; 32])),
            alias: Some(alias.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let infos = store
        .get_infos(&[*core.discovery_key()], InfoOptions::default())
        .unwrap();
    assert_eq!(infos[0].as_ref().unwrap().core.alias.as_ref(), Some(&alias));
    let plain = Core::open(
        &store,
        CoreOptions {
            key_pair: Some(KeyPair::from_seed(&[24; 32])),
            ..Default::default()
        },
    )
    .unwrap();
    let infos = store
        .get_infos(&[*plain.discovery_key()], InfoOptions::default())
        .unwrap();
    assert!(infos[0].as_ref().unwrap().core.alias.is_none());
}
