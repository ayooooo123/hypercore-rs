//! `fixtures/messages.json` comes from npm hypercore 11.40.3
//! (`fixtures/gen/gen-messages.js`): every case must decode to the JS value
//! and re-encode to the identical bytes.

use compact_encoding::{Bytes, Codec, decode, encode};
use hypercore::messages::*;
use serde_json::{Value, json};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

trait ToJson {
    fn json(&self) -> Value;
}

macro_rules! num_json {
    ($($t:ty),*) => {$(impl ToJson for $t { fn json(&self) -> Value { json!(*self) } })*};
}
num_json!(u32, u64, bool);

impl ToJson for String {
    fn json(&self) -> Value {
        json!(self)
    }
}
impl ToJson for Bytes {
    fn json(&self) -> Value {
        json!(hex(self))
    }
}
impl<const N: usize> ToJson for [u8; N] {
    fn json(&self) -> Value {
        json!(hex(self))
    }
}
impl<T: ToJson> ToJson for Vec<T> {
    fn json(&self) -> Value {
        Value::Array(self.iter().map(ToJson::json).collect())
    }
}
impl<T: ToJson> ToJson for Option<T> {
    fn json(&self) -> Value {
        self.as_ref().map_or(Value::Null, ToJson::json)
    }
}
impl ToJson for HashAlgo {
    fn json(&self) -> Value {
        json!("blake2b")
    }
}
impl ToJson for SignatureAlgo {
    fn json(&self) -> Value {
        json!("ed25519")
    }
}

macro_rules! struct_json {
    ($t:ty { $($field:ident => $name:literal),+ }) => {
        impl ToJson for $t {
            fn json(&self) -> Value {
                let mut m = serde_json::Map::new();
                $(m.insert($name.into(), self.$field.json());)+
                Value::Object(m)
            }
        }
    };
}

struct_json!(Signer { signature => "signature", namespace => "namespace", public_key => "publicKey" });
struct_json!(Prologue { hash => "hash", length => "length" });
struct_json!(Manifest {
    version => "version", hash => "hash", allow_patch => "allowPatch", quorum => "quorum",
    signers => "signers", prologue => "prologue", linked => "linked", user_data => "userData"
});
struct_json!(Node { index => "index", size => "size", hash => "hash" });
struct_json!(Handshake { seeks => "seeks", capability => "capability" });
struct_json!(RequestBlock { index => "index", nodes => "nodes" });
struct_json!(RequestSeek { bytes => "bytes", padding => "padding" });
struct_json!(RequestUpgrade { start => "start", length => "length" });
struct_json!(Request {
    id => "id", fork => "fork", block => "block", hash => "hash", seek => "seek",
    upgrade => "upgrade", manifest => "manifest", priority => "priority"
});
struct_json!(Cancel { request => "request" });
struct_json!(DataBlock { index => "index", value => "value", nodes => "nodes" });
struct_json!(DataHash { index => "index", nodes => "nodes" });
struct_json!(DataSeek { bytes => "bytes", nodes => "nodes" });
struct_json!(DataUpgrade {
    start => "start", length => "length", nodes => "nodes",
    additional_nodes => "additionalNodes", signature => "signature"
});
struct_json!(Data {
    request => "request", fork => "fork", block => "block", hash => "hash", seek => "seek",
    upgrade => "upgrade", manifest => "manifest"
});
struct_json!(NoData { request => "request", reason => "reason" });
struct_json!(Want { start => "start", length => "length", any => "any" });
struct_json!(Range { drop => "drop", start => "start", length => "length" });
struct_json!(Bitfield { start => "start", bitfield => "bitfield" });
struct_json!(Sync {
    fork => "fork", length => "length", remote_length => "remoteLength",
    can_upgrade => "canUpgrade", uploading => "uploading", downloading => "downloading",
    has_manifest => "hasManifest", allow_push => "allowPush"
});
struct_json!(ReorgHint { from => "from", to => "to", ancestors => "ancestors" });
struct_json!(Extension { name => "name", message => "message" });
struct_json!(MultisigInput { signer => "signer", signature => "signature", patch => "patch" });
struct_json!(PatchV0 { start => "start", length => "length", nodes => "nodes" });
struct_json!(MultisigInputV0 { signer => "signer", signature => "signature", patch => "patch" });
struct_json!(MultiSignatureV1 { proofs => "proofs", patch => "patch" });
struct_json!(MultiSignatureV0 { proofs => "proofs", patch => "patch" });

/// Decodes `bytes`, returning its JSON form and its re-encoding.
fn run(codec: &str, bytes: &[u8]) -> (Value, Vec<u8>) {
    fn codec_case<T: Codec + ToJson>(b: &[u8]) -> (Value, Vec<u8>) {
        let v: T = decode(Bytes::copy_from_slice(b)).unwrap();
        (v.json(), encode(&v).to_vec())
    }
    match codec {
        "manifest" => codec_case::<Manifest>(bytes),
        "handshake" => codec_case::<Handshake>(bytes),
        "request" => codec_case::<Request>(bytes),
        "cancel" => codec_case::<Cancel>(bytes),
        "data" => codec_case::<Data>(bytes),
        "noData" => codec_case::<NoData>(bytes),
        "want" | "unwant" => codec_case::<Want>(bytes),
        "range" => codec_case::<Range>(bytes),
        "bitfield" => codec_case::<Bitfield>(bytes),
        "sync" => codec_case::<Sync>(bytes),
        "reorgHint" => codec_case::<ReorgHint>(bytes),
        "extension" => codec_case::<Extension>(bytes),
        "multiSignature" => codec_case::<MultiSignatureV1>(bytes),
        "multiSignaturev0" => codec_case::<MultiSignatureV0>(bytes),
        other => panic!("fixture codec without a Rust mapping: {other}"),
    }
}

#[test]
fn messages_round_trip() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/messages.json")).expect("fixture json");
    assert!(cases.len() > 30);
    for case in &cases {
        let codec = case["codec"].as_str().unwrap();
        let bytes = unhex(case["hex"].as_str().unwrap());
        let (value, reencoded) = run(codec, &bytes);
        assert_eq!(value, case["value"], "{codec}: decoded value differs");
        assert_eq!(hex(&reencoded), hex(&bytes), "{codec}: re-encoding differs");
    }
}

#[test]
fn truncated_messages_are_errors_not_panics() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/messages.json")).unwrap();
    for case in cases.iter().filter(|c| {
        ["manifest", "request", "data", "multiSignature"].contains(&c["codec"].as_str().unwrap())
    }) {
        let bytes = unhex(case["hex"].as_str().unwrap());
        for cut in 0..bytes.len() {
            let prefix = Bytes::copy_from_slice(&bytes[..cut]);
            let failed = match case["codec"].as_str().unwrap() {
                "manifest" => decode::<Manifest>(prefix).is_err(),
                "request" => decode::<Request>(prefix).is_err(),
                "data" => decode::<Data>(prefix).is_err(),
                _ => decode::<MultiSignatureV1>(prefix).is_err(),
            };
            assert!(failed, "{} decoded from a {cut}-byte prefix", case["codec"]);
        }
    }
}
