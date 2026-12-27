//! Chạy cùng bộ test vector với server Go.

use base64::{Engine, prelude::BASE64_STANDARD as B64};
use dlp_core::chain::{self, Hash, Stream};
use p256::{
    ecdsa::{Signature, VerifyingKey, signature::Verifier},
    pkcs8::DecodePublicKey,
};
use serde_json::{Value, json};

const DEVICE: &str = "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417";

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../../shared-proto/testvectors/v1.json")).unwrap()
}

fn hash(v: &Value) -> Hash {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn b64(v: &Value) -> Vec<u8> {
    B64.decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn chain_and_batch_signature() {
    let v = vectors();
    for s in Stream::ALL {
        assert_eq!(chain::genesis(DEVICE, s), hash(&v["genesis"][s.as_str()]));
    }
    let batch = &v["batch"];
    let mut head = hash(&batch["prev_hash"]);
    for e in batch["events"].as_array().unwrap() {
        let payload = chain::canonical(&e["payload"]).unwrap();
        head = chain::event_hash(&head, &chain::sha256(&[&payload]));
        assert_eq!(head, hash(&e["event_hash"]));
    }
    assert_eq!(chain::canonical(&batch["events"][0]["payload"]).unwrap(), v["canon_e1"].as_str().unwrap().as_bytes());

    let spki = b64(&v["batch_pub"]);
    assert_eq!(chain::device_key_id(&spki), batch["signature"]["key_id"].as_str().unwrap());
    let message = chain::batch_message(DEVICE, Stream::Security, 48211, 48212, &head);
    let signature = Signature::from_der(&b64(&batch["signature"]["value"])).unwrap();
    VerifyingKey::from_public_key_der(&spki).unwrap().verify(&message, &signature).unwrap();
}

#[test]
fn command_signature() {
    let v = vectors();
    let payload = b64(&v["command_envelope"]["payload_b64"]);
    assert_eq!(chain::sha256(&[&payload]), hash(&v["command_payload_sha256"]));
    assert_eq!(chain::canonical(&v["command_decoded"]).unwrap(), payload);
    let key = ed25519_dalek::VerifyingKey::from_bytes(&hash(&v["command_pub_hex"])).unwrap();
    let sig: [u8; 64] = b64(&v["command_envelope"]["signature_b64"]).try_into().unwrap();
    key.verify_strict(&chain::command_message(&payload), &sig.into()).unwrap();
    assert!(key.verify_strict(&payload, &sig.into()).is_err(), "thiếu tiền tố miền phải bị từ chối");
}

#[test]
fn recovery_code() {
    let r = &vectors()["recovery"];
    let challenge = chain::normalize_base32("7k3q-m9tx", 8).unwrap();
    assert_eq!(challenge, r["chal"].as_str().unwrap());
    assert_eq!(chain::unlock_code(&hash(&r["k_rec"]), DEVICE, &challenge), r["code"].as_str().unwrap());
    assert_eq!(chain::normalize_base32("oOiL-0011", 8).unwrap(), "00110011");
    assert!(chain::normalize_base32("7K3QM9T", 8).is_none() && chain::normalize_base32("7K3QM9TU", 8).is_none());
}

#[test]
fn canonical_rules() {
    let text = "\u{8}\u{c}\n\r\t\u{1}\u{7f}\"\\/<>&\u{2028}é😀";
    let got = chain::canonical(&json!({"b": text, "a": [1, -2, true, null]})).unwrap();
    assert_eq!(String::from_utf8(got).unwrap(), "{\"a\":[1,-2,true,null],\"b\":\"\\b\\f\\n\\r\\t\\u0001\u{7f}\\\"\\\\/<>&\u{2028}é😀\"}");
    for bad in [json!(1.5), json!(1u64 << 53), json!({"é": 1})] {
        assert!(chain::canonical(&bad).is_err(), "{bad}");
    }
}
