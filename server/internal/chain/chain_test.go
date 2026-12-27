package chain

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vectors struct {
	Genesis  map[string]string
	Prev     string
	BatchPub string `json:"batch_pub"`
	CanonE1  string `json:"canon_e1"`
	Batch    struct {
		DeviceID  string `json:"device_id"`
		Stream    string
		FirstSeq  uint64 `json:"first_seq"`
		LastSeq   uint64 `json:"last_seq"`
		HeadHash  string `json:"head_hash"`
		Signature struct {
			KeyID string `json:"key_id"`
			Value string
		}
		Events []struct {
			EventHash string `json:"event_hash"`
			Payload   json.RawMessage
		}
	}
	CommandDecoded  json.RawMessage `json:"command_decoded"`
	CommandEnvelope struct {
		Payload   string `json:"payload_b64"`
		Signature string `json:"signature_b64"`
	} `json:"command_envelope"`
	CommandSHA string `json:"command_payload_sha256"`
	CommandPub string `json:"command_pub_hex"`
	Recovery   struct {
		KRec string `json:"k_rec"`
		Chal string
		Code string
	}
}

func load(t *testing.T) (v vectors) {
	t.Helper()
	raw, err := os.ReadFile("../../../shared-proto/testvectors/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		t.Fatalf("base64 %q: %v", s, err)
	}
	return b
}

func TestVectorChain(t *testing.T) {
	v := load(t)
	for _, s := range Streams {
		if got := hex.EncodeToString(Genesis(v.Batch.DeviceID, s)); got != v.Genesis[s] {
			t.Errorf("genesis %s = %s", s, got)
		}
	}
	prev := unhex(t, v.Prev)
	if len(v.Batch.Events) != 2 {
		t.Fatalf("có %d event", len(v.Batch.Events))
	}
	for i, e := range v.Batch.Events {
		canonical, err := Canonical(e.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && string(canonical) != v.CanonE1 {
			t.Errorf("dạng chuẩn hóa lệch:\n%s", canonical)
		}
		prev = EventHash(prev, PayloadHash(canonical))
		if hex.EncodeToString(prev) != e.EventHash {
			t.Errorf("event %d hash = %x", i, prev)
		}
	}
	if hex.EncodeToString(prev) != v.Batch.HeadHash {
		t.Errorf("head = %x", prev)
	}
	spki := unb64(t, v.BatchPub)
	if DeviceKeyID(spki) != v.Batch.Signature.KeyID {
		t.Errorf("key id = %s", DeviceKeyID(spki))
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(BatchMessage(v.Batch.DeviceID, v.Batch.Stream, v.Batch.FirstSeq, v.Batch.LastSeq, prev))
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], unb64(t, v.Batch.Signature.Value)) {
		t.Error("chữ ký batch sai")
	}
}

func TestVectorCommand(t *testing.T) {
	v := load(t)
	payload := unb64(t, v.CommandEnvelope.Payload)
	canonical, err := Canonical(v.CommandDecoded)
	if err != nil || !bytes.Equal(canonical, payload) {
		t.Errorf("payload chuẩn hóa lệch (%v):\n%s", err, canonical)
	}
	if hex.EncodeToString(PayloadHash(payload)) != v.CommandSHA {
		t.Error("sha256 payload lệch")
	}
	seed := unhex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	key := ed25519.NewKeyFromSeed(seed)
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != v.CommandPub {
		t.Error("public key lệch")
	}
	if !bytes.Equal(ed25519.Sign(key, CommandMessage(payload)), unb64(t, v.CommandEnvelope.Signature)) {
		t.Error("chữ ký lệnh lệch")
	}
}

func TestVectorRecovery(t *testing.T) {
	v := load(t)
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	key, err := RecoveryKey(master, v.Batch.DeviceID)
	if err != nil || hex.EncodeToString(key) != v.Recovery.KRec {
		t.Fatalf("k_rec = %x, %v", key, err)
	}
	chal, err := NormalizeChallenge("7k3q-m9tx")
	if err != nil || chal != v.Recovery.Chal {
		t.Fatalf("challenge = %s, %v", chal, err)
	}
	if got := UnlockCode(key, v.Batch.DeviceID, chal); got != v.Recovery.Code {
		t.Errorf("mã = %s", got)
	}
}

func TestCanonicalRules(t *testing.T) {
	got, err := Canonical(map[string]any{"b": "<&>\u2028\x01\n\"", "a": []any{1, nil, true}})
	if want := "{\"a\":[1,null,true],\"b\":\"<&>\u2028\\u0001\\n\\\"\"}"; err != nil || string(got) != want {
		t.Errorf("got %s, %v", got, err)
	}
	for _, bad := range []any{1.5, map[string]any{"é": 1}, uint64(1) << 60} {
		if _, err := Canonical(bad); err == nil {
			t.Errorf("%v phải bị từ chối", bad)
		}
	}
}
