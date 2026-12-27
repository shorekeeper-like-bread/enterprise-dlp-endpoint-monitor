package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

const (
	StreamSecurity = "SECURITY"
	StreamWeb      = "WEB"
)

var Streams = []string{StreamSecurity, StreamWeb}

func Genesis(deviceID, stream string) []byte {
	return sum([]byte("dlp-genesis-v1\n" + deviceID + "\n" + stream))
}

func PayloadHash(payload []byte) []byte { return sum(payload) }

func EventHash(prevHash, payloadHash []byte) []byte {
	return sum([]byte("dlp-event-v1\n"), prevHash, payloadHash)
}

// BatchMessage là chuỗi byte thiết bị ký bằng khóa TPM cho mỗi batch.
func BatchMessage(deviceID, stream string, firstSeq, lastSeq uint64, headHash []byte) []byte {
	return fmt.Appendf(nil, "dlp-batch-v1\n%s\n%s\n%d\n%d\n%x", deviceID, stream, firstSeq, lastSeq, headHash)
}

// PolicyMessage có nhãn khác lệnh khóa để chữ ký của bên này không dùng được cho bên kia.
func PolicyMessage(payload []byte) []byte { return append([]byte("dlp-policy-v1\n"), payload...) }

// TrustMessage ký bộ pin CA và khóa ký mà agent được tin.
func TrustMessage(payload []byte) []byte { return append([]byte("dlp-trust-v1\n"), payload...) }

func UpdateMessage(payload []byte) []byte { return append([]byte("dlp-update-v1\n"), payload...) }

func UninstallMessage(payload []byte) []byte { return append([]byte("dlp-uninstall-v1\n"), payload...) }

func CommandMessage(payload []byte) []byte { return append([]byte("dlp-command-v1\n"), payload...) }

func AdminGenesis() []byte { return sum([]byte("dlp-admin-genesis-v1\n")) }

func AdminHash(prevHash, payload []byte) []byte {
	return sum([]byte("dlp-admin-v1\n"), prevHash, sum(payload))
}

// DeviceKeyID nhận diện khóa thiết bị theo SPKI dạng DER.
func DeviceKeyID(spkiDER []byte) string { return "dev-" + hex.EncodeToString(sum(spkiDER)[:8]) }

// Time in thời gian trong payload: UTC, đúng 3 chữ số mili giây.
func Time(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func sum(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
