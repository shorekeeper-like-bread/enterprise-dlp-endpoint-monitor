// Package pki là CA nội bộ và luật kiểm chứng chỉ của cổng agent.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	DeviceCertTTL = 30 * 24 * time.Hour
	// RenewGrace: máy cất kho lâu vẫn gia hạn được, xem đặc tả 1.3.
	RenewGrace = 180 * 24 * time.Hour
	clockSkew  = 5 * time.Minute
	devicePfx  = "urn:dlp:device:"
)

func NewKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

func serial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b)
}

func sign(tmpl, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) (*x509.Certificate, error) {
	tmpl.SerialNumber = serial()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func NewRoot(name string, key crypto.Signer, now time.Time) (*x509.Certificate, error) {
	tmpl := &x509.Certificate{
		Subject:   pkix.Name{CommonName: name + " Root"},
		NotBefore: now.Add(-clockSkew), NotAfter: now.AddDate(20, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	return sign(tmpl, tmpl, key.Public(), key)
}

func NewIntermediate(name string, pub crypto.PublicKey, root *x509.Certificate, rootKey crypto.Signer, now time.Time) (*x509.Certificate, error) {
	return sign(&x509.Certificate{
		Subject:   pkix.Name{CommonName: name},
		NotBefore: now.Add(-clockSkew), NotAfter: now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
	}, root, pub, rootKey)
}

// CA là CA trung gian đang dùng để cấp chứng chỉ.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

func (ca CA) IssueServer(pub crypto.PublicKey, dnsNames []string, ips []net.IP, now time.Time) (*x509.Certificate, error) {
	return sign(&x509.Certificate{
		Subject:   pkix.Name{CommonName: dnsNames[0]},
		NotBefore: now.Add(-clockSkew), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: dnsNames, IPAddresses: ips,
	}, ca.Cert, pub, ca.Key)
}

// IssueDevice chỉ lấy khóa công khai từ CSR; danh tính do server quyết định.
func (ca CA) IssueDevice(csrDER []byte, deviceID uuid.UUID, now time.Time) (*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	if pub, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("khóa thiết bị phải là ECDSA P-256")
	}
	return sign(&x509.Certificate{
		Subject:   pkix.Name{CommonName: deviceID.String()},
		NotBefore: now.Add(-clockSkew), NotAfter: now.Add(DeviceCertTTL),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{{Scheme: "urn", Opaque: strings.TrimPrefix(devicePfx, "urn:") + deviceID.String()}},
	}, ca.Cert, csr.PublicKey, ca.Key)
}

func SerialHex(cert *x509.Certificate) string { return fmt.Sprintf("%032x", cert.SerialNumber) }

func SPKIPin(cert *x509.Certificate) []byte {
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return pin[:]
}

func DeviceID(cert *x509.Certificate) (uuid.UUID, error) {
	if len(cert.URIs) != 1 {
		return uuid.Nil, errors.New("chứng chỉ thiết bị phải có đúng một SAN URI")
	}
	id, ok := strings.CutPrefix(cert.URIs[0].String(), devicePfx)
	if !ok {
		return uuid.Nil, errors.New("SAN URI không phải thiết bị DLP")
	}
	return uuid.Parse(id)
}

// AgentServerTLS cho phép kết nối không chứng chỉ (Enroll) và chứng chỉ vừa hết hạn (RenewCertificate);
// interceptor trong agentauth quyết định từng RPC được làm gì.
func AgentServerTLS(cert tls.Certificate, deviceCAs ...*x509.Certificate) *tls.Config {
	roots := x509.NewCertPool()
	for _, ca := range deviceCAs {
		roots.AddCert(ca)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
		ClientCAs:    roots,
		// VerifyConnection chạy cả khi nối lại phiên TLS, khác với VerifyPeerCertificate.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil
			}
			leaf, at := cs.PeerCertificates[0], time.Now()
			if at.After(leaf.NotAfter.Add(RenewGrace)) {
				return errors.New("chứng chỉ thiết bị hết hạn quá lâu, cần ghi danh lại")
			}
			if at.After(leaf.NotAfter) {
				at = leaf.NotAfter
			}
			_, err := leaf.Verify(x509.VerifyOptions{
				Roots: roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			})
			return err
		},
	}
}
