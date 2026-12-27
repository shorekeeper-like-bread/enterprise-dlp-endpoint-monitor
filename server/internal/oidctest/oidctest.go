// Package oidctest là IdP OIDC tối thiểu cho test: tự đồng ý đăng nhập bằng danh tính đã đặt.
package oidctest

import (
	"cmp"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type IdP struct {
	*httptest.Server
	Subject  string
	Email    string // khác rỗng thì ID token có email đã xác minh
	AMR      []string
	AuthTime time.Time
	// Accounts khác rỗng thì hiện trang chọn tài khoản thay vì tự đăng nhập bằng Subject.
	Accounts []Account

	mu    sync.Mutex
	codes map[string]url.Values
}

type Account struct{ Subject, Name, Role, Note, Email string }

//go:embed chooser.html
var chooserHTML string
var chooser = template.Must(template.New("").Funcs(template.FuncMap{"initial": initial}).Parse(chooserHTML))

// initial là chữ đầu của tên gọi, đứng cuối trong tên tiếng Việt.
func initial(name string) string {
	w := strings.Fields(name)
	if len(w) == 0 {
		return "?"
	}
	return strings.ToUpper(string([]rune(w[len(w)-1])[:1]))
}

func New() *IdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	p := &IdP{AMR: []string{"webauthn"}, codes: map[string]url.Values{}}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q, code := r.URL.Query(), rand.Text()
		if len(p.Accounts) > 0 && !q.Has("sub") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			type row struct {
				Account
				URL string
			}
			var rows []row
			for _, a := range p.Accounts {
				q.Set("sub", a.Subject)
				rows = append(rows, row{a, "/authorize?" + q.Encode()})
			}
			chooser.Execute(w, rows)
			return
		}
		p.mu.Lock()
		p.codes[code] = q
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		q, ok := p.codes[r.FormValue("code")]
		delete(p.codes, r.FormValue("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if !ok || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		at := p.AuthTime
		if at.IsZero() {
			at = time.Now()
		}
		sub, email := cmp.Or(q.Get("sub"), p.Subject), p.Email
		for _, a := range p.Accounts {
			if a.Subject == sub {
				email = a.Email
			}
		}
		token, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": p.URL, "sub": sub, "email": email, "email_verified": email != "", "aud": q.Get("client_id"), "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(),
			"nonce": q.Get("nonce"), "amr": p.AMR, "auth_time": at.Unix(),
		}).Serialize()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reply(w, map[string]any{"access_token": "x", "token_type": "Bearer", "id_token": token})
	})
	p.Server = httptest.NewServer(mux)
	return p
}
