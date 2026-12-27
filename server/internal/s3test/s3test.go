// Package s3test là máy chủ S3 tối thiểu có phiên bản và Object Lock, chỉ dùng trong test. Chữ ký SigV4 không được kiểm.
package s3test

import (
	"bytes"
	"crypto/md5"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const stamp = "2006-01-02T15:04:05.000Z"

type Version struct {
	Body    []byte
	Header  http.Header
	At      time.Time
	Deleted bool
}

// Server giữ đúng một bucket tên "log". Versions xếp cũ trước mới sau.
type Server struct {
	*httptest.Server
	mu       sync.Mutex
	locked   bool
	versions map[string][]Version
}

func New() *Server {
	s := &Server{versions: map[string][]Version{}}
	s.Server = httptest.NewServer(s)
	return s
}

// Lock bật Object Lock cho bucket.
func (s *Server) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.locked = true
}

func (s *Server) Versions(key string) []Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.versions[key])
}

// Add đặt thêm một phiên bản, như khi ai đó có khóa ghi gọi thẳng S3.
func (s *Server) Add(key string, v Version) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.At.IsZero() {
		v.At = time.Now()
	}
	s.versions[key] = append(s.versions[key], v)
}

func (s *Server) Keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.versions))
}

func etag(b []byte) string { return fmt.Sprintf(`"%x"`, md5.Sum(b)) }

// unchunk bỏ khung aws-chunked mà minio-go dùng khi nối không mã hóa.
func unchunk(r *http.Request) []byte {
	raw, _ := io.ReadAll(r.Body)
	if r.Header.Get("X-Amz-Decoded-Content-Length") == "" {
		return raw
	}
	var body []byte
	for {
		head, rest, _ := bytes.Cut(raw, []byte("\r\n"))
		size, _, _ := strings.Cut(string(head), ";")
		n, err := strconv.ParseInt(size, 16, 64)
		if err != nil || n == 0 || int(n)+2 > len(rest) {
			return body
		}
		body, raw = append(body, rest[:n]...), rest[n+2:]
	}
}

type item struct {
	XMLName      xml.Name
	Key          string
	VersionID    string `xml:"VersionId,omitempty"`
	LastModified string
	ETag         string `xml:",omitempty"`
	Size         int
}

func (s *Server) list(prefix string, all bool) any {
	out := struct {
		XMLName xml.Name
		Items   []item
	}{XMLName: xml.Name{Local: "ListBucketResult"}}
	if all {
		out.XMLName.Local = "ListVersionsResult"
	}
	for _, key := range slices.Sorted(maps.Keys(s.versions)) {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		vs := s.versions[key]
		for i, v := range slices.Backward(vs) {
			it := item{Key: key, LastModified: v.At.UTC().Format(stamp), Size: len(v.Body)}
			switch {
			case !all && v.Deleted:
			case !all:
				it.XMLName.Local, it.ETag = "Contents", etag(v.Body)
			case v.Deleted:
				it.XMLName.Local, it.VersionID = "DeleteMarker", strconv.Itoa(i)
			default:
				it.XMLName.Local, it.VersionID, it.ETag = "Version", strconv.Itoa(i), etag(v.Body)
			}
			if it.XMLName.Local != "" {
				out.Items = append(out.Items, it)
			}
			if !all {
				break
			}
		}
	}
	return out
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func(code string) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `<Error><Code>%s</Code><Message>không có</Message></Error>`, code)
	}
	key, q := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/log"), "/"), r.URL.Query()
	switch {
	case q.Has("location"):
		fmt.Fprint(w, `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></LocationConstraint>`)
	case q.Has("object-lock"):
		if !s.locked {
			fail("ObjectLockConfigurationNotFoundError")
			return
		}
		fmt.Fprint(w, `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`)
	case key == "":
		xml.NewEncoder(w).Encode(s.list(q.Get("prefix"), q.Has("versions")))
	case r.Method == http.MethodPut:
		body := unchunk(r)
		s.versions[key] = append(s.versions[key], Version{Body: body, Header: r.Header.Clone(), At: time.Now()})
		w.Header().Set("ETag", etag(body))
	default:
		vs := s.versions[key]
		i := len(vs) - 1
		if id := q.Get("versionId"); id != "" {
			i, _ = strconv.Atoi(id)
		}
		if i < 0 || i >= len(vs) || vs[i].Deleted {
			fail("NoSuchKey")
			return
		}
		w.Header().Set("ETag", etag(vs[i].Body))
		w.Header().Set("Last-Modified", vs[i].At.UTC().Format(http.TimeFormat))
		w.Write(vs[i].Body)
	}
}
