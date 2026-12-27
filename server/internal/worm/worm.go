// Package worm ghi bằng chứng ra kho chỉ ghi một lần, nằm ngoài tầm với của quản trị viên database.
package worm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Store không có thao tác sửa hay xóa.
type Store interface {
	Put(ctx context.Context, name string, body []byte) (uri string, err error)
	Get(ctx context.Context, e Entry) ([]byte, error)
	List(ctx context.Context, prefix string) ([]Entry, error)
}

// Entry trỏ tới bản ghi đầu tiên mang tên đó. Object Lock giữ từng phiên bản chứ không giữ tên: ai có khóa ghi vẫn
// đặt được bản mới cùng tên hoặc đánh dấu xóa, nên đọc "bản mới nhất" là đọc thứ kẻ đó muốn cho xem.
type Entry struct {
	Name    string
	Changed bool // có người ghi đè hoặc xóa khi bản đầu còn trong hạn khóa
	version string
}

type Config struct {
	URL       string // s3://bucket/thu-muc?endpoint=https://s3.congty.vn&region=... hoặc file:///D:/worm
	AccessKey string
	SecretKey string
	Retention time.Duration
}

// FromEnv trả nil nếu chưa cấu hình kho.
func FromEnv(ctx context.Context) (Store, error) {
	c := Config{URL: os.Getenv("DLP_WORM_URL"), AccessKey: os.Getenv("DLP_WORM_ACCESS_KEY"), SecretKey: os.Getenv("DLP_WORM_SECRET_KEY"), Retention: 400 * 24 * time.Hour}
	if c.URL == "" {
		return nil, nil
	}
	if d := os.Getenv("DLP_WORM_RETENTION_DAYS"); d != "" {
		var days int
		if _, err := fmt.Sscanf(d, "%d", &days); err != nil || days < 1 {
			return nil, errors.New("DLP_WORM_RETENTION_DAYS phải là số ngày")
		}
		c.Retention = time.Duration(days) * 24 * time.Hour
	}
	return Open(ctx, c)
}

func Open(ctx context.Context, c Config) (Store, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "file":
		// file:///D:/worm trên Windows có Path là "/D:/worm".
		dir := filepath.FromSlash(u.Path)
		if len(u.Path) > 2 && u.Path[2] == ':' {
			dir = filepath.FromSlash(u.Path[1:])
		}
		return folder(dir), os.MkdirAll(dir, 0o700)
	case "s3":
		return openS3(ctx, c, u)
	}
	return nil, fmt.Errorf("kho WORM %q: chỉ nhận s3:// hoặc file://", u.Scheme)
}

// folder dùng cho thử nghiệm hoặc ổ mạng đã bật chế độ chỉ ghi một lần. Bản thân nó không chặn được quản trị viên của máy.
type folder string

func (f folder) Put(_ context.Context, name string, body []byte) (string, error) {
	path := filepath.Join(string(f), filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	// O_EXCL: không bao giờ ghi đè.
	w, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return "", err
	}
	_, err = w.Write(body)
	return "file:///" + strings.TrimPrefix(filepath.ToSlash(path), "/"), errors.Join(err, w.Sync(), w.Close())
}

func (f folder) Get(_ context.Context, e Entry) ([]byte, error) {
	return os.ReadFile(filepath.Join(string(f), filepath.FromSlash(e.Name)))
}

func (f folder) List(_ context.Context, prefix string) (entries []Entry, err error) {
	err = filepath.WalkDir(string(f), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(string(f), path)
		if name := filepath.ToSlash(rel); strings.HasPrefix(name, prefix) {
			entries = append(entries, Entry{Name: name})
		}
		return err
	})
	slices.SortFunc(entries, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, err
}

type bucket struct {
	c         *minio.Client
	name      string
	prefix    string
	retention time.Duration
}

func openS3(ctx context.Context, c Config, u *url.URL) (Store, error) {
	endpoint, err := url.Parse(u.Query().Get("endpoint"))
	if err != nil || endpoint.Host == "" || u.Host == "" {
		return nil, errors.New("kho WORM: cần dạng s3://bucket/thu-muc?endpoint=https://may-chu")
	}
	client, err := minio.New(endpoint.Host, &minio.Options{
		Creds: credentials.NewStaticV4(c.AccessKey, c.SecretKey, ""), Secure: endpoint.Scheme == "https", Region: u.Query().Get("region"),
	})
	if err != nil {
		return nil, err
	}
	b := bucket{client, u.Host, strings.Trim(u.Path, "/"), c.Retention}
	if b.prefix != "" {
		b.prefix += "/"
	}
	// Bucket không bật Object Lock thì mọi thứ ghi vào đều xóa được, tức là không có bằng chứng.
	state, _, _, _, err := client.GetObjectLockConfig(ctx, b.name)
	if err != nil {
		return nil, fmt.Errorf("kho WORM: đọc cấu hình Object Lock của %s: %w", b.name, err)
	}
	if state != "Enabled" {
		return nil, fmt.Errorf("kho WORM: bucket %s chưa bật Object Lock", b.name)
	}
	return b, nil
}

func (b bucket) Put(ctx context.Context, name string, body []byte) (string, error) {
	_, err := b.c.PutObject(ctx, b.name, b.prefix+name, bytes.NewReader(body), int64(len(body)), minio.PutObjectOptions{
		ContentType: "application/json", Mode: minio.Compliance, RetainUntilDate: time.Now().Add(b.retention).UTC(), SendContentMd5: true,
	})
	return "s3://" + b.name + "/" + b.prefix + name, err
}

func (b bucket) Get(ctx context.Context, e Entry) ([]byte, error) {
	o, err := b.c.GetObject(ctx, b.name, b.prefix+e.Name, minio.GetObjectOptions{VersionID: e.version})
	if err != nil {
		return nil, err
	}
	defer o.Close()
	return io.ReadAll(o)
}

func (b bucket) List(ctx context.Context, prefix string) (entries []Entry, err error) {
	// S3 trả các phiên bản của một tên liền nhau, mới trước cũ sau.
	var versions []minio.ObjectInfo
	flush := func() {
		if e, ok := b.first(versions); ok {
			entries = append(entries, e)
		}
		versions = versions[:0]
	}
	for o := range b.c.ListObjects(ctx, b.name, minio.ListObjectsOptions{Prefix: b.prefix + prefix, Recursive: true, WithVersions: true}) {
		if o.Err != nil {
			return nil, o.Err
		}
		if len(versions) > 0 && versions[0].Key != o.Key {
			flush()
		}
		versions = append(versions, o)
	}
	flush()
	return entries, nil
}

func (b bucket) first(versions []minio.ObjectInfo) (Entry, bool) {
	for i, o := range slices.Backward(versions) {
		if o.IsDeleteMarker {
			continue
		}
		return Entry{
			Name: strings.TrimPrefix(o.Key, b.prefix), version: o.VersionID,
			// Mạng chập chờn thì thư viện gửi lại cùng nội dung, không phải ghi đè. Hết hạn khóa thì dọn kho là chuyện thường.
			Changed: slices.ContainsFunc(versions[:i], func(later minio.ObjectInfo) bool {
				return (later.IsDeleteMarker || later.ETag != o.ETag) && later.LastModified.Before(o.LastModified.Add(b.retention))
			}),
		}, true
	}
	return Entry{}, false
}
