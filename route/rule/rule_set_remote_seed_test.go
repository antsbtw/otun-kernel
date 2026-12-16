package rule

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service/filemanager"
)

func newSeedTestRuleSet(t *testing.T, basePath string, url string) *RemoteRuleSet {
	t.Helper()
	ctx := filemanager.WithDefault(context.Background(), basePath, "", os.Getuid(), os.Getgid())
	rs, err := NewRemoteRuleSet(ctx, log.NewNOPFactory().Logger(), option.RuleSet{
		Type:          C.RuleSetTypeRemote,
		Tag:           "geosite-cn",
		Format:        C.RuleSetFormatBinary,
		RemoteOptions: option.RemoteRuleSet{URL: url},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rs.Close() })
	return rs
}

func TestRemoteRuleSetLoadSeed(t *testing.T) {
	base := t.TempDir()
	rs := newSeedTestRuleSet(t, base, "http://127.0.0.1:1/unused.srs")
	if rs.loadSeed() {
		t.Fatal("loadSeed succeeded without a seed file")
	}

	var buf bytes.Buffer
	err := srs.Write(&buf, option.PlainRuleSet{Rules: []option.HeadlessRule{{
		Type:           C.RuleTypeDefault,
		DefaultOptions: option.DefaultHeadlessRule{Domain: badoption.Listable[string]{"example.cn"}},
	}}}, C.RuleSetVersionCurrent)
	if err != nil {
		t.Fatal(err)
	}
	seedDir := filepath.Join(base, "rule-set-seed")
	if err = os.MkdirAll(seedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(seedDir, "geosite-cn.srs"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if !rs.loadSeed() {
		t.Fatal("loadSeed failed with a valid seed file")
	}
	if len(rs.rules) != 1 {
		t.Fatalf("expected 1 rule from seed, got %d", len(rs.rules))
	}
	if !rs.lastUpdated.IsZero() {
		t.Fatal("seed must leave lastUpdated zero so the URL is refreshed on start")
	}

	if err = os.WriteFile(filepath.Join(seedDir, "geosite-cn.srs"), []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rs.loadSeed() {
		t.Fatal("loadSeed accepted a corrupt seed file")
	}
}

func TestRemoteRuleSetInitialFetchTimeout(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)

	old := initialFetchTimeout
	initialFetchTimeout = 300 * time.Millisecond
	defer func() { initialFetchTimeout = old }()

	rs := newSeedTestRuleSet(t, t.TempDir(), server.URL+"/geosite-cn.srs")
	rs.httpClient = server.Client()
	start := time.Now()
	err := rs.fetchInitial(context.Background())
	if err == nil {
		t.Fatal("expected timeout error from a hanging server")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("initial fetch not bounded: took %v", elapsed)
	}
}
