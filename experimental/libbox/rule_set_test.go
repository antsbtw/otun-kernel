package libbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func writeRuleSetSource(t *testing.T, path string, rules ...map[string]any) {
	t.Helper()
	content, err := json.Marshal(map[string]any{"version": 3, "rules": rules})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, content, 0o644))
}

func loadLocalRuleSet(t *testing.T, path string, format string) *rule.LocalRuleSet {
	t.Helper()
	ruleSet, err := rule.NewLocalRuleSet(context.Background(), log.NewNOPFactory().Logger(), option.RuleSet{
		Type:         C.RuleSetTypeLocal,
		Tag:          "test",
		Format:       format,
		LocalOptions: option.LocalRuleSet{Path: path},
	})
	require.NoError(t, err)
	t.Cleanup(func() { ruleSet.Close() })
	return ruleSet
}

func matchHost(ruleSet *rule.LocalRuleSet, host string) bool {
	metadata := &adapter.InboundContext{Destination: M.ParseSocksaddrHostPort(host, 443)}
	if !metadata.Destination.IsIP() {
		metadata.Domain = host
	}
	return ruleSet.Match(metadata)
}

func TestCompileRuleSetLargeMixed(t *testing.T) {
	dir := t.TempDir()
	source, output := filepath.Join(dir, "rules.json"), filepath.Join(dir, "rules.srs")
	var domains, suffixes, keywords, cidrs, hosts []string
	for i := range 15000 {
		domains = append(domains, fmt.Sprintf("full%d.example.com", i))
		suffixes = append(suffixes, fmt.Sprintf("suffix%d.example.net", i))
	}
	for i := range 100 {
		keywords = append(keywords, fmt.Sprintf("keyword-%d-", i))
	}
	for i := range 2450 {
		cidrs = append(cidrs,
			netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), 0}), 25).String(),
			fmt.Sprintf("2001:db8:%x::/48", i))
	}
	for i := 0; i < 15010; i += 7 {
		hosts = append(hosts,
			fmt.Sprintf("full%d.example.com", i), fmt.Sprintf("sub.full%d.example.com", i),
			fmt.Sprintf("suffix%d.example.net", i), fmt.Sprintf("sub.suffix%d.example.net", i), fmt.Sprintf("xsuffix%d.example.net", i),
			fmt.Sprintf("a-keyword-%d-b.org", i%200))
	}
	for i := 0; i < 2600; i += 3 {
		hosts = append(hosts,
			fmt.Sprintf("11.%d.%d.5", i>>8, i&255), fmt.Sprintf("11.%d.%d.200", i>>8, i&255),
			fmt.Sprintf("2001:db8:%x::1", i))
	}
	writeRuleSetSource(t, source, map[string]any{
		"domain": domains, "domain_suffix": suffixes, "domain_keyword": keywords, "ip_cidr": cidrs,
	})
	require.NoError(t, CompileRuleSet(source, output))

	fromSource := loadLocalRuleSet(t, source, C.RuleSetFormatSource)
	fromBinary := loadLocalRuleSet(t, output, C.RuleSetFormatBinary)
	var matched int
	for _, host := range hosts {
		expected := matchHost(fromSource, host)
		require.Equal(t, expected, matchHost(fromBinary, host), host)
		if expected {
			matched++
		}
	}
	require.Greater(t, matched, 1000)
	require.Greater(t, len(hosts)-matched, 1000)
}

func TestCompileRuleSetInvalidKeepsOutput(t *testing.T) {
	for name, content := range map[string]string{
		"empty file":       ``,
		"not json":         `<html></html>`,
		"truncated":        `{"version":3,"rules":[{"domain":["a.com"]}`,
		"missing version":  `{"rules":[{"domain":["a.com"]}]}`,
		"unknown version":  `{"version":99,"rules":[{"domain":["a.com"]}]}`,
		"no rules":         `{"version":3}`,
		"empty rules":      `{"version":3,"rules":[]}`,
		"empty rule":       `{"version":3,"rules":[{"domain":["a.com"]},{}]}`,
		"empty condition":  `{"version":3,"rules":[{"domain":[]}]}`,
		"empty logical":    `{"version":3,"rules":[{"type":"logical","mode":"or","rules":[]}]}`,
		"unknown field":    `{"version":3,"rules":[{"domains":["a.com"]}]}`,
		"bad cidr":         `{"version":3,"rules":[{"ip_cidr":["1.2.3.4/99"]}]}`,
		"bad regex":        `{"version":3,"rules":[{"domain_regex":["("]}]}`,
		"bad logical mode": `{"version":3,"rules":[{"type":"logical","mode":"x","rules":[{"domain":["a.com"]}]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			source, output := filepath.Join(dir, "rules.json"), filepath.Join(dir, "rules.srs")
			require.NoError(t, os.WriteFile(source, []byte(content), 0o644))
			require.NoError(t, os.WriteFile(output, []byte("old"), 0o644))
			require.Error(t, CompileRuleSet(source, output))
			kept, err := os.ReadFile(output)
			require.NoError(t, err)
			require.Equal(t, "old", string(kept))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, entries, 2, "temporary file left behind")
		})
	}
}

// 列表来自用户导入，怪值可以报错也可以通过，但不能 panic（App 会闪退）。
func TestCompileRuleSetOddValues(t *testing.T) {
	dir := t.TempDir()
	source, output := filepath.Join(dir, "rules.json"), filepath.Join(dir, "rules.srs")
	for _, field := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "source_ip_cidr", "port_range", "network", "process_name"} {
		for _, value := range []string{"", ".", "..", "*", " ", "a b", "中文.com", "\x00", "::", "0.0.0.0/0", "::/0", "1.2.3.4", ":", "9:1"} {
			writeRuleSetSource(t, source, map[string]any{field: []string{value, value}})
			require.NotPanics(t, func() {
				if CompileRuleSet(source, output) == nil {
					loadLocalRuleSet(t, output, C.RuleSetFormatBinary)
				}
			}, "%s=%q", field, value)
		}
	}
}

func TestCompileRuleSetWriteFailure(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "rules.json")
	writeRuleSetSource(t, source, map[string]any{"domain": []string{"a.com"}})
	require.Error(t, CompileRuleSet(filepath.Join(dir, "missing.json"), filepath.Join(dir, "out.srs")))
	require.Error(t, CompileRuleSet(source, filepath.Join(dir, "missing", "out.srs")))
	// 目标是目录：临时文件写成功、改名失败，临时文件要清掉。
	occupied := filepath.Join(dir, "occupied")
	require.NoError(t, os.Mkdir(occupied, 0o755))
	require.Error(t, CompileRuleSet(source, occupied))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2)
}

// 运行中反复替换同一个 srs 文件，每次都要自动重载。
func TestCompileRuleSetReload(t *testing.T) {
	dir := t.TempDir()
	source, output := filepath.Join(dir, "rules.json"), filepath.Join(dir, "rules.srs")
	writeRuleSetSource(t, source, map[string]any{"domain": []string{"v0.com"}})
	require.NoError(t, CompileRuleSet(source, output))
	ruleSet := loadLocalRuleSet(t, output, C.RuleSetFormatBinary)
	require.NoError(t, ruleSet.StartContext(context.Background(), nil))
	require.True(t, matchHost(ruleSet, "v0.com"))
	for i := 1; i <= 3; i++ {
		writeRuleSetSource(t, source, map[string]any{"domain": []string{fmt.Sprintf("v%d.com", i)}})
		require.NoError(t, CompileRuleSet(source, output))
		require.Eventually(t, func() bool {
			return matchHost(ruleSet, fmt.Sprintf("v%d.com", i)) && !matchHost(ruleSet, fmt.Sprintf("v%d.com", i-1))
		}, 5*time.Second, 20*time.Millisecond, "reload %d", i)
	}
}
