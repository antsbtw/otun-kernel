package realm

import (
	"net/netip"
	"testing"
)

func TestGuessNATType(t *testing.T) {
	v4a := netip.MustParseAddrPort("203.0.113.7:40000")
	v4b := netip.MustParseAddrPort("203.0.113.7:40004")
	v6 := netip.MustParseAddrPort("[2001:db8::7]:40000")
	fam := func(responses int, addrs ...netip.AddrPort) STUNFamilyResult {
		return STUNFamilyResult{Addresses: addrs, Responses: responses}
	}
	cases := []struct {
		name     string
		families []STUNFamilyResult
		want     string
	}{
		{"cone: two servers, same mapping (deduped to one)", []STUNFamilyResult{fam(2, v4a)}, "cone"},
		{"symmetric: two different mappings", []STUNFamilyResult{fam(2, v4a, v4b)}, "symmetric"},
		{"only one server answered", []STUNFamilyResult{fam(1, v4a)}, ""},
		{"dual-stack cone must not look symmetric", []STUNFamilyResult{fam(2, v4a), fam(2, v6)}, "cone"},
		{"dual-stack, v4 one answer, v6 cone", []STUNFamilyResult{fam(1, v4a), fam(2, v6)}, "cone"},
		{"symmetric in any family wins", []STUNFamilyResult{fam(2, v4a, v4b), fam(2, v6)}, "symmetric"},
		{"no families", nil, ""},
	}
	for _, tc := range cases {
		if got := GuessNATType(tc.families); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}
