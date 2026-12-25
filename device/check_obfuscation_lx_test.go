package device

import (
	"strings"
	"testing"
)

func TestCheckObfuscation(t *testing.T) {
	for _, valid := range []string{
		"",
		"jc=4\njmin=40\njmax=70\ns1=12\ns2=12\ns3=12\ns4=12\nh1=5-10\nh2=11\nh3=12\nh4=13",
		"i1=<b 0x0844><c><t><r 4><rc 4><rd 4>\ni5=<d><ds><dz 2>",
		"header_protection_key=" + strings.Repeat("01", 32) + "\ns1=12\ns2=12\ns3=12\ns4=12",
		"rekey_after_time=100-120\nrandom_trailers=1\ndisable_cookies=1",
	} {
		if err := CheckObfuscation(valid); err != nil {
			t.Errorf("%q: %v", valid, err)
		}
	}
	for config, message := range map[string]string{
		"i3=<wt 10>":      "failed to parse I3: unknown tag <wt>",
		"i4=<c 8>":        "failed to parse I4: failed to build <c>: unexpected argument",
		"i1=<b 0x0>":      "failed to parse I1",
		"i5=<r 5":         "failed to parse I5: missing enclosing >",
		"h1=2":            "headers must not overlap: h1 and h2",
		"h1=9-5":          "failed to parse H1",
		"s2=70000":        "failed to parse s2",
		"rekey_timeout=x": "failed to parse rekey_timeout",
		"header_protection_key=" + strings.Repeat("01", 32): "s1 must be at least",
	} {
		err := CheckObfuscation(config)
		if err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%q: %v, want %q", config, err, message)
		}
	}
}
