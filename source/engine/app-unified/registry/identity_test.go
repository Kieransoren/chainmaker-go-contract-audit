package registry

import (
	"encoding/pem"
	"strings"
	"testing"
)

func TestRuntimeSKIAndLegacyPEMIdentities(t *testing.T) {
	uid := strings.Repeat("12", 32)
	a, e := Subject("org1", uid)
	if e != nil || len(a) != 64 {
		t.Fatal(a, e)
	}
	b, _ := Subject("org2", uid)
	if a == b {
		t.Fatal("organization identity collision")
	}
	der := make([]byte, 32)
	for i := range der {
		der[i] = 0x12
	}
	legacy, e := Subject("org1", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	if e != nil || legacy == a {
		t.Fatal("identity namespaces overlap", e)
	}
	for _, bad := range []string{"", "user-controlled-name", strings.Repeat("A", 64), strings.Repeat("a", 63), "00" + uid} {
		if _, e := Subject("org1", bad); e == nil {
			t.Fatal("accepted invalid identity", bad)
		}
	}
}
