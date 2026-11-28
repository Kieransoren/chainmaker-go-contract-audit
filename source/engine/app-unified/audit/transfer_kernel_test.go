package audit

import (
	"fmt"
	"math/big"
	"math/rand"
	"strconv"
	"testing"
)

func TestTransferKernelMatchesSignedGoArithmeticAndLastWrite(t *testing.T) {
	rng := rand.New(rand.NewSource(20261029))
	for _, bits := range []int{32, 64} {
		for _, reverse := range []bool{false, true} {
			order := []string{"sender", "receiver"}
			if reverse {
				order = []string{"receiver", "sender"}
			}
			k := &transferKernel{guards: []transferGuard{{kind: "insufficient_balance"}}, writeOrder: order}
			for i := 0; i < 500; i++ {
				f, to, a := int64(rng.Uint64()), int64(rng.Uint64()), int64(rng.Uint64())
				if bits == 32 {
					f, to, a = int64(int32(f)), int64(int32(to)), int64(int32(a))
				}
				same := i%5 == 0
				if same {
					to = f
				}
				v := k.evaluate(bits, fmt.Sprint(f), fmt.Sprint(to), fmt.Sprint(a), same)
				if v.Allows != (f >= a) {
					t.Fatalf("wrong guard %+v", v)
				}
				if !v.Allows {
					continue
				}
				var af, at int64
				if bits == 32 {
					af = int64(int32(f) - int32(a))
					at = int64(int32(to) + int32(a))
				} else {
					af = f - a
					at = to + a
				}
				if v.FromAfter != strconv.FormatInt(af, 10) || v.ToAfter != strconv.FormatInt(at, 10) {
					t.Fatalf("arithmetic mismatch %+v", v)
				}
				exactF := new(big.Int).Sub(big.NewInt(f), big.NewInt(a))
				exactT := new(big.Int).Add(big.NewInt(to), big.NewInt(a))
				wantWrap := exactF.Cmp(big.NewInt(af)) != 0 || exactT.Cmp(big.NewInt(at)) != 0
				if v.Wrap != wantWrap {
					t.Fatalf("overflow flag mismatch %+v", v)
				}
				want := new(big.Int).Add(big.NewInt(af), big.NewInt(at))
				if same {
					want = big.NewInt(at)
					if reverse {
						want = big.NewInt(af)
					}
				}
				if v.TotalAfter != want.String() {
					t.Fatalf("key alias mismatch %+v want %s", v, want)
				}
			}
		}
	}
}

func TestTransferKernelModelsOverflowGuardSubtractionItself(t *testing.T) {
	k := &transferKernel{guards: []transferGuard{{kind: "receiver_upper_bound"}, {kind: "insufficient_balance"}}, writeOrder: []string{"sender", "receiver"}}
	for _, bits := range []int{32, 64} {
		v := k.evaluate(bits, "20", "40", "-1", false)
		if v.Allows || v.RejectedBy != "receiver_upper_bound" {
			t.Fatalf("MaxInt-negative guard must wrap %+v", v)
		}
	}
}
