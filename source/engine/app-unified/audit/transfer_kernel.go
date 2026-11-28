package audit

import (
	"math/big"
	"strconv"
)

const TransferFactsVersion = "native-transfer/1.0"

// TransferCase is a conditional source transition, never a real ledger result.
// Totals count unique account keys; same-account writes use the last write.
type TransferCase struct {
	Bits        int    `json:"int_bits"`
	From        string `json:"from_balance"`
	To          string `json:"to_balance"`
	Amount      string `json:"amount"`
	SameAccount bool   `json:"same_account"`
	Parsed      bool   `json:"all_integer_parses_succeed"`
	Allows      bool   `json:"source_guards_allow_writes"`
	RejectedBy  string `json:"rejected_by,omitempty"`
	FromAfter   string `json:"from_after,omitempty"`
	ToAfter     string `json:"to_after,omitempty"`
	Wrap        bool   `json:"arithmetic_wrap"`
	TotalBefore string `json:"unique_key_total_before,omitempty"`
	TotalAfter  string `json:"unique_key_total_after,omitempty"`
}

type transferGuard struct {
	kind  string
	value int64
}

type transferKernel struct {
	guards          []transferGuard
	writeOrder      []string
	keysAlwaysAlias bool
}

func signedBounds(bits int) (*big.Int, *big.Int) {
	half := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	return new(big.Int).Neg(new(big.Int).Set(half)), new(big.Int).Sub(half, big.NewInt(1))
}

func signedWrap(v *big.Int, bits int) *big.Int {
	mod := new(big.Int).Lsh(big.NewInt(1), uint(bits))
	r := new(big.Int).Mod(new(big.Int).Set(v), mod)
	_, high := signedBounds(bits)
	if r.Cmp(high) > 0 {
		r.Sub(r, mod)
	}
	return r
}

func (k *transferKernel) evaluate(bits int, from, to, amount string, same bool) TransferCase {
	r := TransferCase{Bits: bits, From: from, To: to, Amount: amount, SameAccount: same}
	if bits != 32 && bits != 64 {
		r.RejectedBy = "UNSUPPORTED_INT_WIDTH"
		return r
	}
	if k.keysAlwaysAlias && !same {
		r.RejectedBy = "SOURCE_KEYS_ALWAYS_ALIAS"
		return r
	}
	if same && from != to {
		r.RejectedBy = "SAME_KEY_INITIAL_BALANCE_MISMATCH"
		return r
	}
	values := []string{from, to, amount}
	n := []*big.Int{}
	for _, value := range values {
		if len(value) == 0 || len(value) > 24 {
			r.RejectedBy = "INTEGER_INPUT_LIMIT"
			return r
		}
		v, e := strconv.ParseInt(value, 10, bits)
		if e != nil {
			r.RejectedBy = "INTEGER_PARSE_ERROR"
			return r
		}
		n = append(n, big.NewInt(v))
	}
	f, t, a := n[0], n[1], n[2]
	r.Parsed = true
	if same {
		r.TotalBefore = f.String()
	} else {
		r.TotalBefore = new(big.Int).Add(f, t).String()
	}
	_, high := signedBounds(bits)
	for _, g := range k.guards {
		reject := false
		switch g.kind {
		case "amount_below":
			reject = a.Cmp(big.NewInt(g.value)) < 0
		case "amount_above":
			reject = a.Cmp(big.NewInt(g.value)) > 0
		case "sender_negative":
			reject = f.Sign() < 0
		case "receiver_negative":
			reject = t.Sign() < 0
		case "insufficient_balance":
			reject = f.Cmp(a) < 0
		case "same_account":
			reject = same
		case "receiver_upper_bound":
			reject = t.Cmp(signedWrap(new(big.Int).Sub(high, a), bits)) > 0
		default:
			r.RejectedBy = "UNKNOWN_GUARD"
			return r
		}
		if reject {
			r.RejectedBy = g.kind
			r.TotalAfter = r.TotalBefore
			return r
		}
	}
	r.Allows = true
	exactF, exactT := new(big.Int).Sub(f, a), new(big.Int).Add(t, a)
	afterF, afterT := signedWrap(exactF, bits), signedWrap(exactT, bits)
	r.FromAfter, r.ToAfter = afterF.String(), afterT.String()
	r.Wrap = afterF.Cmp(exactF) != 0 || afterT.Cmp(exactT) != 0
	if same {
		if len(k.writeOrder) == 2 && k.writeOrder[1] == "sender" {
			r.TotalAfter = afterF.String()
		} else {
			r.TotalAfter = afterT.String()
		}
	} else {
		r.TotalAfter = new(big.Int).Add(afterF, afterT).String()
	}
	return r
}

func (k *transferKernel) fullyGuarded() bool {
	flags := map[string]bool{}
	for _, g := range k.guards {
		if g.kind == "amount_below" && g.value >= 0 {
			flags["nonnegative_amount"] = true
		}
		flags[g.kind] = true
	}
	return flags["nonnegative_amount"] && flags["receiver_negative"] && flags["insufficient_balance"] && flags["same_account"] && flags["receiver_upper_bound"]
}

func (k *transferKernel) examples() []TransferCase {
	out := []TransferCase{}
	for _, bits := range []int{32, 64} {
		_, high := signedBounds(bits)
		cases := []struct {
			from, to, amount string
			same             bool
		}{
			{"20", "40", "10", false},
			{"20", "40", "-10", false},
			{"-200", "40", "-100", false},
			{"100", new(big.Int).Sub(high, big.NewInt(5)).String(), "10", false},
			{high.String(), "20", "-1", false},
			{"100", "100", "10", true},
			{"100", "100", "0", true},
		}
		for _, c := range cases {
			if !k.keysAlwaysAlias || c.same {
				out = append(out, k.evaluate(bits, c.from, c.to, c.amount, c.same))
			}
		}
	}
	return out
}
