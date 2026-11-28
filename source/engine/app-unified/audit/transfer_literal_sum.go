package audit

import (
	"math/big"
	"regexp"
	"strings"
)

// Check only explicit decimal a+b=result prose, allowing mathematical sums and
// native signed 32/64-bit wrapping. No expression evaluation or source execution.
// A valid sum does not establish that these operands occur on the claimed path.
func falseLiteralIntegerSum(text string) bool {
	re := regexp.MustCompile(`(-?\d{1,40})\s*\+\s*(-?\d{1,40})\s*(?:=|得(?:到|出)?|为)\s*(-?\d{1,40})`)
	for _, clause := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("；;。\n", r) }) {
		for _, m := range re.FindAllStringSubmatch(clause, -1) {
			a, _ := new(big.Int).SetString(m[1], 10)
			b, _ := new(big.Int).SetString(m[2], 10)
			want, _ := new(big.Int).SetString(m[3], 10)
			sum := new(big.Int).Add(a, b)
			valid := sum.Cmp(want) == 0
			for _, bits := range []uint{32, 64} {
				mod := new(big.Int).Lsh(big.NewInt(1), bits)
				wrapped := new(big.Int).Mod(new(big.Int).Set(sum), mod)
				if wrapped.Bit(int(bits-1)) != 0 {
					wrapped.Sub(wrapped, mod)
				}
				valid = valid || wrapped.Cmp(want) == 0
			}
			if !valid {
				return true
			}
		}
	}
	return false
}
