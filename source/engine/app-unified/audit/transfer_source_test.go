package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const transferTestBody = `func Move()protogo.Response{
args:=sdk.Instance.GetArgs();senderKey:=string(args["sender"]);receiverKey:=string(args["receiver"])
amount,err:=strconv.Atoi(string(args["amount"]));if err!=nil{return sdk.Error(err.Error())}
SIGN
senderText,err:=sdk.Instance.GetStateFromKey(senderKey);if err!=nil{return sdk.Error(err.Error())}
senderBalance,err:=strconv.Atoi(senderText);if err!=nil{return sdk.Error(err.Error())}
receiverText,err:=sdk.Instance.GetStateFromKey(receiverKey);if err!=nil{return sdk.Error(err.Error())}
receiverBalance,err:=strconv.Atoi(receiverText);if err!=nil{return sdk.Error(err.Error())}
BOUNDS
if senderBalance<amount{return sdk.Error("insufficient")}
senderBalance-=amount;receiverBalance+=amount
WRITES
return sdk.Success([]byte("ok"))}`
const transferSenderWrite = `err=sdk.Instance.PutStateFromKey(senderKey,strconv.Itoa(senderBalance));if err!=nil{return sdk.Error(err.Error())};`
const transferReceiverWrite = `err=sdk.Instance.PutStateFromKey(receiverKey,strconv.Itoa(receiverBalance));if err!=nil{return sdk.Error(err.Error())};`

func transferTestSource(safe, reverse bool) string {
	imports := `"strconv";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"`
	sign, bounds := "", ""
	if safe {
		imports += `;"math"`
		sign = `if amount<0{return sdk.Error("negative")};if senderKey==receiverKey{return sdk.Error("same account")};`
		bounds = `if senderBalance<0||receiverBalance<0{return sdk.Error("negative balance")};if receiverBalance>math.MaxInt-amount{return sdk.Error("overflow")};`
	}
	writes := transferSenderWrite + transferReceiverWrite
	if reverse {
		writes = transferReceiverWrite + transferSenderWrite
	}
	body := strings.NewReplacer("SIGN", sign, "BOUNDS", bounds, "WRITES", writes).Replace(transferTestBody)
	return "package p\nimport(" + imports + ")\nfunc InvokeContract(method string)protogo.Response{return Move()}\n" + body
}

func transferFixture(t *testing.T, source string) Snapshot {
	t.Helper()
	dir, _ := qualityFixture(t, source)
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTransferSourceRecognizesSDKAndConditionalKeyTotals(t *testing.T) {
	for _, safe := range []bool{false, true} {
		for _, reverse := range []bool{false, true} {
			s := transferFixture(t, transferTestSource(safe, reverse))
			facts := buildTransferTraces(s)
			if len(facts) != 1 {
				t.Fatalf("missing trace safe=%v reverse=%v", safe, reverse)
			}
			f := facts[0]
			if f.FullyGuarded != safe || len(f.Cases) != 14 || ValidateEvidence(s, f.Evidence) != nil {
				t.Fatalf("invalid facts %+v", f)
			}
			negative := f.kernel.evaluate(64, "20", "40", "-10", false)
			blocked := f.kernel.evaluate(64, "-200", "40", "-100", false)
			if negative.Allows == safe || blocked.Allows {
				t.Fatalf("negative amount comparison misrepresented: %+v %+v", negative, blocked)
			}
			alias := f.kernel.evaluate(64, "100", "100", "10", true)
			if safe && alias.Allows {
				t.Fatal("same-account guard lost")
			}
			if !safe {
				want := "110"
				if reverse {
					want = "90"
				}
				if alias.TotalBefore != "100" || alias.TotalAfter != want {
					t.Fatalf("double-counted same key %+v", alias)
				}
			}
		}
	}
}

func TestTransferSourceLeavesUnprovedShapesUnknown(t *testing.T) {
	base := transferTestSource(false, false)
	for _, tc := range []struct{ name, source string }{
		{"mutation", strings.Replace(base, "senderBalance-=amount", "amount++;senderBalance-=amount", 1)},
		{"discarded write", strings.Replace(base, transferSenderWrite, `_=sdk.Instance.PutStateFromKey(senderKey,strconv.Itoa(senderBalance));`, 1)},
		{"hidden error call", strings.Replace(base, `return sdk.Error("insufficient")`, `return sdk.Error(externalEffect())`, 1)},
		{"unknown key", strings.Replace(base, `string(args["sender"])`, `"constant"`, 1)},
		{"self comparison", strings.Replace(base, "senderBalance-=amount", `if senderKey==senderKey{return sdk.Error("always")};senderBalance-=amount`, 1)},
		{"same binding used for both reads", strings.Replace(base, "GetStateFromKey(receiverKey)", "GetStateFromKey(senderKey)", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := transferFixture(t, tc.source)
			if got := buildTransferTraces(s); len(got) != 0 {
				t.Fatalf("unproved source got facts %+v", got)
			}
		})
	}
}

func TestPinnedSDKTransferSourceHasReadOnlyTrace(t *testing.T) {
	// Read only: never compile, import or run this pinned external source.
	p := filepath.Join("..", "..", "datasets-diverse", "public-slices", "970ce3faed08", "contract_transfer.go")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := transferFixture(t, string(b))
	traces := buildTransferTraces(s)
	if len(traces) != 1 || traces[0].Function != "Transfer" || traces[0].FullyGuarded {
		t.Fatalf("pinned SDK trace mismatch %+v", traces)
	}
}

func TestTransferClaimsRecomputeActualConditions(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	trace := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: trace.Evidence}
	c := TransferClaim{FactID: trace.ID, Kind: "negative_amount_path", Bits: 64, From: "20", To: "40", Amount: "-10", Allows: boolRef(true), FromAfter: "30", ToAfter: "30", Wrap: boolRef(false), TotalBefore: "60", TotalAfter: "60"}
	d := ReviewDecision{Disposition: "accept", TransferClaims: []TransferClaim{c}}
	if checks, _ := verifyTransferClaims(s, f, d); len(checks) > 0 {
		t.Fatal(checks)
	}
	for _, mutate := range []func(*TransferClaim){
		func(c *TransferClaim) { c.From = "-200"; c.Amount = "-100" },
		func(c *TransferClaim) { c.SameAccount = true },
		func(c *TransferClaim) { c.FromAfter = "31" },
		func(c *TransferClaim) { c.TotalAfter = "70" },
		func(c *TransferClaim) { c.FactID = "foreign" },
		func(c *TransferClaim) { c.Bits = 16 },
	} {
		bad := d
		bad.TransferClaims = append([]TransferClaim{}, d.TransferClaims...)
		mutate(&bad.TransferClaims[0])
		if checks, _ := verifyTransferClaims(s, f, bad); len(checks) == 0 {
			t.Fatalf("false claim accepted %+v", bad)
		}
	}
	f.Reason = "负金额总量守恒"
	f.Preconditions = "余额已读取"
	if got := transferTextChecks(s, f); len(got) != 2 {
		t.Fatal(got)
	}
	f.Preconditions = "senderBalance>=amount，两个不同账户，算术不溢出，状态读取与两次写入成功"
	if got := transferTextChecks(s, f); len(got) != 0 {
		t.Fatal(got)
	}
	safe := transferFixture(t, transferTestSource(true, false))
	st := buildTransferTraces(safe)[0]
	sf := Finding{Category: "CM-G05", Evidence: st.Evidence}
	if checks, _ := verifyTransferClaims(safe, sf, ReviewDecision{Disposition: "withdraw", TransferClaims: []TransferClaim{{FactID: st.ID, Kind: "fully_guarded_arithmetic"}}}); len(checks) > 0 {
		t.Fatal(checks)
	}
}

func TestTransferEvidenceCanUseVerifiedNumericWriteContext(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	trace := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: trace.Observations[len(trace.Observations)-1], Reason: "负金额反向移动，总量守恒", Preconditions: "senderBalance>=amount，不同账户，算术不溢出；读取及两次写入成功", Suggestion: "拒绝负金额，保留读写错误处理"}
	for _, check := range candidateChecks(s, f, sdkReference(s)) {
		if check == "CATEGORY_EVIDENCE_OPERATION_MISMATCH" {
			t.Fatal("bounded numeric write context ignored")
		}
	}
}
