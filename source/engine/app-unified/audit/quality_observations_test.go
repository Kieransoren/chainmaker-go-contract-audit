package audit

import (
	"strings"
	"testing"
)

func observationFinding(t *testing.T, source, policy, category string) (Snapshot, Finding) {
	t.Helper()
	s := fixture(t, source, policy)
	for _, f := range s.Manifest.Files {
		if strings.HasSuffix(f.Path, ".go") {
			start := strings.Index(string(f.Data), "func saveEntry")
			if start < 0 {
				t.Fatal("missing test function")
			}
			end := len(f.Data)
			return s, Finding{Category: category, Evidence: Evidence{File: f.Path, Start: start, End: end, StartLine: strings.Count(string(f.Data[:start]), "\n") + 1, EndLine: strings.Count(string(f.Data[:end]), "\n") + 1, Quote: string(f.Data[start:end])}, Suggestion: "检查错误"}
		}
	}
	t.Fatal("missing source")
	return Snapshot{}, Finding{}
}

func TestMapOverwriteObservationIsObjectAndKeyBound(t *testing.T) {
	prefix := "package p\nimport cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\nvar cache=map[string]string{}\n"
	for _, item := range []struct {
		body string
		want bool
	}{
		{"cache[\"k\"]=raw;return cm.Success([]byte(cache[\"k\"]))", true},
		{"cache[\"other\"]=raw;return cm.Success([]byte(cache[\"k\"]))", false},
		{"cache[\"k\"]=raw;unknown();return cm.Success([]byte(cache[\"k\"]))", false},
	} {
		source := prefix + "func saveEntry(raw string)any{" + item.body + "}"
		s, f := observationFinding(t, source, "", "CM-G03")
		observations := sourceObservations(s)
		found := false
		for _, o := range observations {
			if o.Code == "CURRENT_ARGUMENT_OVERWRITES_MAP_SLOT_BEFORE_RETURN" {
				found = true
			}
		}
		if found != item.want {
			t.Fatal("unsupported map shape asserted", found, item.want)
		}
		if item.want {
			f.Reason = "可能受同进程先前调用影响"
			if len(contradictoryProse(s, f)) == 0 {
				t.Fatal("unsupported old-call claim accepted")
			}
			f.Reason = "当前入参先覆盖该键，不能证明先前调用影响本次顺序返回"
			if len(contradictoryProse(s, f)) != 0 {
				t.Fatal("qualified statement rejected")
			}
		}
	}
}

func TestBeforeGuardObservationDoesNotClaimCommittedState(t *testing.T) {
	source := "package p\nimport cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\nfunc write(v string)error{return cm.Instance.PutState(\"k\",\"f\",v)}\nfunc verifySigner()error{return nil}\nfunc saveEntry(raw string){if e:=write(raw);e!=nil{return};if e:=verifySigner();e!=nil{return}}"
	s, f := observationFinding(t, source, `{"protected_methods":{"saveEntry":"verifySigner"}}`, "CM-G06")
	f.Reason = "未经授权调用已经完成账本写入，写入已发生"
	if len(contradictoryProse(s, f)) == 0 {
		t.Fatal("unobserved commit claim accepted")
	}
	f.Reason = "源码中的状态接口调用先于鉴权，实际提交或回滚结果未知"
	if len(contradictoryProse(s, f)) != 0 {
		t.Fatal("source-order observation rejected")
	}
}

func TestNumericPolicyDoesNotEnableAuthorizationCategory(t *testing.T) {
	s := fixture(t, "package p\nfunc f(){}", `{"numeric_ranges":{"units":{"min":1,"max":9}}}`)
	data := sourceInput(&unifiedSession{source: s, r: Report{Quality: &QualityReport{}}})
	enabled := data["enabled_categories"].([]string)
	if strings.Contains(strings.Join(enabled, ","), "CM-G06") {
		t.Fatal("numeric policy enabled caller authorization category")
	}
}

func TestReadOnlyPreparationBeforeGuardDoesNotImplyWriteBeforeGuard(t *testing.T) {
	source := "package p\nimport cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\nfunc read()(string,error){return cm.Instance.GetState(\"k\",\"f\")}\nfunc verifySigner()error{return nil}\nfunc saveEntry(){_,_=read();if e:=verifySigner();e!=nil{return};_=cm.Instance.PutState(\"k\",\"f\",\"v\")}"
	s := fixture(t, source, `{"protected_methods":{"saveEntry":"verifySigner"}}`)
	for _, o := range sourceObservations(s) {
		if o.Code == "STATE_API_SYNTACTICALLY_BEFORE_DECLARED_GUARD" {
			t.Fatal("read-only preparation treated as protected write")
		}
	}
}

func TestSDKReplacementDoesNotBorrowTrustedInterface(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nfunc f(){}\n")
	if e := AtomicWrite(dir+"/go.mod", []byte("module p\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./other-sdk\n")); e != nil {
		t.Fatal(e)
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	ref := sdkReference(s)
	if ref.Status != "SDK_REPLACEMENT_NOT_VERIFIED" || len(ref.Methods) > 0 {
		t.Fatal("unverified replacement borrowed trusted API", ref.Status)
	}
}
