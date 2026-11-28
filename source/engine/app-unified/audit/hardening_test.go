package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func categoryCount(s Snapshot, category string) int {
	n := 0
	for _, f := range Scan(s).Findings {
		if f.Category == category {
			n++
		}
		if err := ValidateEvidence(s, f.Evidence); err != nil {
			panic(err)
		}
	}
	return n
}

func TestOrderedNumericGuardBoundaries(t *testing.T) {
	for _, c := range []struct {
		name, checks, suffix string
		want                 int
	}{
		{"or", "if age<1||age>150{return fmt.Errorf(\"range\")}", "", 0},
		{"reversed", "if 1>age||150<age{return fmt.Errorf(\"range\")}", "", 0},
		{"separate", "if age<1{return fmt.Errorf(\"low\")};if age>150{return fmt.Errorf(\"high\")}", "", 0},
		{"parentheses", "if (1>age)||(age>150){return fmt.Errorf(\"range\")}", "", 0},
		{"and cannot reject both", "if age<1&&age>150{return fmt.Errorf(\"range\")}", "", 1},
		{"only low", "if age<1{return fmt.Errorf(\"low\")}", "", 1},
		{"wrong upper", "if age<1||age>151{return fmt.Errorf(\"range\")}", "", 1},
		{"condition side effect", "if age<1||mutate(&age){return fmt.Errorf(\"range\")}", "", 1},
		{"failure return side effect", "if age<1||age>150{return writeHelper()}", "", 1},
		{"success return is not rejection", "if age<1||age>150{return nil}", "", 1},
		{"checks followed by reassignment", "if age<1||age>150{return fmt.Errorf(\"range\")}", "age=200;", 1},
		{"unrelated shadowed object", "if flag {age:=42;if age<1||age>150{return fmt.Errorf(\"range\")}}", "", 1},
		{"write before check", "_=sdk.Instance.PutState(\"a\",\"b\",raw);if age<1||age>150{return fmt.Errorf(\"range\")}", "", 1},
		{"unknown call after check", "if age<1||age>150{return fmt.Errorf(\"range\")}", "inspect(&age);", 1},
		{"closure write is not immediate protection", "if age<1||age>150{return fmt.Errorf(\"range\")}", "later:=func(){_=sdk.Instance.PutState(\"a\",\"b\",raw)};_=later;age=200;", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := fixture(t, `package p;import("strconv";"fmt";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk");func f(raw string)error{age,err:=strconv.Atoi(raw);if err!=nil{return err};`+c.checks+`;`+c.suffix+`return sdk.Instance.PutState("a","b",strconv.Itoa(age))}`, `{"numeric_ranges":{"age":{"min":1,"max":150}}}`)
			if got := categoryCount(s, "CM-G05"); got != c.want {
				t.Fatalf("got %d want %d", got, c.want)
			}
		})
	}
	for _, body := range []string{
		`age,err:=strconv.Atoi(raw);if err!=nil{return nil};if age<1||age>150{return fmt.Errorf("range")}`,
		`age,err:=strconv.Atoi(raw);if err!=nil{return effect(err.Error())};if age<1||age>150{return fmt.Errorf("range")}`,
	} {
		s := fixture(t, `package p;import("strconv";"fmt");func f(raw string)error{`+body+`;return nil}`, `{"numeric_ranges":{"age":{"min":1,"max":150}}}`)
		if categoryCount(s, "CM-G05") != 1 {
			t.Fatal("ineffective parse failure branch accepted")
		}
	}
}

func TestFloatRangeNeedsNaNRejection(t *testing.T) {
	for _, c := range []struct {
		name, condition string
		want            int
	}{
		{"missing NaN", "amount<1||amount>500", 1},
		{"explicit NaN", "math.IsNaN(amount)||amount<1||500<amount", 0},
		{"self inequality", "amount!=amount||amount<1||amount>500", 0},
		{"conditional NaN", "math.IsNaN(amount)&&flag||amount<1||amount>500", 1},
		{"fake NaN helper", "isNaN(amount)||amount<1||amount>500", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := fixture(t, `package p;import("strconv";"fmt";"math");func f(raw string)error{amount,err:=strconv.ParseFloat(raw,64);if err!=nil{return err};if `+c.condition+`{return fmt.Errorf("range")};return nil}`, `{"numeric_ranges":{"amount":{"min":1,"max":500}}}`)
			if got := categoryCount(s, "CM-G05"); got != c.want {
				t.Fatalf("got %d want %d", got, c.want)
			}
		})
	}
}

func TestAliasesGlobalsAndErrorDiscardBoundaries(t *testing.T) {
	for _, c := range []struct {
		name, source, category string
		want                   int
	}{
		{"stable alias", `package p;import "time";func f(){clock:=time.Now;_=clock()}`, "CM-G01", 1},
		{"reassigned alias", `package p;import "time";func f(){clock:=time.Now;clock=func()time.Time{return time.Unix(0,0)};_=clock()}`, "CM-G01", 0},
		{"escaped alias", `package p;import "time";func f(){clock:=time.Now;mutate(&clock);_=clock()}`, "CM-G01", 0},
		{"same name local function", `package p;import "time";func f(){clock:=func()time.Time{return time.Unix(0,0)};_=clock()}`, "CM-G01", 0},
		{"lookup environment", `package p;import "os";func f(){_,_=os.LookupEnv("x")}`, "CM-G02", 1},
		{"global delete", `package p;var cache=map[string]int{};func f(){delete(cache,"x")}`, "CM-G03", 1},
		{"local delete", `package p;var cache=map[string]int{};func f(){cache:=map[string]int{};delete(cache,"x")}`, "CM-G03", 0},
		{"discarded state error", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f(){err:=sdk.Instance.PutState("a","b","c");_=err}`, "CM-G04", 1},
		{"blank then actual handling", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f()error{err:=sdk.Instance.PutState("a","b","c");_=err;return err}`, "CM-G04", 0},
		{"earlier closure captures error", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f(){var err error;later:=func(){handle(err)};err=sdk.Instance.PutState("a","b","c");_=err;later()}`, "CM-G04", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := categoryCount(fixture(t, c.source, ""), c.category); got != c.want {
				t.Fatalf("got %d want %d", got, c.want)
			}
		})
	}
	for _, local := range []bool{false, true} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "state.go"), []byte("package p;var sequence int"), 0600)
		body := "sequence++;return sequence"
		want := 1
		if local {
			body = "sequence:=0;sequence++;return sequence"
			want = 0
		}
		os.WriteFile(filepath.Join(dir, "main.go"), []byte("package p;func f()int{"+body+"}"), 0600)
		s, err := SnapshotDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := categoryCount(s, "CM-G03"); got != want {
			t.Fatalf("cross-file shadow=%v got %d want %d", local, got, want)
		}
	}
}

func TestGuardImplementationAndHelperBoundaries(t *testing.T) {
	for _, c := range []struct {
		name, source string
		want         int
	}{
		{"always nil", `func guard()error{return nil};func f()error{if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")}`, 1},
		{"caller compares caller", `func guard()error{args:=sdk.Instance.GetArgs();if string(args["sender"])!=string(args["owner"]){return fmt.Errorf("denied")};return nil};func f()error{if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")}`, 1},
		{"receiver guard", `type Contract struct{};func(c *Contract)guard()error{sender,e:=sdk.Instance.GetSenderPk();if e!=nil{return e};if sender!="owner"{return fmt.Errorf("denied")};return nil};func(c *Contract)f()error{if err:=c.guard();err!=nil{return err};return sdk.Instance.DelState("a","b")}`, 0},
		{"different receiver", `type Contract struct{};func(c *Contract)guard()error{return check()};func(c *Contract)f()error{other:=new(Contract);if err:=other.guard();err!=nil{return err};return sdk.Instance.DelState("a","b")}`, 1},
		{"pure helper", `func load()map[string][]byte{return sdk.Instance.GetArgs()};func f()error{args:=load();_=args;if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")}`, 0},
		{"effectful helper", `func load()map[string][]byte{_=sdk.Instance.DelState("a","b");return sdk.Instance.GetArgs()};func f()error{args:=load();_=args;if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")}`, 1},
		{"recursive helper", `func load()map[string][]byte{return load()};func f()error{args:=load();_=args;if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")}`, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := fixture(t, `package p;import("fmt";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk");`+c.source, `{"protected_methods":{"f":"guard"}}`)
			if got := categoryCount(s, "CM-G06"); got != c.want {
				t.Fatalf("got %d want %d", got, c.want)
			}
		})
	}
}
