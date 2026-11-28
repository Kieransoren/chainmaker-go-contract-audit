package audit

import (
	"strings"
	"testing"
)

const readerApp = `package main
import (
 a "app.example/service/adapter"
 l "library.example/format"
 "chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
 "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)
type Ticket struct{worker *l.Service}
func TicketFactory()*Ticket {
 p:=a.Wrap(sdk.Instance)
 t:=&Ticket{}
 t.worker=l.Make("audit",p)
 return t
}
func main(){ t:=TicketFactory(); err:=sandbox.Start(t); if err!=nil{return} }
`
const readerProvider = `package adapter
import (
 l "library.example/format"
 s "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)
type Backend struct{ delegate s.SDKInterface }
func Wrap(p s.SDKInterface)*Backend {return &Backend{delegate:p}}
func(b Backend)Account()(l.Name,error){
 name,err:=b.delegate.Sender()
 if err!=nil{return nil,err}
 return b.parse(name)
}
func(b Backend)parse(name string)(l.Name,error){return nil,nil}
func(b Backend)Load(key string)([]byte,error){return b.delegate.GetStateFromKeyByte(key)}
`
const readerService = `package format
type Name interface { Value() string }
type Identity interface {Account()(Name,error); Reader}
type Reader interface {Load(string)([]byte,error)}
type Service struct{ identity Identity; db *Store }
type Store struct{ source Reader }
func Make(title string,in Identity)*Service {s:=&Service{identity:in,db:store(in)};return s}
func store(r Reader)*Store{return &Store{source:r}}
func(s *Service)Who()(Name,error){return s.identity.Account()}
func(s *Service)Replace(i Identity){s.identity=i}
func(s *Store)Lookup(key string)([]byte,error){return s.source.Load(key)}
`

func TestDefaultSDKReaders(t *testing.T) {
	for _, tc := range []struct {
		name, file, find, repl string
		sender, state          bool
	}{
		{"default", "", "", "", true, true},
		{"unbound launcher", "main", "sandbox.Start(t)", "elsewhere.Start(t)", false, false},
		{"different sandbox argument", "main", "sandbox.Start(t)", "sandbox.Start(other)", false, false},
		{"different SDK instance", "main", "a.Wrap(sdk.Instance)", "a.Wrap(other.Instance)", false, false},
		{"substituted adapter", "main", "t.worker=l.Make", "p=a.Wrap(other.Instance); t.worker=l.Make", false, false},
		{"substituted object", "main", "return t", "t.worker=l.Make(\"different\",other);return t", false, false},
		{"wrong argument", "main", "l.Make(\"audit\",p)", "l.Make(\"audit\",other)", false, false},
		{"other DAL initializer", "service", "db:store(in)", "db:store(other)", true, false},
		{"conditional state return", "adapter", "return b.delegate.GetStateFromKeyByte(key)", "if key==\"\" {return nil,nil};return b.delegate.GetStateFromKeyByte(key)", true, false},
		{"different key", "adapter", "GetStateFromKeyByte(key)", "GetStateFromKeyByte(\"unrelated\")", true, false},
		{"unrelated sender result", "adapter", "return b.parse(name)", "return b.parse(\"fixed\")", false, true},
		{"different interface type", "service", "Account()(Name,error)", "Account()(string,error)", false, true},
		{"unsupported SDK field type", "adapter", "delegate s.SDKInterface", "delegate other.Interface", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"main": readerApp, "adapter": readerProvider, "service": readerService}
			if tc.file != "" {
				files[tc.file] = strings.Replace(files[tc.file], tc.find, tc.repl, 1)
			}
			s := graphFixture(t, map[string]string{"service/cmd/main.go": files["main"], "service/adapter/value.go": files["adapter"], "sources/lib/value.go": files["service"]})
			var rows []DefaultReader
			for _, v := range packageViews(s) {
				rows = append(rows, v.view.defaultReads...)
			}
			count := map[string]int{}
			for _, r := range rows {
				count[r.SDKMethod]++
				if len(r.Uses) != 1 || len(r.Construction) < 7 || r.SDKSignature == "" {
					t.Fatal(r)
				}
				for _, e := range append(withStep(r.Construction, r.Interface, r.Implementation, r.Read), r.Uses...) {
					if err := ValidateEvidence(s, e); err != nil {
						t.Fatal(err)
					}
				}
				if r.SDKMethod == "Sender" && (len(r.ReplacementSites) != 1 || r.ReplacementSites[0].Quote != "s.identity=i") {
					t.Fatal("mutable identity field omitted", r)
				}
				if r.SDKMethod == "GetStateFromKeyByte" && (len(r.ReplacementSites) != 0 || len(r.Construction) < 8) {
					t.Fatal("state reader was conflated with the identity setter", r)
				}
			}
			if got := count["Sender"]; got > 1 || (got == 1) != tc.sender {
				t.Fatalf("sender=%d want=%v", got, tc.sender)
			}
			if got := count["GetStateFromKeyByte"]; got > 1 || (got == 1) != tc.state {
				t.Fatalf("state=%d want=%v", got, tc.state)
			}
		})
	}
}
