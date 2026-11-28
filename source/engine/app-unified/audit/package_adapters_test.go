package audit

import (
	"strings"
	"testing"
)

func TestLocalAdapterBindingRequiresMatchingInterfaceAndUnmodifiedField(t *testing.T) {
	const caller = `package main
import (
 "app/service"
 "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)
type adapter struct { client sdk.SDKInterface }
func (a adapter) Get(key, field string) ([]byte, error) { return a.client.GetStateByte(key, field) }
func (a adapter) Put(key, field string, value []byte) error { return a.client.PutStateByte(key, field, value) }
func save(data []byte) error {
 s := service.New(adapter{client: sdk.Instance})
 return s.Save(data)
}
`
	const target = `package service
type Store interface { Get(string, string) ([]byte, error); Put(string, string, []byte) error }
type Service struct { store Store }
func New(s Store) *Service { return &Service{store: s} }
func (s *Service) Save(data []byte) error { return s.write(data) }
func (s *Service) write(data []byte) error { return s.store.Put("record", "latest", data) }
`
	sdk := &PackageSDKInterface{InterfaceSHA: sdkInterface240SHA, Methods: map[string]string{"PutStateByte": "PutStateByte(string, string, []byte) error"}}
	check := func(caller, target string) []PackageAdapterBinding {
		from := parsePackageSyntax([]File{{Path: "main.go", Data: []byte(caller)}})
		pkg := parsePackageSyntax([]File{{Path: "service/service.go", Data: []byte(target)}})
		_, adapters := localCallBindings("app", from, map[string]packageSyntax{"service": pkg}, sdk)
		return adapters
	}
	rows := check(caller, target)
	if len(rows) != 1 || rows[0].HelperCall == nil || rows[0].SDKForward == nil || rows[0].SDKForward.Method != "PutStateByte" {
		t.Fatalf("expected the selected SDK write adapter, got %+v", rows)
	}
	if rows := check(caller, target+"\nfunc Reset(s *Service) { s.store = nil }\n"); len(rows) != 0 {
		t.Fatal("accepted a replaceable interface slot", rows)
	}
	if rows := check(strings.Replace(caller, "return s.Save(data)", "s = service.New(adapter{})\n return s.Save(data)", 1), target); len(rows) != 0 {
		t.Fatal("accepted the old constructor after receiver reassignment", rows)
	}
	if rows := check(strings.Replace(caller, "(a adapter) Get", "(a *adapter) Get", 1), target); len(rows) != 0 {
		t.Fatal("accepted an incomplete method set on a value", rows)
	}
	if rows := check(strings.Replace(caller, "PutStateByte(key, field, value)", `PutStateByte("override", field, value)`, 1), target); len(rows) != 1 || rows[0].SDKForward != nil {
		t.Fatal("accepted a changed argument as transparent SDK forwarding", rows)
	}
}
