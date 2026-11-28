package audit

import "testing"

func TestLocalPackageCallsSelectConcreteDeclarationAndBranch(t *testing.T) {
	main := File{Path: "main.go", Data: []byte(`package main
import (
 local "app/service"
 "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
)
type router struct{}
func (r *router) InvokeContract(method string) protogo.Response {
 receiver := local.New()
 switch method {
 case "put", "read":
  if method == "put" { receiver.Put() } else { receiver.Read() }
 }
 return protogo.Response{}
}
func shadow(local *router) { _ = local }
`)}
	service := File{Path: "service/core.go", Data: []byte(`package service
type Service struct{}
func New() *Service { return &Service{} }
func (s *Service) Put() { s.write() }
func (s *Service) Read() {}
func (s *Service) write() {}
`)}
	packages := map[string]packageSyntax{"service": parsePackageSyntax([]File{service})}
	from := parsePackageSyntax([]File{main})
	rows, _ := localCallBindings("app", from, packages, nil)
	if len(rows) != 3 || rows[0].Target != "New" || rows[1].Receiver != "Service" || rows[2].Receiver != "Service" {
		t.Fatalf("unexpected method selection: %+v", rows)
	}
	if len(rows[1].EntryCases) != 2 || len(rows[1].BranchTests) != 1 || rows[1].BranchTests[0].Arm != "TRUE" ||
		len(rows[2].BranchTests) != 1 || rows[2].BranchTests[0].Arm != "FALSE" || len(rows[1].ReceiverHelpers) != 1 ||
		rows[1].ReceiverHelpers[0].Call.Quote != "s.write()" {
		t.Fatal("entry routing or helper source was detached")
	}
	service.Path = "service/core_linux.go"
	packages["service"] = parsePackageSyntax([]File{service})
	if rows, _ := localCallBindings("app", from, packages, nil); len(rows) != 0 {
		t.Fatal("OS-specific declaration unexpectedly selected")
	}
	service.Path = "service/core.go"
	service.Data = []byte(`package service
type Service interface { Put(); Read() }
func New() Service { return nil }
`)
	packages["service"] = parsePackageSyntax([]File{service})
	if rows, _ := localCallBindings("app", from, packages, nil); len(rows) != 1 || rows[0].Kind != "IMPORTED_FUNCTION" {
		t.Fatal("interface constructor wrongly treated as concrete dispatch", rows)
	}
}

func TestPackageSDKInterfaceRequiresBothOfficialChecksums(t *testing.T) {
	files := []File{
		{Path: "go.mod", Data: []byte("module app\nrequire " + storeRoleSDK + " v2.4.0\n")},
		{Path: "go.sum", Data: []byte(storeRoleSDK + " v2.4.0 " + sdkModule240Sum + "\n" + storeRoleSDK + " v2.4.0/go.mod " + sdkGoMod240Sum + "\n")},
	}
	s := Snapshot{Manifest: Manifest{Files: files}}
	ref := packageSDKInterface(s)
	if ref == nil || ref.InterfaceSHA != sdkInterface240SHA || ref.Methods["GetSenderOrgId"] == "" || ref.Methods["GetSenderRole"] == "" {
		t.Fatalf("pinned interface failed: %+v", ref)
	}
	delete(ref.Methods, "GetSenderRole")
	if packageSDKInterface(s).Methods["GetSenderRole"] == "" {
		t.Fatal("caller changed shared reference")
	}
	s.Manifest.Files[1].Data = []byte(storeRoleSDK + " v2.4.0 " + sdkModule240Sum + "\n" + storeRoleSDK + " v2.4.0/go.mod h1:wrong\n")
	if packageSDKInterface(s) != nil {
		t.Fatal("accepted an incorrect go.mod checksum")
	}
}
