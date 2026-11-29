package main

import (
 "byns/audit/audit"
 "byns/audit/registry"
 "bytes"
 "context"
 "encoding/json"
 "fmt"
 "os"
 "strings"
 "testing"
)

type compatibilityFixtureR01 struct{Path string `json:"path"`;SHA string `json:"sha256"`;ID string `json:"report_id"`}
type compatibilityLedgerR01 struct{anchor registry.Anchor;queries int}
func(l *compatibilityLedgerR01)Name()string{return "chainmaker-sdk"}
func(l *compatibilityLedgerR01)Query(_ context.Context,id string)(registry.Anchor,error){l.queries++;if id!=l.anchor.ReportID{return registry.Anchor{},fmt.Errorf("NOT_FOUND")};return l.anchor,nil}
func(l *compatibilityLedgerR01)Submit(context.Context,registry.Anchor)(registry.Anchor,error){panic("READ_ONLY_COMPATIBILITY_TEST_MUST_NOT_SUBMIT")}
func fixtureReportsR01(t *testing.T)[]compatibilityFixtureR01{
 t.Helper();p:=os.Getenv("AUDIT_BRIDGE_REPORT_FIXTURES");if p==""{t.Skip("explicit frozen real-report corpus required")}
 raw,e:=os.ReadFile(p);var cases []compatibilityFixtureR01
 if e!=nil||json.Unmarshal(raw,&cases)!=nil||len(cases)!=18{t.Fatal("frozen16 AI plus current-offline plus historical-legacy required",e)}
 return cases
}
func fixtureLedgerR01(t *testing.T,c compatibilityFixtureR01)([]byte,*compatibilityLedgerR01){
 t.Helper();raw,e:=os.ReadFile(c.Path);if e!=nil||audit.Hash(raw)!=c.SHA{t.Fatal("fixture raw pin changed",e)}
 var r audit.Report;if json.Unmarshal(raw,&r)!=nil||r.ID!=c.ID{t.Fatal("fixture identity")}
 return raw,&compatibilityLedgerR01{anchor:registry.Anchor{ReportID:r.ID,ReportHash:audit.Hash(raw),SourceDigest:r.SourceDigest,RulesetID:r.RulesetID,RulesetVersion:r.RulesetVersion,RuleDigest:r.RuleDigest,Schema:r.Schema,AnalysisStatus:r.AnalysisStatus,TxID:"fixture-read-only"}}
}
func TestActualFrozenAIReportCompatibilityR01(t *testing.T){
 for i,c:=range fixtureReportsR01(t){t.Run(fmt.Sprint(i),func(t *testing.T){raw,l:=fixtureLedgerR01(t,c);v:=audit.Verify(context.Background(),raw,c.ID,l);if v.Status!="MATCH"||l.queries!=1{t.Fatalf("frozen report rejected: status=%s queries=%d message=%s",v.Status,l.queries,v.Message)}})}
}
func TestActualReportIntegrityControlsRemainStrictR01(t *testing.T){
 for i,c:=range fixtureReportsR01(t){
  for _,variant:=range []string{"bytes","manifest","wrong-id","unknown-field","trailing-json","oversize","schema"}{t.Run(fmt.Sprintf("%d/%s",i,variant),func(t *testing.T){
   raw,l:=fixtureLedgerR01(t,c);id:=c.ID;want:="INVALID";queries:=0
   switch variant{
   case "bytes":raw=append(append([]byte{},raw...),' ');want="MISMATCH";queries=1
   case "wrong-id":id=strings.Repeat("f",32);if id==c.ID{id=strings.Repeat("a",32)}
   case "trailing-json":raw=append(raw,[]byte("{}")...)
   case "oversize":raw=bytes.Repeat([]byte(" "),2*1024*1024+1)
   default:
    var obj map[string]interface{};if json.Unmarshal(raw,&obj)!=nil{t.Fatal("fixture")}
    switch variant{case "manifest":obj["source_digest"]=strings.Repeat("0",64);case "unknown-field":obj["undeclared_bridge_extension_r01"]=true;case "schema":obj["schema_version"]="999"}
    raw=audit.JSON(obj)
   }
   v:=audit.Verify(context.Background(),raw,id,l);if v.Status!=want||l.queries!=queries{t.Fatalf("strict control %s accepted/misrouted: %s queries=%d",variant,v.Status,l.queries)}
  })}
 }
}
