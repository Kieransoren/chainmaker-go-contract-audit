package audit

import (
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestWithdrawalAdviceRecordedReplay(t *testing.T) {
 root:=filepath.Join("testdata","withdrawal-advice","source")
 raw,err:=os.ReadFile(filepath.Join("testdata","withdrawal-advice","responses.json"));if err!=nil{t.Fatal(err)}
 var fixture struct {SourceDigest string `json:"source_digest"`; Responses []struct {Stage,Raw,SHA string} `json:"responses"`}
 if err=json.Unmarshal(raw,&fixture);err!=nil||len(fixture.Responses)!=3{t.Fatal("fixture",err)}
 snapshot,err:=SnapshotDir(root);if err!=nil||snapshot.Digest!=fixture.SourceDigest{t.Fatal("source changed",err)}
 for _,r:=range fixture.Responses {if Hash([]byte(r.Raw))!=r.SHA{t.Fatal("response changed")}}
 for _,variant:=range []string{"recorded-withdraw","keep-accept","keep-revise","wrong-sdk-basis","foreign-id","withdraw-with-patch"} {
  t.Run(variant,func(t *testing.T){
   calls:=0
   caller:=func(_ context.Context,_ ModelConfig,p string,input,output interface{})(Usage,error){
    if calls>=len(fixture.Responses){t.Fatal("extra provider call")};record:=fixture.Responses[calls];calls++
    if (calls==1)!=(p==discoveryContract){t.Fatal("unexpected stage")}
    if err:=json.Unmarshal([]byte(record.Raw),output);err!=nil{t.Fatal(err)}
    if calls==3{
     d:=&output.(*ReviewOutput).Decisions[0]
     switch variant {
     case "keep-accept": d.Disposition="accept";d.Basis="该候选包含包级变量写入，需要保留风险核验。"
     case "keep-revise": d.Disposition="revise";d.Basis="该候选包含包级变量写入，需要保留风险核验。";bad:="删除包级变量 memo，保留原render函数体。";d.Patch=&ReviewPatch{Suggestion:&bad}
     case "wrong-sdk-basis":d.Basis="chain.Instance.DoesNotExist() 已证明该路径无风险。"
     case "foreign-id":d.ID="candidate-not-in-source"
     case "withdraw-with-patch":s:="删除memo。";d.Patch=&ReviewPatch{Suggestion:&s}
     }
    }
    return Usage{Requests:1,InputTokens:10,OutputTokens:10,CostKnownUSD:true},nil
   }
   store:=Store{Root:t.TempDir()}
   r,err:=runUnified(context.Background(),store,Request{Path:root,Project:variant,Mode:"audit",Model:qualityTestConfig()},caller)
   if err!=nil||r.Quality==nil||calls!=3||len(r.Quality.Candidates)!=1{t.Fatalf("pipeline err=%v calls=%d",err,calls)}
   q:=r.Quality;candidate:=q.Candidates[0]
   if q.ReviewRepair==nil {t.Fatal("missing original repair history")}
   if !strings.Contains(string(JSON(q)),adviceDeletionCode)||!strings.Contains(candidate.Draft.Suggestion,"memo") {t.Fatal("original failed advice erased")}
   if variant=="recorded-withdraw" {
    if q.Execution!="COMPLETE"||len(r.Findings)!=0||candidate.Disposition!="withdraw"||len(candidate.Checks)!=0{t.Fatalf("withdraw blocked execution=%s finding=%d disposition=%s checks=%v",q.Execution,len(r.Findings),candidate.Disposition,candidate.Checks)}
    if q.ReviewRepair.Status!="PASSED_HOST_CHECKS_REVIEW_REQUIRED"||q.ReviewRepair.Output.Decisions[0].Basis!=candidate.Basis {t.Fatal("withdraw history lost")}
   } else {
    if q.Execution!="PARTIAL"||len(r.Findings)!=1||candidate.Disposition!="unresolved" {t.Fatalf("invalid decision accepted %s",JSON(q))}
    if variant=="keep-accept"&&!strings.Contains(q.ReviewRepair.Error,"REPAIR_REQUIRED_PATCH_FIELD_MISSING"){t.Fatal("required-field gate bypassed",q.ReviewRepair.Error)}
    if variant=="keep-revise"&&!strings.Contains(q.ReviewRepair.Error,adviceDeletionCode){t.Fatal("retained advice bypassed",q.ReviewRepair.Error)}
   }
   loaded,_,err:=store.Load(r.ID);if err!=nil||loaded.Quality.SourceExecuted||loaded.Quality.Semantics!="UNREVIEWED"||loaded.Quality.FixVerification!="NOT_TESTED"||loaded.Gate!="REVIEW_REQUIRED"{t.Fatal("scope or persistence",err)}
   if string(JSON(loaded.Quality.ReviewRepair))!=string(JSON(q.ReviewRepair)){t.Fatal("history changed on reload")}
  })
 }
}
