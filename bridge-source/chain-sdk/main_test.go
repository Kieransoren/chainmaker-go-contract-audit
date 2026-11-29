package main

import (
	"byns/audit/audit"
	"byns/audit/registry"
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"chainmaker.org/chainmaker/pb-go/v2/common"
)

type fakeClient struct {
	fail       bool
	wrongBlock bool
	anchor     registry.Anchor
}

type rulesClient struct {
	fakeClient
	contract string
	method   string
	request  registry.Request
	calls    int
}

func (f *rulesClient) QueryContract(contract, method string, params []*common.KeyValuePair, _ int64) (*common.TxResponse, error) {
	f.calls++
	f.contract, f.method = contract, method
	if len(params) != 1 || params[0].Key != "payload" {
		return nil, fmt.Errorf("unexpected parameters")
	}
	if err := registry.Decode(params[0].Value, &f.request); err != nil {
		return nil, err
	}
	return &common.TxResponse{Code: common.TxStatusCode_SUCCESS, ContractResult: &common.ContractResult{Result: []byte(`{}`)}}, nil
}

func TestRulesQueryBindsVersionAndRejectsInvalidLabel(t *testing.T) {
	client := &rulesClient{}
	b := bridge{client: client, contract: "audit_test"}
	for _, version := range []string{audit.RuleVersion, "0.3.1"} {
		_, err := b.rules(version)
		if err != nil || client.contract != "audit_test" || client.method != "getRuleSet" ||
			client.request.ID != "chainmaker-go" || client.request.Version != version {
			t.Fatal(client.request, err)
		}
	}
	if _, err := b.rules("../invalid"); err == nil || client.calls != 2 {
		t.Fatal("invalid version reached chain")
	}
}

func (f *fakeClient) QueryContract(string, string, []*common.KeyValuePair, int64) (*common.TxResponse, error) {
	raw, _ := json.Marshal(f.anchor)
	return &common.TxResponse{Code: common.TxStatusCode_SUCCESS, ContractResult: &common.ContractResult{Result: raw}}, nil
}
func (f *fakeClient) InvokeContract(string, string, string, []*common.KeyValuePair, int64, bool) (*common.TxResponse, error) {
	if f.fail {
		return nil, fmt.Errorf("network")
	}
	return &common.TxResponse{Code: common.TxStatusCode_SUCCESS, TxId: "tx-1"}, nil
}
func (f *fakeClient) GetTxByTxId(string) (*common.TransactionInfo, error) {
	return &common.TransactionInfo{BlockHeight: 9, TxIndex: 0, Transaction: &common.Transaction{Payload: &common.Payload{TxId: "tx-1", ContractName: "audit_test", Method: "anchorReport", ChainId: "test-chain"}, Result: &common.Result{Code: common.TxStatusCode_SUCCESS, ContractResult: &common.ContractResult{Result: audit.JSON(f.anchor)}}}}, nil
}
func (f *fakeClient) GetBlockByHeight(uint64, bool) (*common.BlockInfo, error) {
	tx := "tx-1"
	if f.wrongBlock {
		tx = "other"
	}
	return &common.BlockInfo{Block: &common.Block{Header: &common.BlockHeader{ChainId: "test-chain", BlockHeight: 9, BlockHash: []byte{1, 2}, BlockTimestamp: 123}, Txs: []*common.Transaction{{Payload: &common.Payload{TxId: tx}}}}}, nil
}
func TestBridgeConfirmsExecutionAndBlockLink(t *testing.T) {
	f := &fakeClient{anchor: registry.Anchor{ReportHash: "hash", TxID: "tx-1"}}
	b := bridge{client: f, contract: "audit_test"}
	a, e := b.Submit(context.Background(), registry.Anchor{ReportHash: "hash"})
	if e != nil || a.TxID != "tx-1" {
		t.Fatal(a, e)
	}
	evidence, e := b.Evidence(context.Background(), "tx-1")
	if e != nil || evidence.BlockHeight != 9 || evidence.BlockHash != "0102" {
		t.Fatal(evidence, e)
	}
	f.wrongBlock = true
	if _, e = b.Evidence(context.Background(), "tx-1"); e == nil {
		t.Fatal("wrong block accepted")
	}
	f.fail = true
	if _, e = b.Submit(context.Background(), registry.Anchor{}); e == nil {
		t.Fatal("network error reported as success")
	}
	_ = audit.EngineVersion
}
func TestBlockEvidenceBindsExactTransactionRecord(t *testing.T) {
	saved := registry.Anchor{ReportID: "original", ReportHash: "hash", TxID: "tx-1"}
	b := bridge{client: &fakeClient{anchor: saved}, contract: "audit_test"}
	if proof, err := b.evidence(saved.TxID, &saved); err != nil || proof.TxID != saved.TxID {
		t.Fatal(proof, err)
	}
	altered := saved
	altered.ReportID = "other"
	if _, err := b.evidence(saved.TxID, &altered); err == nil {
		t.Fatal("unrelated record acquired block evidence")
	}
}
func TestResultRejectsContractFailure(t *testing.T) {
	if _, e := result(&common.TxResponse{Code: common.TxStatusCode_CONTRACT_FAIL, ContractResult: &common.ContractResult{Code: 1, Message: "Fail", Result: []byte("NOT_FOUND")}}); e == nil || e.Error() != "NOT_FOUND" {
		t.Fatal("DockerGo error result not recognized", e)
	}
	if _, e := result(&common.TxResponse{Code: common.TxStatusCode_TIMEOUT, ContractResult: &common.ContractResult{Code: 1, Result: []byte("NOT_FOUND")}}); e == nil || e.Error() == "NOT_FOUND" {
		t.Fatal("transport failure permitted a write")
	}
	if _, e := result(&common.TxResponse{ContractResult: &common.ContractResult{Code: 1, Message: "NOT_FOUND"}}); e == nil || e.Error() != "NOT_FOUND" {
		t.Fatal(e)
	}
	if _, e := result(&common.TxResponse{}); e == nil {
		t.Fatal("missing contract result accepted")
	}
}
