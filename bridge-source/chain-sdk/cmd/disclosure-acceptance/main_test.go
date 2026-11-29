package main

import (
	"chainmaker.org/chainmaker/pb-go/v2/common"
	"errors"
	"testing"
)

func fixture() (*common.TransactionInfo, *common.BlockInfo) {
	tx := &common.Transaction{Payload: &common.Payload{TxId: "a", ChainId: "chain1", ContractName: target, Method: "anchorReport"}, Result: &common.Result{Code: common.TxStatusCode_SUCCESS, ContractResult: &common.ContractResult{}}}
	return &common.TransactionInfo{Transaction: tx, BlockHeight: 34, TxIndex: 0}, &common.BlockInfo{Block: &common.Block{Header: &common.BlockHeader{ChainId: "chain1", BlockHeight: 34, BlockHash: []byte{1}}, Txs: []*common.Transaction{tx}}}
}
func TestEvidenceBoundaries(t *testing.T) {
	cases := []struct {
		name   string
		change func(*common.TransactionInfo, *common.BlockInfo)
	}{
		{"wrong-chain", func(i *common.TransactionInfo, b *common.BlockInfo) { i.Transaction.Payload.ChainId = "other" }},
		{"wrong-contract", func(i *common.TransactionInfo, b *common.BlockInfo) {
			i.Transaction.Payload.ContractName = "audit_byns_v01"
		}},
		{"wrong-method", func(i *common.TransactionInfo, b *common.BlockInfo) { i.Transaction.Payload.Method = "whoAmI" }},
		{"wrong-id", func(i *common.TransactionInfo, b *common.BlockInfo) { i.Transaction.Payload.TxId = "b" }},
		{"wrong-height", func(i *common.TransactionInfo, b *common.BlockInfo) { b.Block.Header.BlockHeight++ }},
		{"wrong-index", func(i *common.TransactionInfo, b *common.BlockInfo) { i.TxIndex = 1 }},
		{"missing-hash", func(i *common.TransactionInfo, b *common.BlockInfo) { b.Block.Header.BlockHash = nil }},
		{"altered-execution", func(i *common.TransactionInfo, b *common.BlockInfo) {
			b.Block.Txs[0] = &common.Transaction{Payload: i.Transaction.Payload, Result: &common.Result{Code: common.TxStatusCode_CONTRACT_FAIL}}
		}},
		{"duplicate-params", func(i *common.TransactionInfo, b *common.BlockInfo) {
			i.Transaction.Payload.Parameters = []*common.KeyValuePair{{Key: "payload"}, {Key: "payload"}}
		}},
	}
	i, b := fixture()
	if _, e := evidence(i, b, "a", target, "anchorReport"); e != nil {
		t.Fatal(e)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			i, b := fixture()
			c.change(i, b)
			if _, e := evidence(i, b, "a", target, "anchorReport"); e == nil {
				t.Fatal("accepted mismatched proof")
			}
		})
	}
	t.Run("committed-rejection-retained", func(t *testing.T) {
		i, b := fixture()
		i.Transaction.Result.Code = common.TxStatusCode_CONTRACT_FAIL
		if _, e := evidence(i, b, "a", target, "anchorReport"); e != nil {
			t.Fatal(e)
		}
	})
}

func TestTransactionNotFound(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("QUERY_CONTRACT failed, no such transaction, chainId:chain1"), true},
		{errors.New("QUERY_CONTRACT failed, no such transaction"), true},
		{errors.New("QUERY_CONTRACT failed, txStatusCode:4, resultCode:1, contractName[CHAIN_QUERY] method[GET_TX_BY_TX_ID] txType[QUERY_CONTRACT], no such transaction, chainId:chain1"), true},
		{errors.New("QUERY_CONTRACT failed, rpc error: code = Unavailable"), false},
		{errors.New("QUERY_CONTRACT failed, no such transaction, chainId:other"), false},
		{errors.New("ARCHIVED_TX"), false},
	} {
		if got := transactionNotFound(tc.err); got != tc.want {
			t.Errorf("transactionNotFound(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
