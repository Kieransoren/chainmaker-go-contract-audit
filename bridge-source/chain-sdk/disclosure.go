package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"regexp"

	"byns/audit/audit"
	"byns/audit/registry"
	"chainmaker.org/chainmaker/pb-go/v2/common"
)

var disclosureDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

type disclosureEvidenceRequest struct {
	ID    string                   `json:"id"`
	Event registry.DisclosureEvent `json:"event"`
}

func (b bridge) lookupDisclosure(id string) ([]byte, error) {
	if !disclosureDigest.MatchString(id) {
		return nil, errors.New("INVALID_DISCLOSURE_ID")
	}
	return b.query("getDisclosure", registry.Request{ID: id})
}

func (b bridge) disclosureEvidence(q disclosureEvidenceRequest) (audit.ChainEvidence, error) {
	var proof audit.ChainEvidence
	if !disclosureDigest.MatchString(q.ID) || !disclosureDigest.MatchString(q.Event.TxID) {
		return proof, errors.New("INVALID_DISCLOSURE_EVIDENCE_REQUEST")
	}
	method := "advanceDisclosure"
	if q.Event.State == registry.Registered {
		method = "registerDisclosure"
	}
	info, err := b.client.GetTxByTxId(q.Event.TxID)
	if err != nil || info == nil || info.Transaction == nil || info.Transaction.Payload == nil || info.Transaction.Result == nil {
		return proof, errors.New("TRANSACTION_EVIDENCE_UNAVAILABLE")
	}
	tx := info.Transaction
	if tx.Payload.TxId != q.Event.TxID || tx.Payload.ContractName != b.contract || tx.Payload.Method != method ||
		tx.Result.Code != common.TxStatusCode_SUCCESS || tx.Result.ContractResult == nil || tx.Result.ContractResult.Code != 0 {
		return proof, errors.New("DISCLOSURE_TRANSACTION_MISMATCH")
	}
	var record registry.Disclosure
	if registry.Decode(tx.Result.ContractResult.Result, &record) != nil || record.ID != q.ID || len(record.Events) == 0 ||
		record.Events[len(record.Events)-1] != q.Event {
		return proof, errors.New("DISCLOSURE_EVENT_RECEIPT_MISMATCH")
	}
	block, err := b.client.GetBlockByHeight(info.BlockHeight, false)
	if err != nil || block == nil || block.Block == nil || block.Block.Header == nil ||
		uint64(info.TxIndex) >= uint64(len(block.Block.Txs)) || block.Block.Txs[info.TxIndex] == nil {
		return proof, errors.New("BLOCK_UNAVAILABLE")
	}
	header := block.Block.Header
	indexed := block.Block.Txs[info.TxIndex]
	txBytes, txErr := tx.Marshal()
	indexedBytes, indexedErr := indexed.Marshal()
	if txErr != nil || indexedErr != nil || !bytes.Equal(txBytes, indexedBytes) ||
		header.BlockHeight != info.BlockHeight || len(header.BlockHash) != 32 || header.ChainId != tx.Payload.ChainId {
		return proof, errors.New("BLOCK_LINK_MISMATCH")
	}
	return audit.ChainEvidence{ChainID: header.ChainId, Contract: b.contract, TxID: q.Event.TxID,
		BlockHeight: header.BlockHeight, BlockHash: hex.EncodeToString(header.BlockHash),
		BlockTimestamp: header.BlockTimestamp, ConfirmedAt: audit.Now()}, nil
}
