// Bounded SDK acceptance driver. Every mutation requires a separately journaled plan.
package main

import (
	"chainmaker.org/chainmaker/pb-go/v2/common"
	sdk "chainmaker.org/chainmaker/sdk-go/v2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

const target = "audit_byns_disclose_r01"

type quiet struct{}

func (quiet) Debugf(string, ...interface{}) {}
func (quiet) Infof(string, ...interface{})  {}
func (quiet) Warnf(string, ...interface{})  {}
func (quiet) Errorf(string, ...interface{}) {}
func (quiet) Debug(...interface{})          {}
func (quiet) Info(...interface{})           {}
func (quiet) Warn(...interface{})           {}
func (quiet) Error(...interface{})          {}
func hash(b []byte) string                  { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func evidence(info *common.TransactionInfo, block *common.BlockInfo, id, contract, method string) (map[string]interface{}, error) {
	if info == nil || info.Transaction == nil || info.Transaction.Payload == nil || info.Transaction.Result == nil {
		return nil, fmt.Errorf("MISSING_TRANSACTION")
	}
	tx := info.Transaction
	p := tx.Payload
	if p.TxId != id || p.ChainId != "chain1" || p.ContractName != contract || p.Method != method {
		return nil, fmt.Errorf("TRANSACTION_BINDING_MISMATCH")
	}
	if block == nil || block.Block == nil || block.Block.Header == nil {
		return nil, fmt.Errorf("MISSING_BLOCK")
	}
	b := block.Block
	h := b.Header
	if h.ChainId != p.ChainId || h.BlockHeight != info.BlockHeight || len(h.BlockHash) == 0 || uint64(info.TxIndex) >= uint64(len(b.Txs)) || b.Txs[info.TxIndex] == nil || b.Txs[info.TxIndex].Payload == nil {
		return nil, fmt.Errorf("BLOCK_LINK_MISMATCH")
	}
	indexed := b.Txs[info.TxIndex]
	x, _ := tx.Marshal()
	y, _ := indexed.Marshal()
	if hash(x) != hash(y) {
		return nil, fmt.Errorf("BLOCK_TRANSACTION_MISMATCH")
	}
	params := map[string]string{}
	for _, kv := range p.Parameters {
		if kv != nil {
			if _, ok := params[kv.Key]; ok {
				return nil, fmt.Errorf("DUPLICATE_PARAMETER")
			}
			params[kv.Key] = hash(kv.Value)
		}
	}
	return map[string]interface{}{"tx_id": id, "chain_id": p.ChainId, "contract": p.ContractName, "method": p.Method, "block_height": info.BlockHeight, "block_hash": hex.EncodeToString(h.BlockHash), "block_timestamp": h.BlockTimestamp, "transaction_sha256": hash(x), "parameter_sha256": params, "execution_code": tx.Result.Code, "contract_result": tx.Result.ContractResult}, nil
}

// The pinned test chain reports this message only when the ledger has no transaction.
func transactionNotFound(err error) bool {
	if err == nil {
		return false
	}
	message := strings.TrimPrefix(err.Error(), "QUERY_CONTRACT failed, ")
	message = strings.TrimPrefix(message,
		"txStatusCode:4, resultCode:1, contractName[CHAIN_QUERY] method[GET_TX_BY_TX_ID] txType[QUERY_CONTRACT], ")
	switch message {
	case "no such transaction", "no such transaction, chainId:chain1":
		return true
	}
	return false
}

func main() { os.Exit(run()) }
func run() int {
	config := flag.String("config", "", "single-node existing credential references")
	mode := flag.String("mode", "", "inspect|query|deploy|invoke|evidence|probe")
	method := flag.String("method", "", "allowlisted registry method")
	contract := flag.String("contract", target, "registry name")
	payload := flag.String("payload", "", "frozen request JSON")
	code := flag.String("code", "", "frozen 7z package")
	digest := flag.String("sha256", "", "required package digest")
	txid := flag.String("tx-id", "", "pre-journaled transaction ID")
	allow := flag.Bool("allow-rpc", false, "explicitly authorized by frozen plan")
	flag.Parse()
	fail := func(s string) int { json.NewEncoder(os.Stdout).Encode(map[string]string{"status": s}); return 4 }
	if !*allow || *config == "" {
		return fail("RPC_DISABLED")
	}
	queries := map[string]bool{"whoAmI": true, "getRuleSet": true, "getPublisher": true, "getReport": true, "getDisclosure": true}
	writes := map[string]bool{"setPublisher": true, "registerRuleSet": true, "setRuleSetStatus": true, "anchorReport": true,
		"setDisclosureMaintainer": true, "registerDisclosure": true, "advanceDisclosure": true}
	if *contract != target && !(*mode == "query" && *method == "whoAmI" && *contract == "audit_byns_v02") {
		return fail("WRONG_CONTRACT")
	}
	if !map[string]bool{"inspect": true, "query": true, "deploy": true, "invoke": true, "evidence": true, "probe": true}[*mode] {
		return fail("WRONG_MODE")
	}
	if *mode == "query" && !queries[*method] || *mode == "invoke" && !writes[*method] {
		return fail("METHOD_DISABLED")
	}
	if *mode != "query" && *mode != "inspect" && !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(*txid) {
		return fail("TX_ID_REQUIRED")
	}
	var raw []byte
	var err error
	if (*mode == "invoke" || *mode == "query") && *method != "whoAmI" {
		raw, err = os.ReadFile(*payload)
		if err != nil || len(raw) > 8192 || !json.Valid(raw) {
			return fail("INVALID_PAYLOAD")
		}
	}
	if *mode == "deploy" {
		blob, e := os.ReadFile(*code)
		if e != nil || hash(blob) != *digest {
			return fail("PACKAGE_HASH_MISMATCH")
		}
	}
	c, e := sdk.NewChainClient(sdk.WithConfPath(*config), sdk.WithChainClientLogger(quiet{}), sdk.WithRetryLimit(0), sdk.WithEnableTxResultDispatcher(false), sdk.WithRPCClientConfig(sdk.NewRPCClientConfig(sdk.WithRPCClientMaxReceiveMessageSize(100), sdk.WithRPCClientMaxSendMessageSize(100), sdk.WithRPCClientGetTxTimeout(8), sdk.WithRPCClientSendTxTimeout(15))))
	if e != nil {
		return fail("SDK_CONFIG_FAILED")
	}
	defer c.Stop()
	out := map[string]interface{}{"mode": *mode, "tx_id": *txid, "write_requests": 0, "read_calls": 0}
	reads := 1
	emit := func(code int) int { out["read_calls"] = reads; json.NewEncoder(os.Stdout).Encode(out); return code }
	chain, err := c.GetChainConfig()
	if err != nil || chain == nil || chain.ChainId != "chain1" {
		out["status"] = "CHAIN_ID_UNCONFIRMED"
		return emit(4)
	}
	if *mode == "inspect" {
		reads++
		list, err := c.GetContractList()
		if err != nil {
			out["status"] = "NAME_CHECK_UNAVAILABLE"
			return emit(4)
		}
		out["chain_id"] = chain.ChainId
		for _, item := range list {
			if item.Name != target {
				continue
			}
			out["contract"] = item.Name
			out["runtime"] = item.RuntimeType.String()
			out["contract_version"] = item.Version
			out["contract_status"] = item.Status.String()
			out["status"] = "CANDIDATE_PRESENT"
			return emit(0)
		}
		out["status"] = "CANDIDATE_ABSENT"
		return emit(0)
	}
	kvs := []*common.KeyValuePair{{Key: "payload", Value: raw}}
	if *mode == "query" {
		if *method == "whoAmI" {
			kvs = nil
		}
		reads++
		r, e := c.QueryContract(*contract, *method, kvs, 8)
		out["response"] = r
		if e != nil {
			out["status"] = "QUERY_ERROR"
			return emit(4)
		}
		out["status"] = "QUERY_RETURNED"
		return emit(0)
	}
	expectedContract, expectedMethod := *contract, *method
	readOnlyReceipt := *mode == "evidence" || *mode == "probe"
	if *mode == "deploy" || (readOnlyReceipt && *method == "INIT_CONTRACT") {
		expectedContract, expectedMethod = "CONTRACT_MANAGE", "INIT_CONTRACT"
	}
	if !readOnlyReceipt {
		var resp *common.TxResponse
		if *mode == "deploy" {
			// Fresh name check immediately before a single creation request.
			reads++
			list, e := c.GetContractList()
			if e != nil {
				out["status"] = "NAME_CHECK_UNAVAILABLE"
				return emit(4)
			}
			for _, r := range list {
				if r.Name == target {
					out["status"] = "NAME_ALREADY_EXISTS"
					return emit(4)
				}
			}
			p, e := c.CreateContractCreatePayload(target, "1.0.0", *code, common.RuntimeType_DOCKER_GO, nil)
			if e != nil {
				return fail("CREATE_PAYLOAD_FAILED")
			}
			p.TxId = *txid
			en, e := c.SignContractManagePayload(p)
			if e != nil {
				return fail("ENDORSEMENT_FAILED")
			}
			out["write_requests"] = 1
			resp, err = c.SendContractManageRequest(p, []*common.EndorsementEntry{en}, 15, false)
		} else {
			out["write_requests"] = 1
			resp, err = c.InvokeContract(target, *method, *txid, kvs, 15, false)
		}
		out["acknowledgement"] = resp
		if err != nil {
			out["status"] = "SUBMISSION_UNKNOWN_NO_RETRY"
			return emit(4)
		}
	}
	attempts := 20
	if *mode == "probe" {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		reads++
		info, e := c.GetTxByTxId(*txid)
		if *mode == "probe" && transactionNotFound(e) {
			out["status"] = "TRANSACTION_NOT_FOUND"
			return emit(0)
		}
		if e == nil && info != nil && info.Transaction != nil && info.Transaction.Result != nil {
			reads++
			block, e := c.GetBlockByHeight(info.BlockHeight, false)
			if e != nil {
				out["status"] = "BLOCK_UNAVAILABLE"
				return emit(4)
			}
			proof, e := evidence(info, block, *txid, expectedContract, expectedMethod)
			if e != nil {
				out["status"] = e.Error()
				return emit(4)
			}
			out["evidence"] = proof
			out["status"] = "COMMITTED_RESULT_OBSERVED"
			return emit(0)
		}
		if i+1 < attempts {
			time.Sleep(time.Second)
		}
	}
	out["status"] = "COMMIT_UNKNOWN_NO_RETRY"
	return emit(4)
}
