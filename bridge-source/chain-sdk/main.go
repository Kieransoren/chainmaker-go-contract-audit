// This bridge is intentionally separate: building it is safe, executing a real
// RPC requires an explicit flag and a user-provided local config. No deployment.
package main

import (
	"byns/audit/audit"
	"byns/audit/registry"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"chainmaker.org/chainmaker/pb-go/v2/common"
	sdk "chainmaker.org/chainmaker/sdk-go/v2"
)

type chainClient interface {
	QueryContract(string, string, []*common.KeyValuePair, int64) (*common.TxResponse, error)
	InvokeContract(string, string, string, []*common.KeyValuePair, int64, bool) (*common.TxResponse, error)
	GetTxByTxId(string) (*common.TransactionInfo, error)
	GetBlockByHeight(uint64, bool) (*common.BlockInfo, error)
}
type bridge struct {
	client   chainClient
	contract string
}

func (b bridge) Evidence(_ context.Context, txID string) (audit.ChainEvidence, error) {
	return b.evidence(txID, nil)
}

func (b bridge) evidence(txID string, expected *registry.Anchor) (audit.ChainEvidence, error) {
	var evidence audit.ChainEvidence
	info, e := b.client.GetTxByTxId(txID)
	if e != nil || info == nil || info.Transaction == nil || info.Transaction.Result == nil || info.Transaction.Payload == nil {
		return evidence, fmt.Errorf("TRANSACTION_EVIDENCE_UNAVAILABLE")
	}
	tx := info.Transaction
	if tx.Payload.TxId != txID || tx.Payload.ContractName != b.contract || tx.Payload.Method != "anchorReport" || tx.Result.Code != common.TxStatusCode_SUCCESS || tx.Result.ContractResult == nil || tx.Result.ContractResult.Code != 0 {
		return evidence, fmt.Errorf("TRANSACTION_EVIDENCE_MISMATCH")
	}
	if expected != nil {
		var saved registry.Anchor
		if registry.Decode(tx.Result.ContractResult.Result, &saved) != nil || saved != *expected || saved.TxID != txID {
			return evidence, fmt.Errorf("TRANSACTION_RECORD_MISMATCH")
		}
	}
	block, e := b.client.GetBlockByHeight(info.BlockHeight, false)
	if e != nil || block == nil || block.Block == nil || block.Block.Header == nil {
		return evidence, fmt.Errorf("BLOCK_UNAVAILABLE")
	}
	h := block.Block.Header
	if h.BlockHeight != info.BlockHeight || len(h.BlockHash) == 0 || int(info.TxIndex) >= len(block.Block.Txs) || block.Block.Txs[info.TxIndex] == nil || block.Block.Txs[info.TxIndex].Payload == nil || block.Block.Txs[info.TxIndex].Payload.TxId != txID || h.ChainId != tx.Payload.ChainId {
		return evidence, fmt.Errorf("BLOCK_LINK_MISMATCH")
	}
	return audit.ChainEvidence{ChainID: h.ChainId, Contract: b.contract, TxID: txID, BlockHeight: h.BlockHeight, BlockHash: hex.EncodeToString(h.BlockHash), BlockTimestamp: h.BlockTimestamp, ConfirmedAt: audit.Now()}, nil
}

func (b bridge) Name() string { return "chainmaker-sdk" }
func result(resp *common.TxResponse) ([]byte, error) {
	if resp == nil || resp.ContractResult == nil || (resp.Code != common.TxStatusCode_SUCCESS && resp.Code != common.TxStatusCode_CONTRACT_FAIL) {
		return nil, fmt.Errorf("CHAIN_REQUEST_FAILED")
	}
	if resp.ContractResult.Code != 0 {
		msg := resp.ContractResult.Message
		// DockerGo v2.3.4 places sdk.Error text in result bytes with outer CONTRACT_FAIL.
		if code := string(resp.ContractResult.Result); map[string]bool{"NOT_FOUND": true, "FORBIDDEN": true, "CONFLICT": true, "RULE_DIGEST_MISMATCH": true, "RULESET_INACTIVE": true, "PARENT_NOT_FOUND": true, "PARENT_OWNER_MISMATCH": true, "INVALID_STAGE_ORDER": true}[code] {
			return nil, fmt.Errorf("%s", code)
		}
		if msg == "NOT_FOUND" {
			return nil, fmt.Errorf("NOT_FOUND")
		}
		return nil, fmt.Errorf("CONTRACT_REJECTED: %s", msg)
	}
	return resp.ContractResult.Result, nil
}
func (b bridge) query(method string, q registry.Request) ([]byte, error) {
	resp, e := b.client.QueryContract(b.contract, method, []*common.KeyValuePair{{Key: "payload", Value: audit.JSON(q)}}, 15)
	if e != nil {
		return nil, fmt.Errorf("CHAIN_UNAVAILABLE")
	}
	return result(resp)
}
func (b bridge) Query(_ context.Context, id string) (registry.Anchor, error) {
	raw, e := b.query("getReport", registry.Request{ID: id})
	var a registry.Anchor
	if e != nil {
		return a, e
	}
	e = json.Unmarshal(raw, &a)
	return a, e
}

var rulesetVersionLabel = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

func (b bridge) rules(version string) ([]byte, error) {
	if !rulesetVersionLabel.MatchString(version) {
		return nil, fmt.Errorf("INVALID_RULESET_VERSION")
	}
	return b.query("getRuleSet", registry.Request{ID: "chainmaker-go", Version: version})
}

func (b bridge) Submit(_ context.Context, a registry.Anchor) (registry.Anchor, error) {
	resp, e := b.client.InvokeContract(b.contract, "anchorReport", "", []*common.KeyValuePair{{Key: "payload", Value: audit.JSON(registry.Request{Anchor: &a})}}, 15, false)
	if e != nil {
		return a, fmt.Errorf("SUBMISSION_UNKNOWN")
	}
	if resp == nil || resp.Code != common.TxStatusCode_SUCCESS {
		return a, fmt.Errorf("SUBMISSION_REJECTED")
	}
	// Acknowledgement only: query transaction execution and stored record before CONFIRMED.
	for i := 0; i < 15; i++ {
		info, e := b.client.GetTxByTxId(resp.TxId)
		if e == nil && info != nil && info.Transaction != nil && info.Transaction.Result != nil {
			tx := info.Transaction.Result
			if tx.Code != common.TxStatusCode_SUCCESS || tx.ContractResult == nil || tx.ContractResult.Code != 0 {
				return a, fmt.Errorf("TRANSACTION_EXECUTION_FAILED")
			}
			stored, e := b.Query(context.Background(), a.ReportID)
			if e != nil {
				return a, e
			}
			if stored.ReportHash != a.ReportHash {
				return a, fmt.Errorf("ANCHOR_HASH_MISMATCH")
			}
			if stored.TxID != resp.TxId {
				return a, fmt.Errorf("ANCHOR_TRANSACTION_MISMATCH")
			}
			return stored, nil
		}
		time.Sleep(time.Second)
	}
	return a, fmt.Errorf("SUBMISSION_UNKNOWN: transaction confirmation timed out")
}
func main() { os.Exit(run()) }
func run() int {
	fs := flag.NewFlagSet("audit-chain", flag.ContinueOnError)
	config := fs.String("config", "", "user-controlled SDK config path")
	contract := fs.String("contract", "", "dedicated audit registry contract name")
	allow := fs.Bool("allow-chain-rpc", false, "explicitly authorize real chain RPC for this invocation")
	command := fs.String("command", "verify", "verify|anchor|query|whoami|rules|write|submit-record|evidence")
	reportPath := fs.String("report", "", "frozen report.json")
	data := fs.String("data", "", "project outputs/runs directory (anchor only)")
	id := fs.String("id", "", "report ID")
	ruleVersion := fs.String("ruleset-version", audit.RuleVersion, "ruleset version for the read-only rules command")
	method := fs.String("method", "", "administrative write method")
	payloadPath := fs.String("payload-file", "", "local JSON registry request")
	if fs.Parse(os.Args[1:]) != nil {
		return 4
	}
	fail := func(e error) int { fmt.Fprintln(os.Stderr, e); return 4 }
	if !*allow {
		return fail(fmt.Errorf("CHAIN_RPC_DISABLED: explicit authorization flag required; no RPC sent"))
	}
	if *config == "" || *contract == "" {
		return fail(fmt.Errorf("config and dedicated contract required"))
	}
	if !strings.HasPrefix(filepath.Base(*contract), "audit_") {
		return fail(fmt.Errorf("contract name must start with audit_ to isolate project writes"))
	}
	client, e := sdk.NewChainClient(sdk.WithConfPath(*config), sdk.WithChainClientLogger(quietLogger{}), sdk.WithEnableTxResultDispatcher(false))
	if e != nil {
		return fail(fmt.Errorf("SDK_CONFIG_FAILED (credentials omitted)"))
	}
	defer client.Stop()
	b := bridge{client, *contract}
	var out interface{}
	switch *command {
	case "disclosure-register":
		var request registry.DisclosureRegistration
		if readDisclosureInput(&request) != nil || registry.DisclosureID(request.ReportID, request.FindingDigest) != *id {
			return fail(fmt.Errorf("INVALID_DISCLOSURE_PAYLOAD"))
		}
		out, e = b.signDisclosure("registerDisclosure", request)
	case "disclosure-advance":
		var request registry.DisclosureAdvance
		if readDisclosureInput(&request) != nil || request.ID != *id || *id == "" {
			return fail(fmt.Errorf("INVALID_DISCLOSURE_PAYLOAD"))
		}
		out, e = b.signDisclosure("advanceDisclosure", request)
	case "disclosure-query":
		var raw []byte
		raw, e = b.lookupDisclosure(*id)
		out = json.RawMessage(raw)
	case "disclosure-rule":
		var rule registry.Request
		raw, readErr := io.ReadAll(io.LimitReader(os.Stdin, 8193))
		if readErr != nil || registry.Decode(raw, &rule) != nil || rule.ID == "" || rule.Version == "" {
			return fail(fmt.Errorf("BOUND_RULE_REQUIRED"))
		}
		chain, chainErr := client.GetChainConfig()
		if chainErr != nil || chain == nil || chain.ChainId == "" {
			return fail(fmt.Errorf("CHAIN_IDENTITY_UNAVAILABLE"))
		}
		raw, e = b.query("getRuleSet", registry.Request{ID: rule.ID, Version: rule.Version})
		out = map[string]interface{}{"chain_id": chain.ChainId, "contract": *contract, "ruleset": json.RawMessage(raw)}
	case "disclosure-evidence":
		var q disclosureEvidenceRequest
		raw, readErr := io.ReadAll(io.LimitReader(os.Stdin, 8193))
		if readErr != nil || registry.Decode(raw, &q) != nil || q.Event.TxID != *id {
			return fail(fmt.Errorf("BOUND_DISCLOSURE_EVENT_REQUIRED"))
		}
		out, e = b.disclosureEvidence(q)
	case "submit-record":
		var raw []byte
		raw, e = io.ReadAll(io.LimitReader(os.Stdin, 8193))
		var q registry.Request
		if e == nil {
			e = registry.Decode(raw, &q)
		}
		if e == nil && q.Anchor == nil {
			e = fmt.Errorf("anchor required")
		}
		if e == nil {
			out, e = b.Submit(context.Background(), *q.Anchor)
		}
	case "evidence":
		out, e = b.Evidence(context.Background(), *id)
	case "evidence-record":
		var q registry.Request
		raw, readErr := io.ReadAll(io.LimitReader(os.Stdin, 8193))
		if readErr != nil || len(raw) > 8192 || registry.Decode(raw, &q) != nil || q.Anchor == nil || q.Anchor.TxID != *id || *id == "" {
			return fail(fmt.Errorf("BOUND_ANCHOR_REQUIRED"))
		}
		out, e = b.evidence(*id, q.Anchor)
	case "identity":
		chain, chainErr := client.GetChainConfig()
		if chainErr != nil || chain == nil || chain.ChainId == "" {
			return fail(fmt.Errorf("CHAIN_IDENTITY_UNAVAILABLE"))
		}
		target, targetErr := client.GetContractInfo(*contract)
		if targetErr != nil || target == nil || target.Name != *contract || target.Status != common.ContractStatus_NORMAL {
			return fail(fmt.Errorf("CONTRACT_IDENTITY_UNAVAILABLE"))
		}
		raw, ruleErr := b.rules(*id)
		if ruleErr != nil {
			return fail(ruleErr)
		}
		out = map[string]interface{}{"chain_id": chain.ChainId, "contract": target.Name, "ruleset": json.RawMessage(raw)}
	case "anchor":
		if *data == "" {
			return fail(fmt.Errorf("data directory required"))
		}
		out, e = audit.Submit(context.Background(), audit.Store{Root: *data}, *id, b)
	case "query":
		out, e = b.Query(context.Background(), *id)
	case "verify":
		var raw []byte
		raw, e = os.ReadFile(*reportPath)
		if e == nil {
			out = audit.Verify(context.Background(), raw, *id, b)
		}
	case "whoami":
		var resp *common.TxResponse
		resp, e = client.QueryContract(*contract, "whoAmI", nil, 15)
		if e == nil {
			var raw []byte
			raw, e = result(resp)
			out = map[string]string{"subject": string(raw)}
		}
	case "rules":
		var raw []byte
		raw, e = b.rules(*ruleVersion)
		out = json.RawMessage(raw)
	case "write", "check":
		if !map[string]bool{"registerRuleSet": true, "setRuleSetStatus": true, "setPublisher": true}[*method] {
			return fail(fmt.Errorf("write method not allowlisted"))
		}
		var raw []byte
		raw, e = os.ReadFile(*payloadPath)
		if e != nil {
			break
		}
		var q registry.Request
		if e = registry.Decode(raw, &q); e != nil {
			break
		}
		var resp *common.TxResponse
		if *command == "check" {
			resp, e = client.QueryContract(*contract, *method, []*common.KeyValuePair{{Key: "payload", Value: raw}}, 15)
		} else {
			resp, e = client.InvokeContract(*contract, *method, "", []*common.KeyValuePair{{Key: "payload", Value: raw}}, 30, false)
			if e == nil && resp != nil && resp.Code == common.TxStatusCode_SUCCESS {
				txID := resp.TxId
				confirmed := false
				for i := 0; i < 30; i++ {
					info, queryErr := client.GetTxByTxId(txID)
					if queryErr == nil && info != nil && info.Transaction != nil && info.Transaction.Result != nil {
						r := info.Transaction.Result
						resp = &common.TxResponse{Code: r.Code, ContractResult: r.ContractResult, TxId: txID}
						confirmed = true
						break
					}
					time.Sleep(time.Second)
				}
				if !confirmed {
					e = fmt.Errorf("SUBMISSION_UNKNOWN: query transaction %s before retry", txID)
				}
			}
		}
		if e == nil {
			var value []byte
			value, e = result(resp)
			out = map[string]interface{}{"tx_id": resp.TxId, "result": json.RawMessage(value)}
		}
	default:
		e = fmt.Errorf("unknown command")
	}
	if e != nil {
		return fail(e)
	}
	json.NewEncoder(os.Stdout).Encode(out)
	if receipt, ok := out.(audit.Receipt); ok && receipt.Status != "CONFIRMED" {
		return 4
	}
	if verification, ok := out.(audit.Verification); ok && verification.Status != "MATCH" {
		return 5
	}
	return 0
}
