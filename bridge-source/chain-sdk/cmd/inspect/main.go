// inspect sends only QUERY_CONTRACT requests. It cannot deploy or invoke writes.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"chainmaker.org/chainmaker/pb-go/v2/common"
	sdk "chainmaker.org/chainmaker/sdk-go/v2"
)

// Suppress SDK payload/certificate logging and default log-file creation.
type quiet struct{}

func (quiet) Debugf(string, ...interface{}) {}
func (quiet) Infof(string, ...interface{})  {}
func (quiet) Warnf(string, ...interface{})  {}
func (quiet) Errorf(format string, args ...interface{}) {
	message := fmt.Sprintf(format, args...)
	if strings.Contains(message, "meet network error") || strings.Contains(message, "statusErr.Code()") {
		fmt.Fprintln(os.Stderr, message)
	}
}
func (quiet) Debug(...interface{}) {}
func (quiet) Info(...interface{})  {}
func (quiet) Warn(...interface{})  {}
func (quiet) Error(...interface{}) {}

func main() {
	config := flag.String("config", "", "existing local SDK configuration; credentials remain in place")
	allow := flag.Bool("allow-read-only-rpc", false, "authorize signed read queries only")
	node := flag.String("node", "", "optional single node address")
	ca := flag.String("ca-path", "", "CA directory for a single node")
	brief := flag.Bool("height-only", false, "only query current block height")
	probe := flag.String("probe-age", "", "existing DockerGo Age contract: getAge for nonexistent record")
	txID := flag.String("tx", "", "read one transaction result without sending writes")
	flag.Parse()
	if !*allow || *config == "" || (*node != "" && *ca == "") {
		fmt.Fprintln(os.Stderr, "READ_RPC_DISABLED_OR_CONFIG_MISSING")
		os.Exit(4)
	}
	opts := []sdk.ChainClientOption{sdk.WithConfPath(*config), sdk.WithChainClientLogger(quiet{}), sdk.WithRetryLimit(0), sdk.WithEnableTxResultDispatcher(false), sdk.WithRPCClientConfig(sdk.NewRPCClientConfig(sdk.WithRPCClientMaxReceiveMessageSize(100), sdk.WithRPCClientMaxSendMessageSize(100), sdk.WithRPCClientGetTxTimeout(8), sdk.WithRPCClientSendTxTimeout(8)))}
	if *node != "" {
		opts = append(opts, sdk.AddChainClientNodeConfig(sdk.NewNodeConfig(sdk.WithNodeAddr(*node), sdk.WithNodeConnCnt(1), sdk.WithNodeUseTLS(true), sdk.WithNodeCAPaths([]string{*ca}), sdk.WithNodeTLSHostName("chainmaker.org"))))
	}
	c, err := sdk.NewChainClient(opts...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "SDK_CONFIG_FAILED (credentials omitted)")
		os.Exit(4)
	}
	defer c.Stop()
	out := map[string]interface{}{"checked_at": time.Now().UTC().Format(time.RFC3339), "node": *node, "write_requests": 0}
	count := 1
	header, err := c.GetBlockHeaderByHeight(math.MaxUint64)
	if err != nil {
		out["height_error"] = err.Error()
	} else {
		out["height"] = header.BlockHeight
	}
	if !*brief {
		count++
		cfg, e := c.GetChainConfig()
		if e != nil {
			out["config_error"] = e.Error()
		} else {
			out["chain_id"], out["chain_version"], out["auth_type"], out["config_sequence"] = cfg.ChainId, cfg.Version, cfg.AuthType, cfg.Sequence
			out["vm"], out["block"], out["contract_config"], out["account_config"] = cfg.Vm, cfg.Block, cfg.Contract, cfg.AccountConfig
			out["disabled_native_contracts"] = cfg.DisabledNativeContract
			if cfg.Consensus != nil {
				out["consensus_type"], out["consensus_orgs"] = cfg.Consensus.Type.String(), len(cfg.Consensus.Nodes)
			}
			policies := []interface{}{}
			for _, p := range cfg.ResourcePolicies {
				if strings.Contains(p.ResourceName, "CONTRACT") || strings.Contains(p.ResourceName, "QUERY") {
					policies = append(policies, p)
				}
			}
			out["contract_policy_overrides"] = policies
		}
		count++
		contracts, e := c.GetContractList()
		if e != nil {
			out["contracts_error"] = e.Error()
		} else {
			list := []map[string]interface{}{}
			for _, v := range contracts {
				list = append(list, map[string]interface{}{"name": v.Name, "version": v.Version, "runtime": v.RuntimeType.String(), "status": v.Status.String()})
			}
			out["contracts"] = list
		}
	}
	if *probe != "" {
		count++
		resp, e := c.QueryContract(*probe, "getAge", []*common.KeyValuePair{{Key: "student_id", Value: []byte("__audit_compatibility_read_only_probe__")}}, 8)
		p := map[string]interface{}{"contract": *probe, "method": "getAge", "nonexistent_record": true}
		if e != nil {
			p["error"] = e.Error()
		} else if resp != nil {
			p["tx_status"], p["message"] = resp.Code.String(), resp.Message
			if resp.ContractResult != nil {
				p["expected_not_found"] = resp.ContractResult.Code == 1 && string(resp.ContractResult.Result) == "student age not found"
				p["contract_code"], p["contract_message"], p["result_bytes"] = resp.ContractResult.Code, resp.ContractResult.Message, len(resp.ContractResult.Result)
			}
		}
		out["dockergo_probe"] = p
	}
	if *txID != "" {
		count++
		info, e := c.GetTxByTxId(*txID)
		if e != nil {
			out["transaction_error"] = e.Error()
		} else if info != nil && info.Transaction != nil {
			out["transaction"] = map[string]interface{}{"tx_id": *txID, "height": info.BlockHeight, "index": info.TxIndex, "result": info.Transaction.Result}
		}
	}
	out["sdk_read_calls"] = count
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if e := enc.Encode(out); e != nil {
		fmt.Fprintln(os.Stderr, "OUTPUT_FAILED")
		os.Exit(4)
	}
}
