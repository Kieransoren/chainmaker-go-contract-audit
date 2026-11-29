package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"byns/audit/audit"
	"byns/audit/registry"
	"chainmaker.org/chainmaker/pb-go/v2/common"
)

func readDisclosureInput(value interface{}) error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	if err != nil || len(raw) > 8192 || registry.Decode(raw, value) != nil {
		return errors.New("INVALID_DISCLOSURE_PAYLOAD")
	}
	return nil
}

// These methods are fixed by the bridge, not supplied by the browser.
func (b bridge) signDisclosure(method string, payload interface{}) (json.RawMessage, error) {
	resp, err := b.client.InvokeContract(b.contract, method, "", []*common.KeyValuePair{
		{Key: "payload", Value: audit.JSON(payload)},
	}, 35, true)
	if err != nil {
		return nil, errors.New("DISCLOSURE_SUBMISSION_UNKNOWN")
	}
	return result(resp)
}
