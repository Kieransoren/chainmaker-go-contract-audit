package main

import (
	"fmt"
	"gopkg.in/yaml.v3"
	"io"
	"os"
	"regexp"
)

var chainIDLabel = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func expectedChainID(config, explicit string) (string, error) {
	if explicit == "" {
		f, err := os.Open(config)
		if err != nil {
			return "", fmt.Errorf("CHAIN_CONFIG_UNAVAILABLE")
		}
		defer f.Close()
		const limit = 1024 * 1024
		raw, err := io.ReadAll(io.LimitReader(f, limit+1))
		var profile struct {
			Client struct {
				ChainID string `yaml:"chain_id"`
			} `yaml:"chain_client"`
		}
		if err != nil || len(raw) > limit || yaml.Unmarshal(raw, &profile) != nil {
			return "", fmt.Errorf("CHAIN_CONFIG_INVALID")
		}
		explicit = profile.Client.ChainID
	}
	if !chainIDLabel.MatchString(explicit) {
		return "", fmt.Errorf("CHAIN_ID_REQUIRED")
	}
	return explicit, nil
}
