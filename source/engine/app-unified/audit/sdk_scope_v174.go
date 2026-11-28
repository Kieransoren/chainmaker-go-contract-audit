package audit

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
)

//go:embed sdk_symbols_2_3_4.json
var sdkSymbolsSource []byte

//go:embed sdk_symbols_2_3_5.json
var sdkSymbolsSource235 []byte

//go:embed sdk_symbols_2_3_2.json
var sdkSymbolsSource232 []byte

//go:embed sdk_symbols_2_3_6.json
var sdkSymbolsSource236 []byte

//go:embed sdk_symbols_2_3_9.json
var sdkSymbolsSource239 []byte

//go:embed sdk_symbols_2_3_8.json
var sdkSymbolsSource238 []byte
//go:embed sdk_symbols_2_3_0.json
var sdkSymbolsSource230 []byte

var sdkPublicSymbols230 = parseSDKPublicSymbols(sdkSymbolsSource230)

var sdkPublicSymbols238 = parseSDKPublicSymbols(sdkSymbolsSource238)

var sdkPublicSymbols239 = parseSDKPublicSymbols(sdkSymbolsSource239)
var sdkPublicSymbols = parseSDKPublicSymbols(sdkSymbolsSource)
var sdkPublicSymbols235 = parseSDKPublicSymbols(sdkSymbolsSource235)
var sdkPublicSymbols232 = parseSDKPublicSymbols(sdkSymbolsSource232)
var sdkPublicSymbols236 = parseSDKPublicSymbols(sdkSymbolsSource236)

func parseSDKPublicSymbols(source []byte) map[string]string {
	var index struct {
		Symbols map[string]string `json:"top_level"`
	}
	if json.Unmarshal(source, &index) != nil || index.Symbols["Instance"] != "var" || index.Symbols["Success"] != "function" {
		panic("invalid pinned SDK symbol index")
	}
	return index.Symbols
}

var sdkPackageMention = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9_]*)\.([A-Za-z][A-Za-z0-9_]*)`)

func quotedInvalidSDKReference(text string, start, end int) bool {
	for _, q := range [][2]string{{"“", "”"}, {"`", "`"}, {"\"", "\""}, {"「", "」"}} {
		if !strings.HasSuffix(text[:start], q[0]) || !strings.HasPrefix(text[end:], q[1]) {
			continue
		}
		after := strings.TrimSpace(text[end+len(q[1]):])
		r := []rune(after)
		if len(r) > 18 {
			after = string(r[:18])
		}
		for _, negative := range []string{"不是包级", "并非包级", "不存在", "不是有效", "是无效", "是错误"} {
			if strings.HasPrefix(after, negative) {
				return true
			}
		}
	}
	return false
}

func sdkPackageChecks(s Snapshot, text string, ref SDKReference, aliases map[string]bool) []string {
	if s.legacyDomainReview {
		return nil
	}
	out := []string{}
	symbols := sdkPublicSymbols
	if ref.Status == "DECLARED_VERSION_MATCH" {
		switch ref.DeclaredVersion {
		case "v2.3.2":
			symbols = sdkPublicSymbols232
		case "v2.3.5":
			symbols = sdkPublicSymbols235
		case sdk230Version:
            symbols = sdkPublicSymbols230
        case "v2.3.8":
			symbols=sdkPublicSymbols238
		case "v2.3.9":
			symbols = sdkPublicSymbols239
		case "v2.3.6":
			symbols = sdkPublicSymbols236
		}
	}
	for _, loc := range sdkPackageMention.FindAllStringSubmatchIndex(text, -1) {
		alias, name := text[loc[2]:loc[3]], text[loc[4]:loc[5]]
		if !aliases[alias] || symbols[name] != "" || quotedInvalidSDKReference(text, loc[0], loc[1]) {
			continue
		}
		if ref.Status != "DECLARED_VERSION_MATCH" {
			out = append(out, "SDK_PACKAGE_SYMBOL_NOT_VERSION_VERIFIED:"+name)
			continue
		}
		if ref.Methods[name] != "" {
			out = append(out, "SDK_INSTANCE_METHOD_USED_AS_PACKAGE_SYMBOL:"+name)
		} else {
			out = append(out, "UNKNOWN_SDK_PACKAGE_SYMBOL:"+name)
		}
	}
	return out
}
