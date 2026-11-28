package audit

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io"
	"sort"
	"sync"
)

//go:embed *.go sdk_symbols_2_3_4.json sdk_symbols_2_3_9.json sdk_symbols_2_3_8.json sdk_symbols_2_3_0.json
var engineSources embed.FS

var embeddedDigestOnce sync.Once
var embeddedDigest string

// EngineDigest identifies the embedded audit-package source, not an independently
// verified machine-code build or a promise of reproducible compilation.
func EngineDigest() string {
	embeddedDigestOnce.Do(func() { embeddedDigest = calculateEmbeddedDigest() })
	return embeddedDigest
}

// Only binary-embedded, immutable bytes are memoized. User sources, policies,
// reports and mutable rule registries never enter this process-global cache.
// Preserve the historical filename/NUL/content/NUL sequence exactly.
func calculateEmbeddedDigest() string {
	names, err := engineSources.ReadDir(".")
	if err != nil {
		panic("EMBEDDED_ENGINE_DIRECTORY_UNREADABLE")
	}
	paths := []string{}
	for _, n := range names {
		if !n.IsDir() {
			paths = append(paths, n.Name())
		}
	}
	sort.Strings(paths)
	h := sha256.New()
	buffer := make([]byte, 32*1024)
	for _, p := range paths {
		file, err := engineSources.Open(p)
		if err != nil {
			panic("EMBEDDED_ENGINE_SOURCE_UNREADABLE")
		}
		io.WriteString(h, p)
		h.Write([]byte{0})
		_, copyErr := io.CopyBuffer(h, file, buffer)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil {
			panic("EMBEDDED_ENGINE_SOURCE_READ_FAILED")
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
