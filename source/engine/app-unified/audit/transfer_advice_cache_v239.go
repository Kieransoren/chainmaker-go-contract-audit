package audit

import (
	"regexp"
	"sync"
)

// Cache only bounded expression patterns, never source, findings or model text.
// FIFO capacity and a key-length bound cap retention across arbitrary uploads.
type transferAdvicePatternCache239 struct {
	mu      sync.Mutex
	limit   int
	entries map[string]*regexp.Regexp
	order   []string
}

func newTransferAdvicePatternCache239(limit int) *transferAdvicePatternCache239 {
	return &transferAdvicePatternCache239{limit: limit, entries: map[string]*regexp.Regexp{}}
}
func (c *transferAdvicePatternCache239) expression(to string) *regexp.Regexp {
	compile := func() *regexp.Regexp { return regexp.MustCompile(`(?:math\.)?MaxInt\s*-\s*` + to) }
	if c.limit <= 0 || len(to) > 1024 {
		return compile()
	}
	c.mu.Lock()
	existing := c.entries[to]
	c.mu.Unlock()
	if existing != nil {
		return existing
	}
	// Compile without holding the shared lock. Duplicate cold work is harmless;
	// recheck before insertion so racing calls never duplicate retained entries.
	expression := compile()
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing = c.entries[to]; existing != nil {
		return existing
	}
	if len(c.entries) >= c.limit {
		delete(c.entries, c.order[0])
		copy(c.order, c.order[1:])
		c.order = c.order[:len(c.order)-1]
	}
	c.entries[to] = expression
	c.order = append(c.order, to)
	return expression
}

var transferAdvicePatterns239 = newTransferAdvicePatternCache239(64)
