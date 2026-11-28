package audit

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func TestV239PatternCacheRetainsOnlyBoundedEntriesAndLiteralMeaning(t *testing.T) {
	c := newTransferAdvicePatternCache239(4)
	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("receiver_%d", i)
		r := c.expression(regexp.QuoteMeta(name))
		if !r.MatchString("math.MaxInt - " + name) {
			t.Fatal("literal changed", name)
		}
	}
	c.mu.Lock()
	if len(c.entries) > 4 || len(c.order) != len(c.entries) {
		t.Fatal("retention bound", len(c.entries), len(c.order))
	}
	c.mu.Unlock()
	for _, name := range []string{"receiverBalance", "toBal", "x.+[z]", "\u6536\u6b3e\u4f59\u989d"} {
		r := c.expression(regexp.QuoteMeta(name))
		if !r.MatchString("MaxInt-" + name) {
			t.Fatal("literal lost", name)
		}
		want := regexp.MustCompile(`(?:math\.)?MaxInt\s*-\s*` + regexp.QuoteMeta(name))
		for _, text := range []string{"math.MaxInt - " + name, "MaxInt-other", "MaxInt-xyzz"} {
			if r.MatchString(text) != want.MatchString(text) {
				t.Fatal("cached semantics differ", text)
			}
		}
	}
	before := len(c.entries)
	c.expression(strings.Repeat("r", 2048))
	if len(c.entries) != before {
		t.Fatal("oversized key retained")
	}
}
func TestV239PatternCacheConcurrentEvictionIsSafe(t *testing.T) {
	c := newTransferAdvicePatternCache239(8)
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 64; i++ {
				name := fmt.Sprintf("receiver_%d_%d", worker, i)
				r := c.expression(name)
				if !r.MatchString("MaxInt-" + name) {
					t.Errorf("wrong concurrent pattern %s", name)
				}
			}
		}(worker)
	}
	wg.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) > 8 || len(c.order) != len(c.entries) {
		t.Fatal("concurrent retention bound")
	}
	for _, name := range c.order {
		if c.entries[name] == nil {
			t.Fatal("eviction order inconsistent", name)
		}
	}
}
