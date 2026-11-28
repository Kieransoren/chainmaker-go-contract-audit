package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func recoveryTestBinding() recoveryBinding {
	d := Hash([]byte("development fixture"))
	return recoveryBinding{d, d, d, d, d, d, d}
}
func recoveryFixture(t *testing.T) (string, string, *recoveryJournal) {
	t.Helper()
	root := t.TempDir()
	id := NewID()
	j, e := openRecoveryJournal(root, id, recoveryTestBinding(), true)
	if e != nil {
		t.Fatal(e)
	}
	return root, id, j
}
func TestRecoveryJournalProcessReopen(t *testing.T) {
	root, id, j := recoveryFixture(t)
	req := Hash([]byte("request"))
	step, e := j.begin(1, req, "MODEL_REQUEST")
	if e != nil || step.Action != "EXECUTE_ONCE" {
		t.Fatal(step, e)
	}
	if e = j.settle(step, json.RawMessage(`{"answer":"observed","usage_known":true}`)); e != nil {
		t.Fatal(e)
	}
	next, e := openRecoveryJournal(root, id, recoveryTestBinding(), false)
	if e != nil {
		t.Fatal(e)
	}
	replay, e := next.begin(1, req, "MODEL_REQUEST")
	if e != nil || replay.Action != "REPLAY_RESULT" || string(replay.Result) != `{"answer":"observed","usage_known":true}` {
		t.Fatal(replay, e)
	}
	if e = next.settle(replay, json.RawMessage(`{}`)); e == nil {
		t.Fatal("replay overwrote receipt")
	}
	if _, e = next.begin(1, Hash([]byte("different")), "MODEL_REQUEST"); e == nil {
		t.Fatal("request mismatch accepted")
	}
	if _, e = next.begin(1, req, "CHAIN_WRITE"); e == nil {
		t.Fatal("effect mismatch accepted")
	}
}
func TestRecoveryJournalUncertainEffects(t *testing.T) {
	for _, effect := range []string{"PURE_READ", "MODEL_REQUEST", "CHAIN_WRITE"} {
		t.Run(effect, func(t *testing.T) {
			root, id, j := recoveryFixture(t)
			req := Hash([]byte(effect))
			step, e := j.begin(1, req, effect)
			if e != nil {
				t.Fatal(e)
			}
			fresh, e := openRecoveryJournal(root, id, recoveryTestBinding(), false)
			if e != nil {
				t.Fatal(e)
			}
			replay, e := fresh.begin(1, req, effect)
			if effect == "PURE_READ" {
				if e != nil || replay.Action != "REPLAY_READ" {
					t.Fatal(replay, e)
				}
			} else if e == nil || !strings.Contains(e.Error(), "EFFECT_UNRESOLVED") {
				t.Fatal("uncertain side effect replayed", e)
			}
			if _, e = fresh.begin(2, req, effect); e == nil {
				t.Fatal("unsettled predecessor bypassed")
			}
			// Only the original dispatch owner can persist its observed result.
			forged := step
			forged.Intent.Owner = NewID()
			if fresh.settle(forged, json.RawMessage(`{}`)) == nil {
				t.Fatal("wrong owner")
			}
			if e = j.settle(step, json.RawMessage(`{"observed":true}`)); e != nil {
				t.Fatal(e)
			}
			if _, e = fresh.begin(2, req, effect); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestRecoveryJournalEveryBindingField(t *testing.T) {
	root, id, _ := recoveryFixture(t)
	for i := 0; i < 7; i++ {
		t.Run(string(rune('A'+i)), func(t *testing.T) {
			b := recoveryTestBinding()
			fields := []*string{&b.Source, &b.Policy, &b.Engine, &b.Rules, &b.Prompt, &b.SDK, &b.Config}
			*fields[i] = Hash([]byte("changed"))
			if _, e := openRecoveryJournal(root, id, b, false); e == nil {
				t.Fatal("binding mismatch accepted", i)
			}
		})
	}
	if _, e := openRecoveryJournal(root, "../escape", recoveryTestBinding(), true); e == nil {
		t.Fatal("path accepted")
	}
	if _, e := openRecoveryJournal(root, id, recoveryTestBinding(), true); e == nil {
		t.Fatal("existing run overwritten")
	}
	if _, e := openRecoveryJournal(root, NewID(), recoveryTestBinding(), false); e == nil {
		t.Fatal("resume created new run")
	}
}
func TestRecoveryJournalConcurrentDispatch(t *testing.T) {
	root, id, _ := recoveryFixture(t)
	var sends int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, e := openRecoveryJournal(root, id, recoveryTestBinding(), false)
			if e != nil {
				t.Error(e)
				return
			}
			<-start
			step, e := j.begin(1, Hash([]byte("same")), "MODEL_REQUEST")
			if e == nil && step.Action == "EXECUTE_ONCE" {
				atomic.AddInt32(&sends, 1)
			} else if e == nil || (!os.IsExist(e) && !strings.Contains(e.Error(), "RECOVERY_EFFECT_UNRESOLVED")) {
				t.Errorf("unexpected losing dispatcher result: %+v %v", step, e)
			}
		}()
	}
	close(start)
	wg.Wait()
	if sends != 1 {
		t.Fatal("dispatch permissions", sends)
	}
}

func TestRecoveryJournalConcurrentSettlementPublishesCompleteRecord(t *testing.T) {
	root, id, journal := recoveryFixture(t)
	request := Hash([]byte("receipt fixture"))
	step, err := journal.begin(1, request, "MODEL_REQUEST")
	if err != nil || step.Action != "EXECUTE_ONCE" {
		t.Fatal(step, err)
	}
	// A staged file left by an interrupted write cannot masquerade as a result.
	if err = os.WriteFile(filepath.Join(root, ".effect-record-interrupted"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := openRecoveryJournal(root, id, recoveryTestBinding(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reader.begin(1, request, "MODEL_REQUEST"); err == nil || !strings.Contains(err.Error(), "RECOVERY_EFFECT_UNRESOLVED") {
		t.Fatalf("staged bytes affected replay: %v", err)
	}
	payload, err := json.Marshal(strings.Repeat("receipt", 1<<15))
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	done := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			<-start
			for {
				replay, err := reader.begin(1, request, "MODEL_REQUEST")
				if err == nil {
					if replay.Action != "REPLAY_RESULT" || string(replay.Result) != string(payload) {
						t.Errorf("unexpected or incomplete replay: %s (%d bytes)", replay.Action, len(replay.Result))
					}
					return
				}
				if !strings.Contains(err.Error(), "RECOVERY_EFFECT_UNRESOLVED") {
					t.Error(err)
					return
				}
				select {
				case <-done:
					// This read could have started just before publication.
					return
				default:
				}
			}
		}()
	}
	close(start)
	err = journal.settle(step, payload)
	close(done)
	readers.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.settle(step, json.RawMessage(`{"other":true}`)); !os.IsExist(err) {
		t.Fatalf("overwrite did not preserve the first result: %v", err)
	}
	replay, err := reader.begin(1, request, "MODEL_REQUEST")
	if err != nil || replay.Action != "REPLAY_RESULT" || string(replay.Result) != string(payload) {
		t.Fatalf("settled replay failed: %s (%d bytes), %v", replay.Action, len(replay.Result), err)
	}
}

func TestRecoveryJournalDamagedRecords(t *testing.T) {
	for _, variant := range []string{"truncated", "digest", "unknown", "duplicate", "oversize", "orphan", "symlink", "wrong-result"} {
		t.Run(variant, func(t *testing.T) {
			_, _, j := recoveryFixture(t)
			req := Hash([]byte("x"))
			step, e := j.begin(1, req, "MODEL_REQUEST")
			if e != nil {
				t.Fatal(e)
			}
			path := j.path(1, "intent")
			switch variant {
			case "truncated":
				e = os.WriteFile(path, []byte("{"), 0600)
			case "digest":
				var v recoveryEnvelope
				b, _ := os.ReadFile(path)
				json.Unmarshal(b, &v)
				v.Digest = Hash([]byte("different"))
				b, _ = json.Marshal(v)
				e = os.WriteFile(path, b, 0600)
			case "unknown":
				b, _ := os.ReadFile(path)
				b = append([]byte(`{"unknown":true,`), b[1:]...)
				e = os.WriteFile(path, b, 0600)
			case "duplicate":
				b, _ := os.ReadFile(path)
				b = append([]byte(`{"Digest":"ignored",`), b[1:]...)
				e = os.WriteFile(path, b, 0600)
			case "oversize":
				e = os.WriteFile(path, []byte(strings.Repeat(" ", recoveryMaxBytes+1)), 0600)
			case "orphan":
				if e = os.Remove(path); e == nil {
					e = recoveryWrite(j.path(1, "result"), recoveryResult{Version: recoveryJournalVersion, Intent: Hash(JSON(step.Intent)), Payload: json.RawMessage(`{}`)})
				}
			case "symlink":
				dest := filepath.Join(t.TempDir(), "other")
				b, _ := os.ReadFile(path)
				if e = os.WriteFile(dest, b, 0600); e == nil {
					e = os.Remove(path)
				}
				if e == nil {
					e = os.Symlink(dest, path)
				}
			case "wrong-result":
				e = recoveryWrite(j.path(1, "result"), recoveryResult{Version: recoveryJournalVersion, Intent: Hash([]byte("wrong")), Payload: json.RawMessage(`{}`)})
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = j.begin(1, req, "MODEL_REQUEST"); e == nil {
				t.Fatal("damaged record authorized execution")
			}
		})
	}
}
func TestRecoveryJournalBounds(t *testing.T) {
	_, _, j := recoveryFixture(t)
	req := Hash([]byte("r"))
	for _, i := range []int{-1, 0, 65} {
		if _, e := j.begin(i, req, "PURE_READ"); e == nil {
			t.Fatal("index", i)
		}
	}
	if _, e := j.begin(1, req, "MODEL_READ_ONLY"); e == nil {
		t.Fatal("unregistered effect accepted")
	}
	step, e := j.begin(1, req, "PURE_READ")
	if e != nil {
		t.Fatal(e)
	}
	large, _ := json.Marshal(strings.Repeat("x", recoveryMaxBytes))
	if e = j.settle(step, large); e == nil {
		t.Fatal("oversized result")
	}
	if _, e = os.Stat(j.path(1, "result")); !os.IsNotExist(e) {
		t.Fatal("invalid result left a committed file")
	}
}
