package audit

// This journal records effect intent before dispatch. It does not execute tools,
// prove a ledger commit, resolve unknown billing, or supply exactly-once effects.
// The caller must bind every runtime policy and only settle observed outcomes.
// Records are synced before publication and never overwritten. A torn legacy
// record fails closed.
// File Sync is not a claim of directory durability after arbitrary power loss.
import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const recoveryJournalVersion = "effect-journal/1"
const recoveryMaxRecords = 64
const recoveryMaxBytes = 2 * 1024 * 1024

type recoveryBinding struct {
	Source, Policy, Engine, Rules, Prompt, SDK, Config string
}

func (b recoveryBinding) valid() bool {
	for _, s := range []string{b.Source, b.Policy, b.Engine, b.Rules, b.Prompt, b.SDK, b.Config} {
		if !DigestOK(s) {
			return false
		}
	}
	return true
}

type recoveryHeader struct {
	Version string
	ID      string
	Binding recoveryBinding
}
type recoveryEnvelope struct {
	Digest  string
	Payload json.RawMessage
}
type recoveryIntent struct {
	Version, Binding, Request, Effect, Owner string
	Index                                    int
}
type recoveryResult struct {
	Version, Intent string
	Payload         json.RawMessage
}
type recoveryStep struct {
	Action string
	Intent recoveryIntent
	Result json.RawMessage
}
type recoveryJournal struct {
	directory string
	binding   string
}

func recoveryDecode(b []byte, out interface{}) error {
	if len(b) > recoveryMaxBytes {
		return fmt.Errorf("RECOVERY_RECORD_LIMIT")
	}
	if e := rejectDuplicateKeys(b); e != nil {
		return fmt.Errorf("RECOVERY_RECORD_JSON: %w", e)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return fmt.Errorf("RECOVERY_RECORD_SCHEMA: %w", e)
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("RECOVERY_RECORD_TRAILING")
	}
	return nil
}
func recoveryRead(path string, out interface{}) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Size() > recoveryMaxBytes {
		return fmt.Errorf("RECOVERY_RECORD_TYPE_OR_SIZE")
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, recoveryMaxBytes+1))
	if e != nil {
		return e
	}
	var envelope recoveryEnvelope
	if e = recoveryDecode(b, &envelope); e != nil {
		return e
	}
	if !DigestOK(envelope.Digest) || Hash(envelope.Payload) != envelope.Digest {
		return fmt.Errorf("RECOVERY_RECORD_DIGEST")
	}
	return recoveryDecode(envelope.Payload, out)
}
func recoveryWrite(path string, value interface{}) error {
	payload, e := json.Marshal(value)
	if e != nil {
		return e
	}
	b, e := json.Marshal(recoveryEnvelope{Digest: Hash(payload), Payload: payload})
	if e != nil {
		return e
	}
	if len(b) > recoveryMaxBytes {
		return fmt.Errorf("RECOVERY_RECORD_LIMIT")
	}
	// Stage outside the journal directory so its layout validator sees only
	// published records. The checkpoint root and new journal are on the same
	// filesystem. Publishing with a hard link makes the record visible all at
	// once and rejects competing writers without replacing their record.
	f, e := os.CreateTemp(filepath.Dir(filepath.Dir(path)), ".effect-record-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(b)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	// Dispatch is permitted only after this succeeds. An interrupted result
	// write leaves the already published intent available for reconciliation.
	return os.Link(f.Name(), path)
}
func openRecoveryJournal(root, id string, b recoveryBinding, create bool) (*recoveryJournal, error) {
	if !ValidID(id) || !b.valid() {
		return nil, fmt.Errorf("RECOVERY_BINDING_INVALID")
	}
	directory := filepath.Join(root, id)
	if create {
		if e := os.MkdirAll(root, 0700); e != nil {
			return nil, e
		}
		// A new checkpoint never adopts another run's partially created directory.
		if e := os.Mkdir(directory, 0700); e != nil {
			return nil, e
		}
		if e := recoveryWrite(filepath.Join(directory, "binding.json"), recoveryHeader{recoveryJournalVersion, id, b}); e != nil {
			return nil, e
		}
	}
	st, e := os.Lstat(directory)
	if e != nil {
		return nil, e
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("RECOVERY_DIRECTORY_TYPE")
	}
	var header recoveryHeader
	if e := recoveryRead(filepath.Join(directory, "binding.json"), &header); e != nil {
		return nil, e
	}
	if header.Version != recoveryJournalVersion || header.ID != id || header.Binding != b {
		return nil, fmt.Errorf("RECOVERY_BINDING_MISMATCH")
	}
	j := &recoveryJournal{directory: directory, binding: Hash(JSON(header))}
	if e := j.validateLayout(); e != nil {
		return nil, e
	}
	return j, nil
}

// Missing earlier records must not authorize a replacement send while later
// records still exist. A trusted, retained storage root remains a prerequisite;
// deletion of an entire terminal suffix requires external reconciliation.
func (j *recoveryJournal) validateLayout() error {
	entries, e := os.ReadDir(j.directory)
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		seen[entry.Name()] = true
	}
	delete(seen, "binding.json")
	missing := false
	unsettled := false
	for i := 1; i <= recoveryMaxRecords; i++ {
		intentName := filepath.Base(j.path(i, "intent"))
		resultName := filepath.Base(j.path(i, "result"))
		unknownName := filepath.Base(j.path(i, "unsettled"))
		hasIntent, hasResult, hasUnknown := seen[intentName], seen[resultName], seen[unknownName]
		delete(seen, intentName)
		delete(seen, resultName)
		delete(seen, unknownName)
		if !hasIntent {
			if hasResult || hasUnknown {
				return fmt.Errorf("RECOVERY_ORPHAN_RESULT")
			}
			missing = true
			continue
		}
		if missing || unsettled {
			return fmt.Errorf("RECOVERY_RECORD_SEQUENCE_GAP")
		}
		intent, e := j.readIntent(i)
		if e != nil {
			return e
		}
		if hasResult && hasUnknown {
			return fmt.Errorf("RECOVERY_CONFLICTING_SETTLEMENT")
		}
		if hasResult {
			if _, e = j.readResult(intent); e != nil {
				return e
			}
		} else {
			unsettled = true
		}
	}
	if len(seen) > 0 {
		return fmt.Errorf("RECOVERY_UNEXPECTED_FILE")
	}
	return nil
}
func (j *recoveryJournal) path(index int, suffix string) string {
	return filepath.Join(j.directory, fmt.Sprintf("call-%03d.%s.json", index, suffix))
}
func (j *recoveryJournal) readIntent(index int) (recoveryIntent, error) {
	var v recoveryIntent
	if e := recoveryRead(j.path(index, "intent"), &v); e != nil {
		return v, e
	}
	if v.Version != recoveryJournalVersion || v.Binding != j.binding || v.Index != index || !DigestOK(v.Request) || !ValidID(v.Owner) || !recoveryEffect(v.Effect) {
		return v, fmt.Errorf("RECOVERY_INTENT_INVALID")
	}
	return v, nil
}
func recoveryEffect(s string) bool {
	return s == "PURE_READ" || s == "MODEL_REQUEST" || s == "CHAIN_WRITE"
}
func (j *recoveryJournal) readResult(intent recoveryIntent) (json.RawMessage, error) {
	var v recoveryResult
	if e := recoveryRead(j.path(intent.Index, "result"), &v); e != nil {
		return nil, e
	}
	if v.Version != recoveryJournalVersion || v.Intent != Hash(JSON(intent)) || !json.Valid(v.Payload) {
		return nil, fmt.Errorf("RECOVERY_RESULT_BINDING")
	}
	return append(json.RawMessage(nil), v.Payload...), nil
}
func (j *recoveryJournal) begin(index int, request, effect string) (recoveryStep, error) {
	if e := j.validateLayout(); e != nil {
		return recoveryStep{}, e
	}
	if index < 1 || index > recoveryMaxRecords || !DigestOK(request) || !recoveryEffect(effect) {
		return recoveryStep{}, fmt.Errorf("RECOVERY_STEP_INVALID")
	}
	// Never skip an unsettled predecessor to send a later operation.
	if index > 1 {
		previous, e := j.readIntent(index - 1)
		if e != nil {
			return recoveryStep{}, e
		}
		if _, e = j.readResult(previous); e != nil {
			return recoveryStep{}, fmt.Errorf("RECOVERY_PREDECESSOR_UNSETTLED: %w", e)
		}
	}
	intent, e := j.readIntent(index)
	if os.IsNotExist(e) {
		// An orphan result cannot be adopted or overwritten as a new operation.
		if _, err := os.Lstat(j.path(index, "result")); !os.IsNotExist(err) {
			return recoveryStep{}, fmt.Errorf("RECOVERY_ORPHAN_RESULT")
		}
		intent = recoveryIntent{Version: recoveryJournalVersion, Binding: j.binding, Request: request, Effect: effect, Owner: NewID(), Index: index}
		if e = recoveryWrite(j.path(index, "intent"), intent); e != nil {
			return recoveryStep{}, e
		}
		return recoveryStep{Action: "EXECUTE_ONCE", Intent: intent}, nil
	}
	if e != nil {
		return recoveryStep{}, e
	}
	if intent.Request != request || intent.Effect != effect {
		return recoveryStep{}, fmt.Errorf("RECOVERY_REQUEST_MISMATCH")
	}
	result, e := j.readResult(intent)
	if e == nil {
		return recoveryStep{Action: "REPLAY_RESULT", Intent: intent, Result: result}, nil
	}
	if !os.IsNotExist(e) {
		return recoveryStep{}, e
	}
	if effect == "PURE_READ" {
		return recoveryStep{Action: "REPLAY_READ", Intent: intent}, nil
	}
	return recoveryStep{}, fmt.Errorf("RECOVERY_EFFECT_UNRESOLVED: %s", effect)
}
func (j *recoveryJournal) settle(step recoveryStep, result json.RawMessage) error {
	if step.Action != "EXECUTE_ONCE" && step.Action != "REPLAY_READ" {
		return fmt.Errorf("RECOVERY_SETTLE_NOT_OWNER")
	}
	if step.Intent.Index < 1 || step.Intent.Index > recoveryMaxRecords || !json.Valid(result) {
		return fmt.Errorf("RECOVERY_SETTLE_INVALID")
	}
	current, e := j.readIntent(step.Intent.Index)
	if e != nil {
		return e
	}
	if current != step.Intent || (step.Action == "REPLAY_READ" && current.Effect != "PURE_READ") {
		return fmt.Errorf("RECOVERY_SETTLE_NOT_OWNER")
	}
	return recoveryWrite(j.path(current.Index, "result"), recoveryResult{Version: recoveryJournalVersion, Intent: Hash(JSON(current)), Payload: result})
}
