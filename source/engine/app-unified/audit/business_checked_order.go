package audit

import "regexp"

const businessCheckedOrderCode = "BUSINESS_MARKER_READ_WRITE_ERROR_ORDER_AMBIGUOUS"

// The direct delegation verifier establishes a checked read, a duplicate
// rejection, two checked writes and their order. Nested/error-discard shapes
// use their own operation witnesses instead of borrowing this invariant.
func directReplayKeyRepair(c BusinessCheck) bool {
	if c.Delegation == nil || c.Delegation.Policy != replayDelegationVersion ||
		len(c.Delegation.Operations) != 0 || c.SourceStatus != "DECLARED_GUARD_MISSING" {
		return false
	}
	for _, cause := range c.Causes {
		if cause.Code == "REPLAY_IDENTIFIER_KEY_MISMATCH" {
			return true
		}
	}
	return false
}

// Check the specific ambiguity where a single instruction groups the read
// and write errors under a before-duplicate rejection. A statement that
// explicitly handles only the read error there does not match.
var combinedErrorsBeforeDuplicate = regexp.MustCompile(`(?i)(?:保留|检查|处理)[^。；;\n]{0,20}\bGetState\b[^。；;\n]{0,40}(?:及|和|与|、)[^。；;\n]{0,18}\bPutState\b[^。；;\n]{0,32}(?:并|且)[ \t]*在(?:重复检查|重复判断|判重|查重)(?:之)?前[ \t]*(?:拒绝|返回)`)
