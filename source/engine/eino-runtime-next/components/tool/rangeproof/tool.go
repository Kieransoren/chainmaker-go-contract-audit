package rangeproof

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// BoundTool is a pure readonly Eino tool. Its source/range is fixed by the host,
// never supplied or replaced by model arguments. Each invocation owns its AST.
type BoundTool struct{ binding Binding }
type ToolOutput struct {
	Proof Result `json:"proof"`
	Error string `json:"error,omitempty"`
}

var _ tool.InvokableTool = (*BoundTool)(nil)

func NewBoundTool(source []byte, function string, min, max int64) (*BoundTool, error) {
	b, err := BindSource(source, function, min, max)
	if err != nil {
		return nil, err
	}
	return &BoundTool{b}, nil
}
func (t *BoundTool) Binding() Binding { return t.binding }
func (t *BoundTool) Info(ctx context.Context) (*schema.ToolInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &schema.ToolInfo{Name: "verify_bound_range_advice", Desc: "Check an exact replacement rejection predicate against the HOST-bound source integer range. No source/policy changes, SDK effects or complete-patch approval.", ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{"expression": {Type: schema.String, Required: true}, "reject_when_true": {Type: schema.Boolean, Required: true}})}, nil
}
func (t *BoundTool) InvokableRun(ctx context.Context, arguments string, _ ...tool.Option) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(arguments) > 16384 {
		return "", errors.New("RANGE_TOOL_ARGUMENT_BYTES_LIMIT")
	}
	d := json.NewDecoder(bytes.NewBufferString(arguments))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return "", errors.New("RANGE_TOOL_OBJECT_REQUIRED")
	}
	seen := map[string]bool{}
	var p Proposal
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || (name != "expression" && name != "reject_when_true") {
			return "", errors.New("RANGE_TOOL_DUPLICATE_OR_UNKNOWN_FIELD")
		}
		seen[name] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return "", errors.New("RANGE_TOOL_ARGUMENT_INVALID")
		}
		if name == "expression" {
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &p.Expression) != nil {
				return "", errors.New("RANGE_TOOL_EXPRESSION_STRING_REQUIRED")
			}
		}
		if name == "reject_when_true" {
			if !bytes.Equal(raw, []byte("true")) && !bytes.Equal(raw, []byte("false")) {
				return "", errors.New("RANGE_TOOL_BOOLEAN_REQUIRED")
			}
			p.RejectWhenTrue = bytes.Equal(raw, []byte("true"))
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || !seen["expression"] || !seen["reject_when_true"] {
		return "", errors.New("RANGE_TOOL_REQUIRED_FIELDS_MISSING")
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return "", errors.New("RANGE_TOOL_TRAILING_DATA")
	}
	proof, err := Prove(t.binding.Spec, p)
	out := ToolOutput{Proof: proof}
	if err != nil {
		out.Error = err.Error()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(out)
	return string(raw), err
}
