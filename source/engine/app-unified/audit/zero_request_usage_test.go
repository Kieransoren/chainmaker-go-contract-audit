package audit

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZeroRequestPreflightUsageIsKnown(t *testing.T) {
	for _, name := range []string{"authorization", "configuration", "serialization", "context-limit", "private-metadata", "cancelled-before-send"} {
		t.Run(name, func(t *testing.T) {
			c := inputConfig210()
			ctx := context.Background()
			var input interface{} = map[string]string{"source": "package p"}
			want := ""
			switch name {
			case "authorization": c.AllowLive = false; want = "LIVE_MODEL_REQUIRED"
			case "configuration": c.Endpoint = "not-a-url"; want = "INVALID_MODEL_ENDPOINT"
			case "serialization": input = make(chan int); want = "MODEL_INPUT_SERIALIZATION_FAILED"
			case "context-limit": input = map[string]string{"source": strings.Repeat("x", 49000)}; want = "MODEL_CONTEXT_LIMIT_COMPLETE_SOURCE_NOT_SENT"
			case "private-metadata": input = map[string]string{"private_labels": "forbidden"}; want = "PRIVATE_LABEL_FIELD_REJECTED"
			case "cancelled-before-send": var cancel context.CancelFunc; ctx, cancel = context.WithCancel(ctx); cancel(); want = "MODEL_REQUEST_CANCELLED"
			}
			calls := 0
			old := http.DefaultTransport
			defer func() { http.DefaultTransport = old }()
			http.DefaultTransport = roundTrip209(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("must not dispatch") })
			var output ModelOutput
			u, err := callQualityJSON(ctx, c, "Return JSON", input, &output)
			if err == nil || err.Error() != want || calls != 0 || u.Requests != 0 || u.InputTokens != 0 || u.OutputTokens != 0 || u.CostEstimate != 0 || u.CostEstimateUSD != 0 || !u.CostKnown || !u.CostKnownUSD {
				t.Fatalf("pre-send zero usage confused with unknown: err=%v calls=%d usage=%s", err, calls, JSON(u))
			}
		})
	}
}

func TestZeroRequestFixDoesNotApproveSentUnknownUsage(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, name := range []string{"transport-error", "missing-usage", "known-usage"} {
			t.Run(name+map[bool]string{false:"/lifecycle",true:"/legacy"}[legacy], func(t *testing.T) {
				c := inputConfig210(); c.transport209 = !legacy
				calls := 0
				old := http.DefaultTransport; defer func(){http.DefaultTransport=old}()
				http.DefaultTransport=roundTrip209(func(q *http.Request)(*http.Response,error){
					calls++
					if name=="transport-error" { return nil,errors.New("injected transport failure") }
					body:=successEnvelope209
					if name=="missing-usage" { body=`{"choices":[{"message":{"content":"{\"findings\":[]}"},"finish_reason":"stop"}]}` }
					return &http.Response{StatusCode:200,Header:make(http.Header),Body:io.NopCloser(strings.NewReader(body)),Request:q},nil
				})
				var output ModelOutput
				u,err:=callQualityJSON(context.Background(),c,"Return JSON",map[string]string{"source":"package p"},&output)
				if calls!=1||u.Requests!=1 { t.Fatal("request accounting",calls,JSON(u)) }
				if name=="transport-error"&&err==nil { t.Fatal("transport failure hidden") }
				if name=="known-usage" { if err!=nil||!u.CostKnownUSD||u.InputTokens!=2||u.OutputTokens!=3 { t.Fatal("known usage lost",err,JSON(u)) } } else if u.CostKnownUSD||u.InputTokens!=-1||u.OutputTokens!=-1 { t.Fatal("sent unknown became free",JSON(u)) }
			})
		}
	}
}

func TestZeroRequestRunKeepsFailedAuditAndConservativeReservation(t *testing.T) {
	dir,_:=qualityFixture(t,"package p\n//"+strings.Repeat("inert source comment ",2400)+"\nfunc f()string{return \"value\"}\n")
	store:=Store{Root:t.TempDir()};c:=inputConfig210();calls:=0
	old:=http.DefaultTransport;defer func(){http.DefaultTransport=old}()
	http.DefaultTransport=roundTrip209(func(*http.Request)(*http.Response,error){calls++;return nil,errors.New("must not dispatch")})
	r,err:=Run(context.Background(),store,Request{Path:dir,Project:"zero-request-usage",Mode:"audit",Model:c})
	if err!=nil||calls!=0||r.Quality==nil||r.Quality.Execution!="PARTIAL"||r.Gate!="REVIEW_REQUIRED"||len(r.Quality.Calls)!=1||r.Quality.Calls[0].Error!="MODEL_CONTEXT_LIMIT_COMPLETE_SOURCE_NOT_SENT"||r.Usage.Requests!=0||!r.Usage.CostKnownUSD {
		t.Fatalf("preflight Run status or usage: %v calls=%d report=%s",err,calls,JSON(r))
	}
	loaded,_,err:=store.Load(r.ID)
	if err!=nil||loaded.Usage.Requests!=0||!loaded.Usage.CostKnownUSD||loaded.Quality.Semantics!="UNREVIEWED"||loaded.Quality.FixVerification!="NOT_TESTED" { t.Fatal("stored usage or gate",err) }
	var budget Budget
	raw,err:=os.ReadFile(filepath.Join(store.Root,"budget.json"))
	if err!=nil||json.Unmarshal(raw,&budget)!=nil||budget.Requests!=1||budget.ReservedUSD<=0 { t.Fatal("conservative reservation silently released",err,string(raw)) }
}
