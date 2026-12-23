package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lcleveland/falcon-mcp/internal/config"
)

// recorder answers by method and path and records each request.
type recorder struct {
	mu      sync.Mutex
	replies map[string]string // "METHOD /path" -> body
	seen    []request
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, request{req.Method, req.URL.Path, req.URL.RawQuery, string(b)})
	body, ok := r.replies[req.Method+" "+req.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"errors":[{"code":404,"message":"no reply"}]}`)
		return
	}
	io.WriteString(w, body)
}

func (r *recorder) requests() []request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]request(nil), r.seen...)
}

// search_all is a POST: filter, sort, limit and the after token go in the
// body, and the token comes back as the cursor.
func TestSearchAllSendsBody(t *testing.T) {
	r := &recorder{replies: map[string]string{
		"POST /alerts/combined/alerts/v1": `{"meta":{"pagination":{"after":"tok-2"}},"resources":[{"composite_id":"a1","status":"new"}]}`,
	}}
	cs := sessionWith(t, &config.Config{}, nil, http.StatusCreated, r.ServeHTTP)
	args := map[string]any{"action": "search_all", "filter": "status:'new'", "sort": "created_timestamp|desc", "limit": 10}
	out, isErr, text := callTool(t, cs, "falcon_alert", args)
	if isErr || out["next_cursor"] == nil {
		t.Fatal(text, out)
	}
	var body map[string]any
	json.Unmarshal([]byte(r.requests()[0].Body), &body)
	if body["filter"] != "status:'new'" || body["sort"] != "created_timestamp|desc" || body["limit"] != float64(10) || body["after"] != nil || r.requests()[0].Query != "" {
		t.Errorf("first page: query %q body %v", r.requests()[0].Query, body)
	}
	args["cursor"] = out["next_cursor"]
	callTool(t, cs, "falcon_alert", args)
	json.Unmarshal([]byte(r.requests()[1].Body), &body)
	if body["after"] != "tok-2" {
		t.Errorf("second page body %v", body)
	}
}

// An after-paged query hydrates its ids like an offset-paged one.
func TestAfterPagedHydration(t *testing.T) {
	r := &recorder{replies: map[string]string{
		"GET /filevantage/queries/changes/v3":  `{"meta":{"pagination":{"after":"tok-2"}},"resources":["c2","c1"]}`,
		"GET /filevantage/entities/changes/v2": `{"resources":[{"id":"c1"},{"id":"c2"}]}`,
	}}
	cs := sessionWith(t, &config.Config{}, nil, http.StatusCreated, r.ServeHTTP)
	out, isErr, text := callTool(t, cs, "falcon_filevantage", map[string]any{"action": "search_changes"})
	res, _ := out["results"].([]any)
	if isErr || len(res) != 2 || res[0].(map[string]any)["id"] != "c2" || out["next_cursor"] == nil {
		t.Fatal(text, out)
	}
	callTool(t, cs, "falcon_filevantage", map[string]any{"action": "search_changes", "cursor": out["next_cursor"]})
	if q := query(t, r.requests()[2].Query); q.Get("after") != "tok-2" {
		t.Errorf("second page query %s", r.requests()[2].Query)
	}
}

// Writes on hosts ask the user first when the client can elicit; a decline
// sends nothing. A client without elicitation is not asked.
func TestElicitConfirmsHostWrites(t *testing.T) {
	cfg := &config.Config{Allow: map[string]bool{"it-automation": true, "scans": true}, MaxBulk: 1000}
	run := map[string]any{"action": "run_task", "reason": "patch audit", "body": map[string]any{"task_id": "t1", "target": "platform_name:'Linux'"}}
	for _, c := range []struct {
		answer string // "" for a client without elicitation
		sent   bool
	}{{"accept", true}, {"decline", false}, {"cancel", false}, {"", true}} {
		r := &recorder{replies: map[string]string{"POST /it-automation/entities/task-executions/v1": `{"resources":[{"id":"e1"}]}`}}
		var asked string
		opts := &mcp.ClientOptions{}
		if c.answer != "" {
			opts.ElicitationHandler = func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
				asked = req.Params.Message
				return &mcp.ElicitResult{Action: c.answer}, nil
			}
		}
		cs := sessionLog(t, cfg, nil, http.StatusCreated, r.ServeHTTP, nil, opts)
		_, isErr, text := callTool(t, cs, "falcon_patch_write", run)
		if sent := len(r.requests()) > 0; sent != c.sent || isErr == c.sent {
			t.Errorf("%q: sent %v, error %v: %s", c.answer, sent, isErr, text)
		}
		if c.answer != "" && (!strings.Contains(asked, "falcon_patch_write run_task") || !strings.Contains(asked, "patch audit")) {
			t.Errorf("%q: asked %q", c.answer, asked)
		}
		// scans is not in askFirst: no question.
		asked = ""
		r.replies["POST /ods/entities/scans/v1"] = `{"resources":[{"id":"s1"}]}`
		callTool(t, cs, "falcon_ods_write", map[string]any{"action": "create_scan", "reason": "x", "body": map[string]any{"hosts": []string{"h"}}})
		if asked != "" {
			t.Errorf("create_scan asked %q", asked)
		}
	}
}

// cancel_scans sends ids in a body; cancel_task_execution its one id.
func TestScanAndTaskCancelBodies(t *testing.T) {
	r := &recorder{replies: map[string]string{
		"POST /ods/entities/scan-control-actions/cancel/v1":     `{"resources":["s1"]}`,
		"POST /it-automation/entities/task-execution-cancel/v1": `{"resources":[{"id":"e1"}]}`,
	}}
	cfg := &config.Config{Allow: map[string]bool{"it-automation": true, "scans": true}, MaxBulk: 1000}
	cs := sessionWith(t, cfg, nil, http.StatusCreated, r.ServeHTTP)
	if _, isErr, text := callTool(t, cs, "falcon_ods_write", map[string]any{"action": "cancel_scans", "ids": []string{"s1"}, "reason": "x"}); isErr {
		t.Fatal(text)
	}
	if _, isErr, text := callTool(t, cs, "falcon_patch_write", map[string]any{"action": "cancel_task_execution", "id": "e1", "reason": "x"}); isErr {
		t.Fatal(text)
	}
	if rs := r.requests(); len(rs) != 2 || rs[0].Body != `{"ids":["s1"]}` || rs[1].Body != `{"task_execution_id":"e1"}` {
		t.Errorf("requests %+v", rs)
	}
}

// The answer is bound to its call: only a retry with the same arguments and
// the state the server issued, used once, goes through.
func TestConfirmationBoundToCall(t *testing.T) {
	r := &recorder{replies: map[string]string{"POST /it-automation/entities/task-executions/v1": `{"resources":[{"id":"e1"}]}`}}
	cfg := &config.Config{Allow: map[string]bool{"it-automation": true}, MaxBulk: 1000}
	opts := &mcp.ClientOptions{
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return &mcp.ElicitResult{Action: "accept"}, nil
		},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true}, // drive the retries by hand
	}
	cs := sessionLog(t, cfg, nil, http.StatusCreated, r.ServeHTTP, nil, opts)
	args := map[string]any{"action": "run_task", "reason": "patch audit", "body": map[string]any{"task_id": "t1", "target": "platform_name:'Linux'"}}
	call := func(args map[string]any, state string) *mcp.CallToolResult {
		t.Helper()
		p := &mcp.CallToolParams{Name: "falcon_patch_write", Arguments: args}
		if state != "-" {
			p.InputResponses = mcp.InputResponseMap{confirmID: &mcp.ElicitResult{Action: "accept"}}
			p.RequestState = state
		}
		res, err := cs.CallTool(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	first := call(args, "-")
	if !first.NeedsInput() || first.RequestState == "" || len(r.requests()) != 0 {
		t.Fatalf("first call: %+v", first)
	}
	changed := map[string]any{"action": "run_task", "reason": "patch audit", "body": map[string]any{"task_id": "t1", "target": "*"}}
	for name, res := range map[string]*mcp.CallToolResult{
		"changed args":  call(changed, first.RequestState),
		"missing state": call(args, ""),
		"forged state":  call(args, "a.1.b"),
	} {
		if !res.IsError || len(r.requests()) != 0 {
			t.Errorf("%s: %+v, %d sent", name, res, len(r.requests()))
		}
	}
	if res := call(args, first.RequestState); res.IsError || len(r.requests()) != 1 {
		t.Fatalf("matching retry: %+v, %d sent", res, len(r.requests()))
	}
	if res := call(args, first.RequestState); !res.IsError || len(r.requests()) != 1 {
		t.Errorf("replay: %+v, %d sent", res, len(r.requests()))
	}
}

// Ticking batch approves the same write on other targets for askTTL; any
// other change (here the reason) asks again. The hostname check still runs
// per host.
func TestBatchApprovalCoversOtherTargetsOnly(t *testing.T) {
	batches.Lock()
	clear(batches.m)
	batches.Unlock()
	f := &fakeWrites{}
	hosts := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/devices/entities/devices/v2" {
			f.ServeHTTP(w, r)
			return
		}
		var in struct{ IDs []string }
		json.NewDecoder(r.Body).Decode(&in)
		fmt.Fprintf(w, `{"resources":[{"device_id":%q,"hostname":"WS-0001"}]}`, in.IDs[0])
	}
	cfg := &config.Config{Allow: map[string]bool{"containment": true}, MaxBulk: 1000}
	asked := 0
	opts := &mcp.ClientOptions{ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		asked++
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"batch": true}}, nil
	}}
	cs := sessionLog(t, cfg, nil, http.StatusAccepted, hosts, nil, opts)
	for _, c := range []struct {
		id, confirm, reason string
		asked               int
		ok                  bool
	}{
		{"aid-1", "WS-0001", "r", 1, true},
		{"aid-2", "WS-0001", "r", 1, true},     // other host: batched
		{"aid-3", "WS-9999", "r", 1, false},    // batched, but the hostname check refuses it
		{"aid-4", "WS-0001", "other", 2, true}, // other reason: asks
	} {
		_, isErr, text := callTool(t, cs, "falcon_host_write", map[string]any{"action": "lift_containment", "id": c.id, "confirm": c.confirm, "reason": c.reason})
		if asked != c.asked || isErr == c.ok {
			t.Errorf("%s %q: asked %d, error %v: %s", c.id, c.reason, asked, isErr, text)
		}
	}
	if w := f.writes(); len(w) != 3 {
		t.Errorf("writes %+v", w)
	}
}
