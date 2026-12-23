package tools

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// askFirst are the capabilities whose writes act on hosts or cannot be
// undone; the person at the client confirms each one when it supports
// elicitation.
var askFirst = map[string]bool{"containment": true, "destructive": true, "rtr-respond": true, "it-automation": true, "uninstall-token": true}

// confirmID is the input request id of the person's answer.
const confirmID = "falcon-confirm"

// askTTL is how long an answer stays valid.
const askTTL = 10 * time.Minute

// askKey signs request states; it lives as long as the process, so a
// restart only means asking again.
var askKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}()

// spent holds the nonces of answered states until they expire, so one
// answer authorizes one call.
var spent = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

// batches holds batch digests (callDigest without the target) the person
// approved for every target, until they expire.
var batches = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

// targetFields name the hosts or objects a write acts on; a batch approval
// covers calls that differ only in these. filter is kept: it can widen to
// any number of hosts.
var targetFields = []string{"id", "ids", "confirm"}

var errUnbound = errors.New("not sent: the confirmation does not match this call (changed arguments, replayed, expired or missing); call again to be asked")

// askUser puts a write in askFirst in front of the person before it is
// sent. It returns the input-required result to send back, nil to go on, or
// an error when they said no or the answer does not belong to this call.
// The SDK carries the round trip on both protocol versions (MRTR on
// 2026-07-28, a server-sent elicitation before it), but keeps no state
// between rounds: the request state is nonce.unixtime.HMAC over the tool
// name and the call's canonical arguments, so a retry with other arguments,
// a replay, an expired or a missing state is refused. A client without
// elicitation is not asked: the capability flag, reason and confirm inputs
// stay the guard, as before.
func (d Deps) askUser(req *mcp.CallToolRequest, tool string, a Action, in Input) (*mcp.CallToolResult, error) {
	if !askFirst[a.Capability] || req == nil || req.Params == nil {
		return nil, nil
	}
	if r, ok := req.Params.InputResponses[confirmID]; ok {
		if err := verifyState(req, time.Now()); err != nil {
			return nil, err
		}
		if e, ok := r.(*mcp.ElicitResult); ok && e.Action == "accept" {
			if e.Content["batch"] == true {
				if b, err := batchDigest(req); err == nil {
					batches.Lock()
					batches.m[b] = time.Now().Add(askTTL)
					batches.Unlock()
				}
			}
			return nil, nil
		}
		return nil, fmt.Errorf("not sent: the user did not confirm %s %s", tool, a.Name)
	}
	if req.Session == nil {
		return nil, nil
	}
	if caps := req.ClientCapabilities(); caps == nil || caps.Elicitation == nil {
		return nil, nil
	}
	// Writes refused without an API call are not put to the person first.
	if !d.Config.Allow[a.Capability] || strings.TrimSpace(in.Reason) == "" {
		return nil, nil
	}
	if batched(req, time.Now()) {
		return nil, nil
	}
	state, err := newState(req, time.Now())
	if err != nil {
		return nil, err
	}
	target := in.ID
	if len(in.IDs) > 0 {
		target = strings.Join(in.IDs, ", ")
	} else if in.Filter != "" {
		target = "filter " + in.Filter
	}
	msg := fmt.Sprintf("Allow %s %s (%s capability)", tool, a.Name, a.Capability)
	if target != "" {
		msg += " on " + target
	}
	if in.Command != "" {
		msg += ": " + in.Command
	}
	msg += "? Reason: " + strings.TrimSpace(in.Reason)
	return &mcp.CallToolResult{
		InputRequests: mcp.InputRequestMap{confirmID: &mcp.ElicitParams{
			Message: msg,
			RequestedSchema: &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{
				"batch": {Type: "boolean", Default: json.RawMessage("false"), Title: "Apply to the rest of this batch",
					Description: "For 10 minutes, the same action, reason and settings on other hosts or objects run without asking"},
			}},
		}},
		RequestState: state,
	}, nil
}

// callDigest is the tool name plus the arguments re-encoded with sorted
// keys, so the same call hashes the same however the client ordered its JSON.
func callDigest(req *mcp.CallToolRequest) (string, error) {
	var args any
	if len(req.Params.Arguments) > 0 {
		if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
			return "", err
		}
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	return req.Params.Name + "\x00" + string(b), nil
}

// batchDigest is callDigest without targetFields.
func batchDigest(req *mcp.CallToolRequest) (string, error) {
	var args map[string]any
	if len(req.Params.Arguments) > 0 {
		if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
			return "", err
		}
	}
	for _, f := range targetFields {
		delete(args, f)
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	return req.Params.Name + "\x00" + string(b), nil
}

// batched reports whether the person approved this call's batch and it has
// not expired.
func batched(req *mcp.CallToolRequest, now time.Time) bool {
	b, err := batchDigest(req)
	if err != nil {
		return false
	}
	batches.Lock()
	defer batches.Unlock()
	return now.Before(batches.m[b])
}

func sign(nonce, at, digest string) string {
	m := hmac.New(sha256.New, askKey)
	m.Write([]byte(nonce + "\x00" + at + "\x00" + digest))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// newState is nonce.unixtime.mac for this call.
func newState(req *mcp.CallToolRequest, now time.Time) (string, error) {
	digest, err := callDigest(req)
	if err != nil {
		return "", err
	}
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	nonce, at := base64.RawURLEncoding.EncodeToString(n), strconv.FormatInt(now.Unix(), 10)
	return nonce + "." + at + "." + sign(nonce, at, digest), nil
}

// verifyState checks the echoed state belongs to this exact call, is fresh
// and unused, and spends it.
func verifyState(req *mcp.CallToolRequest, now time.Time) error {
	parts := strings.Split(req.Params.RequestState, ".")
	if len(parts) != 3 {
		return errUnbound
	}
	digest, err := callDigest(req)
	if err != nil {
		return errUnbound
	}
	if !hmac.Equal([]byte(parts[2]), []byte(sign(parts[0], parts[1], digest))) {
		return errUnbound
	}
	at, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || now.Sub(time.Unix(at, 0)) > askTTL || at > now.Unix()+60 {
		return errUnbound
	}
	spent.Lock()
	defer spent.Unlock()
	for k, exp := range spent.m {
		if now.After(exp) {
			delete(spent.m, k)
		}
	}
	if _, used := spent.m[parts[0]]; used {
		return errUnbound
	}
	spent.m[parts[0]] = time.Unix(at, 0).Add(askTTL)
	return nil
}
