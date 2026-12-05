package mcpauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// reservedKeys are the JSON-RPC and MCP keys the scope check reads. A key
// that differs from one of them only in case is refused, because parsers
// disagree on whether it matches (encoding/json matches it; others
// don't).
var reservedKeys = []string{"jsonrpc", "id", "method", "params", "name"}

// errBody is the root of every refusal by parseCalls.
var errBody = errors.New("mcpauth: ambiguous or malformed body")

func bodyErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errBody, fmt.Sprintf(format, a...))
}

// parseCalls reads the tools/call requests of a JSON-RPC body strictly:
// one message object or a non-empty batch of message objects; no
// duplicate key in any object at any depth; no key in a message or its
// params that differs from a reserved key only in case; method a string;
// params, when present, an object; and a tools/call with a string name.
// Anything else is an error, never a pass-through, so the HTTP check and
// the SDK can't read the same bytes as different tools.
func parseCalls(body []byte) ([]rpcCall, error) {
	if err := noDuplicateKeys(body); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, bodyErr("empty body")
	}
	var raws []json.RawMessage
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &raws); err != nil || len(raws) == 0 {
			return nil, bodyErr("a batch must be a non-empty array of messages")
		}
	} else {
		raws = []json.RawMessage{trimmed}
	}
	var calls []rpcCall
	for _, raw := range raws {
		c, isCall, err := parseMessage(raw)
		if err != nil {
			return nil, err
		}
		if isCall {
			calls = append(calls, c)
		}
	}
	return calls, nil
}

// parseMessage reads one message object.
func parseMessage(raw json.RawMessage) (call rpcCall, isCall bool, err error) {
	var msg map[string]json.RawMessage
	if json.Unmarshal(raw, &msg) != nil || msg == nil {
		return rpcCall{}, false, bodyErr("a message must be a JSON object")
	}
	if err := exactKeys(msg); err != nil {
		return rpcCall{}, false, err
	}
	var method string
	if m, ok := msg["method"]; ok {
		if json.Unmarshal(m, &method) != nil {
			return rpcCall{}, false, bodyErr("method must be a string")
		}
	}
	var params map[string]json.RawMessage
	if p, ok := msg["params"]; ok {
		if json.Unmarshal(p, &params) != nil || params == nil {
			return rpcCall{}, false, bodyErr("params must be an object")
		}
		if err := exactKeys(params); err != nil {
			return rpcCall{}, false, err
		}
	}
	// params.name must be a string in every message, not only in a call,
	// so no body reads one way here and fails to read in another JSON
	// decoder (invariant 166).
	var name string
	n, hasName := params["name"]
	if hasName && json.Unmarshal(n, &name) != nil {
		return rpcCall{}, false, bodyErr("params.name must be a string")
	}
	if method != "tools/call" {
		return rpcCall{}, false, nil
	}
	if !hasName || name == "" {
		return rpcCall{}, false, bodyErr("tools/call needs params.name, a string")
	}
	return rpcCall{tool: name, args: params["arguments"]}, true, nil
}

// exactKeys refuses a key that differs from a reserved key only in case.
func exactKeys(obj map[string]json.RawMessage) error {
	for k := range obj {
		for _, r := range reservedKeys {
			if k != r && strings.EqualFold(k, r) {
				return bodyErr("key %q differs from %q only in case", k, r)
			}
		}
	}
	return nil
}

// maxDepth is the deepest nesting of objects and arrays a body may have.
// MCP JSON-RPC needs a handful of levels; tool arguments rarely need more
// than a few more.
const maxDepth = 64

// frame is an open object or array in noDuplicateKeys' walk.
type frame struct {
	object  bool
	wantKey bool // in an object, the next token is a key or '}'
	seen    map[string]bool
}

// noDuplicateKeys refuses a body that isn't exactly one JSON value, that
// nests objects and arrays deeper than maxDepth, or that has an object
// with the same key twice at any depth: parsers disagree on which one
// wins. It walks the tokens with an explicit stack, so no body can
// exhaust the goroutine's stack.
func noDuplicateKeys(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var stack []*frame
	done := false // one whole top-level value has been read
	for {
		tok, err := dec.Token()
		switch {
		case errors.Is(err, io.EOF) && done && len(stack) == 0:
			return nil
		case err != nil:
			return bodyErr("not JSON")
		case done:
			return bodyErr("trailing data after the JSON value")
		}
		if top := topFrame(stack); top != nil && top.wantKey {
			closed, keyErr := top.key(tok)
			if keyErr != nil {
				return keyErr
			}
			if closed {
				stack = stack[:len(stack)-1]
				done = valueDone(stack)
			}
			continue
		}
		if stack, done, err = value(stack, tok); err != nil {
			return err
		}
	}
}

// value reads a token where a value goes: a scalar, or a container's
// opening or closing delimiter. It returns the new stack and whether the
// top-level value ended.
func value(stack []*frame, tok json.Token) (next []*frame, done bool, err error) {
	d, isDelim := tok.(json.Delim)
	switch {
	case !isDelim:
		return stack, valueDone(stack), nil
	case d == '{' || d == '[':
		if len(stack) >= maxDepth {
			return nil, false, bodyErr("nested deeper than %d levels", maxDepth)
		}
		return append(stack, &frame{object: d == '{', wantKey: d == '{', seen: map[string]bool{}}), false, nil
	default: // ']'; json.Decoder refuses a mismatched close
		stack = stack[:len(stack)-1]
		return stack, valueDone(stack), nil
	}
}

// topFrame returns the innermost open frame, or nil.
func topFrame(stack []*frame) *frame {
	if len(stack) == 0 {
		return nil
	}
	return stack[len(stack)-1]
}

// key reads a token where an object expects a key: the key, which it
// records, or '}', for which it reports closed.
func (f *frame) key(tok json.Token) (closed bool, err error) {
	if d, ok := tok.(json.Delim); ok && d == '}' {
		return true, nil
	}
	key, ok := tok.(string)
	switch {
	case !ok:
		return false, bodyErr("not JSON")
	case f.seen[key]:
		return false, bodyErr("duplicate key %q", key)
	}
	f.seen[key] = true
	f.wantKey = false
	return false, nil
}

// valueDone records that a value ended inside stack: an object expects a
// key next. It reports whether the value was the top-level one.
func valueDone(stack []*frame) bool {
	if len(stack) == 0 {
		return true
	}
	if top := stack[len(stack)-1]; top.object {
		top.wantKey = true
	}
	return false
}
