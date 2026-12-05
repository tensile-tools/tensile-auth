package authadmin

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// Actions recorded for the routes that change something, and passed to the
// limiter.
const (
	ActionRevokeSession = "admin.revoke_session"
	ActionRevokeUser    = "admin.revoke_user"
	ActionRevokeAgent   = "admin.revoke_agent"
)

// builtin returns the built-in route table. TestOpenAPIMatchesHandlers
// checks it against openapi.json.
func (h *handler) builtin() []route {
	return []route{
		{method: http.MethodGet, path: "/v1/openapi.json", action: "admin.openapi", serve: h.serveOpenAPI},
		{method: http.MethodGet, path: "/v1/me", action: "admin.me", serve: h.getMe},
		{method: http.MethodGet, path: "/v1/stats", action: "admin.stats", serve: h.getStats},
		{method: http.MethodGet, path: "/v1/audit/chain", action: "admin.audit_chain", serve: h.getChain},
		{method: http.MethodGet, path: "/v1/users", action: "admin.list_users", serve: h.listUsers},
		{method: http.MethodGet, path: "/v1/users/{user}", action: "admin.get_user", serve: h.getUser},
		{method: http.MethodPost, path: "/v1/users/{user}/revoke", action: ActionRevokeUser, changes: true, serve: h.revokeUser},
		{method: http.MethodGet, path: "/v1/users/{user}/sessions", action: "admin.list_sessions", serve: h.listSessions},
		{method: http.MethodGet, path: "/v1/users/{user}/connections", action: "admin.list_connections", serve: h.listConnections},
		{method: http.MethodGet, path: "/v1/users/{user}/sessions/{session}", action: "admin.get_session", serve: h.getSession},
		{
			method: http.MethodPost, path: "/v1/users/{user}/sessions/{session}/revoke", action: ActionRevokeSession,
			changes: true, serve: h.revokeSession,
		},
		{method: http.MethodGet, path: "/v1/agents", action: "admin.list_agents", serve: h.listAgents},
		{method: http.MethodGet, path: "/v1/agents/{agent}", action: "admin.get_agent", serve: h.getAgent},
		{method: http.MethodPost, path: "/v1/agents/{agent}/revoke", action: ActionRevokeAgent, changes: true, serve: h.revokeAgent},
		{method: http.MethodGet, path: "/v1/events", action: "admin.list_events", serve: h.listEvents},
		{method: http.MethodGet, path: "/v1/alerts", action: "admin.list_alerts", serve: h.listAlerts},
		{method: http.MethodGet, path: "/v1/signup/settings", action: "admin.get_signup_settings", serve: h.getSignupSettings},
		{method: http.MethodPut, path: "/v1/signup/settings", action: ActionUpdateSignupSettings, changes: true, serve: h.putSignupSettings},
	}
}

// query reads the parameters a route accepts and rejects any other, so a
// misspelled filter fails instead of being ignored.
func query(r *http.Request, allowed ...string) (map[string][]string, error) {
	q := r.URL.Query()
	for k := range q {
		ok := false
		for _, a := range allowed {
			ok = ok || k == a
		}
		if !ok {
			return nil, invalid("Unknown query parameter %q. This route accepts: %s.", k, strings.Join(allowed, ", "))
		}
	}
	return q, nil
}

func one(q map[string][]string, key string) (string, error) {
	switch v := q[key]; len(v) {
	case 0:
		return "", nil
	case 1:
		return v[0], nil
	default:
		return "", invalid("Pass %q at most once.", key)
	}
}

// limit reads the limit parameter: 1 to maxLimit, default defaultLimit.
func limit(q map[string][]string) (int, error) {
	s, err := one(q, "limit")
	if err != nil || s == "" {
		return defaultLimit, err
	}
	n, convErr := strconv.Atoi(s)
	if convErr != nil || n < 1 || n > maxLimit {
		return 0, invalid("Set limit to a whole number from 1 to %d.", maxLimit)
	}
	return n, nil
}

// pathID reads a path wildcard and checks it the way the library checks
// IDs: 1 to 256 bytes without spaces or control characters.
func pathID(r *http.Request, name string) (string, error) {
	return checkID(name, r.PathValue(name))
}

func checkID(name, v string) (string, error) {
	if v == "" || len(v) > 256 || strings.IndexFunc(v, func(c rune) bool { return c <= ' ' || c == 0x7f }) >= 0 {
		return "", invalid("The %s ID must be 1 to 256 bytes without spaces or control characters.", name)
	}
	return v, nil
}

func (h *handler) listUsers(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	q, err := query(r, "cursor", "limit")
	if err != nil {
		return err
	}
	n, err := limit(q)
	if err != nil {
		return err
	}
	c, err := one(q, "cursor")
	if err != nil {
		return err
	}
	after, err := cursorFor(c, cursorUsers)
	if err != nil {
		return err
	}
	users, err := h.svc.Users(r.Context(), auth.UserFilter{After: auth.UserID(after), Limit: n + 1})
	if err != nil {
		return err
	}
	page := users[:min(n, len(users))]
	ids := make([]auth.UserID, len(page))
	for i := range page {
		ids[i] = page[i].User
	}
	profiles := h.profiles(r.Context(), ids...)
	out := userListJSON{Users: make([]userJSON, 0, len(page))}
	for i := range page {
		out.Users = append(out.Users, toUser(&page[i], profiles))
	}
	if len(users) > n {
		out.NextCursor = encodeCursor(cursorUsers, string(users[n-1].User))
	}
	h.send(r.Context(), w, out)
	return nil
}

func (h *handler) userID(r *http.Request) (auth.UserID, error) {
	u, err := pathID(r, "user")
	return auth.UserID(u), err
}

func (h *handler) getUser(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	u, err := h.userID(r)
	if err != nil {
		return err
	}
	return h.writeUser(w, r, u)
}

func (h *handler) writeUser(w http.ResponseWriter, r *http.Request, u auth.UserID) error {
	sum, err := h.svc.User(r.Context(), u)
	if err != nil {
		return err
	}
	h.send(r.Context(), w, userBodyJSON{User: toUser(&sum, h.profiles(r.Context(), sum.User))})
	return nil
}

func (h *handler) revokeUser(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	u, err := h.userID(r)
	if err != nil {
		return err
	}
	if _, err := h.svc.User(r.Context(), u); err != nil {
		return err
	}
	if err := h.svc.RevokeUser(r.Context(), u); err != nil {
		return err
	}
	return h.writeUser(w, r, u)
}

// sessions returns a user's sessions, or ErrNotFound when the user is
// unknown.
func (h *handler) sessions(r *http.Request, u auth.UserID) ([]auth.SessionInfo, error) {
	infos, err := h.svc.Sessions(r.Context(), u)
	if err != nil {
		return nil, err
	}
	if len(infos) == 0 {
		if _, err := h.svc.User(r.Context(), u); err != nil {
			return nil, err
		}
	}
	return infos, nil
}

func (h *handler) listSessions(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	u, err := h.userID(r)
	if err != nil {
		return err
	}
	infos, err := h.sessions(r, u)
	if err != nil {
		return err
	}
	h.send(r.Context(), w, sessionListJSON{Sessions: toSessions(infos, u, h.svc.Runtime().Now())})
	return nil
}

// listConnections lists a user's live OAuth grants for a resource, such
// as MCP clients. Revoke one with the session revoke route on its ID.
func (h *handler) listConnections(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	u, err := h.userID(r)
	if err != nil {
		return err
	}
	if _, err = h.sessions(r, u); err != nil {
		return err
	}
	conns, err := h.svc.Connections(r.Context(), u)
	if err != nil {
		return err
	}
	h.send(r.Context(), w, connectionListJSON{Connections: toConnections(conns)})
	return nil
}

// tree returns the session named in the path and every session delegated
// from it, at any depth, in creation order. The session must belong to the
// user in the path.
func (h *handler) tree(r *http.Request) (u auth.UserID, root *auth.SessionInfo, desc []auth.SessionInfo, err error) {
	u, err = h.userID(r)
	if err != nil {
		return "", nil, nil, err
	}
	id, err := pathID(r, "session")
	if err != nil {
		return "", nil, nil, err
	}
	infos, err := h.svc.Sessions(r.Context(), u)
	if err != nil {
		return "", nil, nil, err
	}
	children := map[auth.SessionID][]int{}
	for i := range infos {
		if infos[i].ID == auth.SessionID(id) {
			root = &infos[i]
		}
		children[infos[i].Parent] = append(children[infos[i].Parent], i)
	}
	if root == nil {
		return "", nil, nil, auth.ErrNotFound
	}
	in := map[int]bool{}
	for queue := children[root.ID]; len(queue) > 0; queue = queue[1:] {
		in[queue[0]] = true
		queue = append(queue, children[infos[queue[0]].ID]...)
	}
	// Keep creation order.
	for i := range infos {
		if in[i] {
			desc = append(desc, infos[i])
		}
	}
	return u, root, desc, nil
}

func (h *handler) getSession(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	u, root, desc, err := h.tree(r)
	if err != nil {
		return err
	}
	now := h.svc.Runtime().Now()
	h.send(r.Context(), w, sessionTreeJSON{Session: toSession(root, u, now), Descendants: toSessions(desc, u, now)})
	return nil
}

func (h *handler) revokeSession(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	_, root, _, err := h.tree(r)
	if err != nil {
		return err
	}
	if err := h.svc.Revoke(r.Context(), root.ID); err != nil {
		return err
	}
	return h.getSession(w, r, p)
}

func (h *handler) listAgents(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	q, err := query(r, "owner", "unclaimed", "disabled", "cursor", "limit")
	if err != nil {
		return err
	}
	n, err := limit(q)
	if err != nil {
		return err
	}
	c, err := one(q, "cursor")
	if err != nil {
		return err
	}
	after, err := cursorFor(c, cursorAgents)
	if err != nil {
		return err
	}
	f, err := agentFilter(q)
	if err != nil {
		return err
	}
	f.After, f.Limit = auth.AgentID(after), n+1
	agents, err := h.svc.Agents(r.Context(), f)
	if err != nil {
		return err
	}
	out := agentListJSON{Agents: make([]agentJSON, 0, min(n, len(agents)))}
	for i := range agents[:min(n, len(agents))] {
		out.Agents = append(out.Agents, toAgent(&agents[i]))
	}
	if len(agents) > n {
		out.NextCursor = encodeCursor(cursorAgents, string(agents[n-1].ID))
	}
	h.send(r.Context(), w, out)
	return nil
}

// agentFilter reads the owner and unclaimed filters of GET /v1/agents.
func agentFilter(q map[string][]string) (auth.AgentFilter, error) {
	owner, err := one(q, "owner")
	if err != nil {
		return auth.AgentFilter{}, err
	}
	if owner != "" {
		if _, err = checkID("owner", owner); err != nil {
			return auth.AgentFilter{}, err
		}
	}
	unclaimed, err := one(q, "unclaimed")
	switch {
	case err != nil:
		return auth.AgentFilter{}, err
	case unclaimed != "" && unclaimed != "true" && unclaimed != "false":
		return auth.AgentFilter{}, invalid("Set unclaimed to true or false.")
	case unclaimed == "true" && owner != "":
		return auth.AgentFilter{}, invalid("An unclaimed agent has no owner. Pass owner or unclaimed=true, not both.")
	}
	disabled, err := one(q, "disabled")
	switch {
	case err != nil:
		return auth.AgentFilter{}, err
	case disabled != "" && disabled != "true" && disabled != "false":
		return auth.AgentFilter{}, invalid("Set disabled to true or false.")
	}
	return auth.AgentFilter{Owner: auth.UserID(owner), Unclaimed: unclaimed == "true", Disabled: disabled == "true"}, nil
}

func (h *handler) getAgent(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	id, err := pathID(r, "agent")
	if err != nil {
		return err
	}
	return h.writeAgent(w, r, auth.AgentID(id))
}

func (h *handler) writeAgent(w http.ResponseWriter, r *http.Request, id auth.AgentID) error {
	a, err := h.svc.Agent(r.Context(), id)
	if err != nil {
		return err
	}
	out := agentBodyJSON{Agent: toAgent(&a), Sessions: []sessionJSON{}}
	if a.Owner != "" {
		infos, err := h.svc.Sessions(r.Context(), a.Owner)
		if err != nil {
			return err
		}
		now := h.svc.Runtime().Now()
		for i := range infos {
			if infos[i].Agent == a.ID {
				out.Sessions = append(out.Sessions, toSession(&infos[i], a.Owner, now))
			}
		}
	}
	h.send(r.Context(), w, out)
	return nil
}

func (h *handler) revokeAgent(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	id, err := pathID(r, "agent")
	if err != nil {
		return err
	}
	if err := h.svc.RevokeAgent(r.Context(), auth.AgentID(id)); err != nil {
		return err
	}
	return h.writeAgent(w, r, auth.AgentID(id))
}

var kindPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// eventFilter reads the filters of GET /v1/events.
func eventFilter(q map[string][]string) (auth.EventFilter, error) {
	var f auth.EventFilter
	for _, p := range []struct {
		key string
		dst *string
	}{{"user", (*string)(&f.User)}, {"agent", (*string)(&f.Agent)}, {"actor", (*string)(&f.Actor)}} {
		v, err := one(q, p.key)
		if err != nil {
			return f, err
		}
		if v != "" {
			if _, err := checkID(p.key, v); err != nil {
				return f, err
			}
		}
		*p.dst = v
	}
	for _, v := range q["kind"] {
		for k := range strings.SplitSeq(v, ",") {
			if !kindPattern.MatchString(k) {
				return f, invalid("Each kind must be an event kind such as token_reused: lowercase letters, digits, and underscores.")
			}
			f.Kinds = append(f.Kinds, auth.EventKind(k))
		}
	}
	if len(f.Kinds) > 32 {
		return f, invalid("Pass at most 32 kinds.")
	}
	return f, nil
}

func (h *handler) listEvents(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	q, err := query(r, "user", "agent", "actor", "kind", "order", "cursor", "limit")
	if err != nil {
		return err
	}
	f, err := eventFilter(q)
	if err != nil {
		return err
	}
	if f.Limit, err = limit(q); err != nil {
		return err
	}
	order, err := one(q, "order")
	if err != nil {
		return err
	}
	switch order {
	case "", "desc":
		f.Descending = true
	case "asc":
	default:
		return invalid("Set order to asc or desc.")
	}
	if cerr := applyEventCursor(q, &f, order); cerr != nil {
		return cerr
	}
	n := f.Limit
	f.Limit = n + 1
	evs, err := h.svc.Events(r.Context(), f)
	if err != nil {
		return err
	}
	out := eventListJSON{Events: make([]eventJSON, 0, min(n, len(evs)))}
	for i := range evs[:min(n, len(evs))] {
		out.Events = append(out.Events, toEvent(&evs[i]))
	}
	if len(evs) > n {
		route := cursorEventsAsc
		if f.Descending {
			route = cursorEventsDesc
		}
		out.NextCursor = encodeCursor(route, strconv.FormatInt(evs[n-1].Seq, 10))
	}
	h.send(r.Context(), w, out)
	return nil
}

// applyEventCursor sets f's order and bound from the cursor. The cursor
// carries its order, which must agree with an explicit order parameter.
func applyEventCursor(q map[string][]string, f *auth.EventFilter, order string) error {
	c, err := one(q, "cursor")
	if err != nil || c == "" {
		return err
	}
	route, value, err := decodeCursor(c)
	if err != nil {
		return err
	}
	seq, err := seqCursor(value)
	if err != nil {
		return err
	}
	switch {
	case route == cursorEventsDesc && order != "asc":
		f.Descending, f.BeforeSeq = true, seq
	case route == cursorEventsAsc && order != "desc":
		f.Descending, f.AfterSeq = false, seq
	default:
		return badCursor()
	}
	return nil
}

// ActionUpdateSignupSettings is the limiter action for changing the
// signup override.
const ActionUpdateSignupSettings = "admin.update_signup_settings"

// maxSettingsBody caps the body of PUT /v1/signup/settings.
const maxSettingsBody = 16 << 10

// getSignupSettings shows the agent self-signup policy in effect, the
// code policy it can't exceed, and the stored override with its version
// as the ETag.
func (h *handler) getSignupSettings(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	return h.writeSignupSettings(w, r)
}

func (h *handler) writeSignupSettings(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	out := signupSettingsJSON{settingsJSON: settingsFields(h.svc.SignupSettings(ctx)), Source: "code"}
	if h.svc.SignupOverridesOn() {
		o, v, err := h.svc.SignupOverrideNow(ctx)
		if err != nil {
			return err
		}
		code := settingsFields(h.svc.SignupCodeSettings())
		ov := overrideFields(o)
		out.Source, out.Code, out.Override, out.Version = "code_and_override", &code, &ov, &v
		w.Header().Set("ETag", strconv.Quote(strconv.FormatInt(v, 10)))
	}
	h.send(ctx, w, out)
	return nil
}

// putSignupSettings replaces the signup override. It needs If-Match with
// the version from GET, so two admins can't overwrite each other.
func (h *handler) putSignupSettings(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	match := r.Header.Get("If-Match")
	if match == "" {
		return &Error{
			Status: http.StatusPreconditionRequired, Code: CodePreconditionRequired,
			Message: "Send If-Match with the ETag from GET /v1/signup/settings, so you don't overwrite someone else's change.",
		}
	}
	unq, err := strconv.Unquote(match)
	if err != nil {
		unq = match
	}
	version, err := strconv.ParseInt(unq, 10, 64)
	if err != nil || version < 0 {
		return invalid("Set If-Match to the ETag from GET /v1/signup/settings, for example \"3\".")
	}
	var in overrideJSON
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSettingsBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return invalid("Send a JSON object with only these fields: paused, max_unclaimed, claim_window_seconds, scopes, deny_types, require_verified_type. %v", err)
	}
	if in.ClaimWindowSeconds < 0 || in.MaxUnclaimed < 0 {
		return invalid("Set max_unclaimed and claim_window_seconds to 0 to keep the code value, or a smaller positive number.")
	}
	o := auth.SignupOverride{
		Paused: in.Paused, MaxUnclaimed: in.MaxUnclaimed, ClaimWindow: time.Duration(in.ClaimWindowSeconds) * time.Second,
		Scopes: in.Scopes, DenyTypes: in.DenyTypes, RequireVerifiedType: in.RequireVerifiedType,
	}
	if _, err := h.svc.SetSignupOverride(r.Context(), p, o, version); err != nil {
		return err
	}
	return h.writeSignupSettings(w, r)
}

func settingsFields(st auth.SignupSettings) settingsJSON {
	return settingsJSON{
		Enabled: st.Enabled, Paused: st.Paused, Scopes: orEmpty(st.Scopes),
		ClaimWindowSeconds: int64(st.ClaimWindow.Seconds()), SessionIdleSeconds: int64(st.SessionIdle.Seconds()),
		MaxUnclaimed: st.MaxUnclaimed, AllowTypes: orEmpty(st.AllowTypes), DenyTypes: orEmpty(st.DenyTypes),
		RequireVerifiedType: st.RequireVerifiedType,
		Hooks:               signupHooksJSON{Verifier: st.HasVerifier, WorkCheck: st.HasWorkCheck, Admit: st.HasAdmit},
	}
}

func overrideFields(o auth.SignupOverride) overrideJSON {
	return overrideJSON{
		Paused: o.Paused, MaxUnclaimed: o.MaxUnclaimed, ClaimWindowSeconds: int64(o.ClaimWindow.Seconds()),
		Scopes: o.Scopes, DenyTypes: orEmpty(o.DenyTypes), RequireVerifiedType: o.RequireVerifiedType,
	}
}

// orEmpty returns s, or an empty slice for nil, so JSON shows [].
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// getMe describes the caller's own session, so a client knows before it
// tries whether a change needs a step-up first.
func (h *handler) getMe(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	me := toMe(p, h.svc.Runtime().Now(), h.freshness)
	if p.User != "" {
		prof, ok := h.profiles(r.Context(), p.User)[p.User]
		me.Profile = toProfile(prof, ok)
	}
	h.send(r.Context(), w, me)
	return nil
}

// statsWindow is the window of events_last_24h.
const statsWindow = 24 * time.Hour

func (h *handler) getStats(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	c, err := h.svc.Counts(r.Context(), statsWindow)
	if err != nil {
		return err
	}
	h.send(r.Context(), w, statsJSON{
		Users: c.Users, LiveSessions: c.LiveSessions, EventsLast24h: c.EventsSince,
		Agents: agentCountsJSON{Active: c.ActiveAgents, Unclaimed: c.UnclaimedAgents, Disabled: c.DisabledAgents},
	})
	return nil
}
