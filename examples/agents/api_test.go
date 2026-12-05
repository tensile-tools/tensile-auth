package main

// api_test.go drives every API route through the real tensile-auth stack
// and checks who each route admits and refuses.

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"testing"
)

func TestHouseholdRoutes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, bob, kid := ta.seedHousehold()
	aliceTok, bobTok := ta.tokenOf(alice), ta.tokenOf(bob)
	_, eveID := ta.seedPerson("eve@example.com", "Eve")
	house := "/api/v1/households/" + itoa(hh)
	kidMember := fmt.Sprintf("%s/members/%d", house, kid.ID)

	tests := []struct {
		name         string
		method, path string
		token        string
		body         any
		want         int
	}{
		{"a member lists households", http.MethodGet, "/api/v1/households", bobTok, nil, http.StatusOK},
		{"creating a household needs a sign-in", http.MethodPost, "/api/v1/households", "", map[string]string{"name": "X"}, http.StatusUnauthorized},
		{"a member reads the household", http.MethodGet, house, bobTok, nil, http.StatusOK},
		{"a non-member can't read it", http.MethodGet, house, ta.token(eveID), nil, http.StatusForbidden},
		{"an adult can't change a role", http.MethodPatch, kidMember, bobTok, map[string]string{"role": "adult"}, http.StatusForbidden},
		{"an owner changes a role", http.MethodPatch, kidMember, aliceTok, map[string]string{"role": "adult"}, http.StatusOK},
		{"an adult can't remove a member", http.MethodDelete, kidMember, bobTok, nil, http.StatusForbidden},
		{"an owner removes a member", http.MethodDelete, kidMember, aliceTok, nil, http.StatusOK},
	}
	for _, tt := range tests {
		if code, body := ta.call(tt.method, tt.path, tt.token, tt.body); code != tt.want {
			t.Errorf("%s: %s %s = %d, want %d: %s", tt.name, tt.method, tt.path, code, tt.want, body)
		}
	}
}

func TestTaskRoutes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, bob, kid := ta.seedHousehold()
	aliceTok, bobTok, kidTok := ta.tokenOf(alice), ta.tokenOf(bob), ta.tokenOf(kid)
	tasks := "/api/v1/households/" + itoa(hh) + "/tasks"

	if code := ta.status(http.MethodGet, tasks, kidTok); code != http.StatusOK {
		t.Errorf("a kid lists tasks = %d, want 200", code)
	}
	if code, _ := ta.call(http.MethodPost, tasks, kidTok, map[string]string{"title": "Kid task"}); code != http.StatusForbidden {
		t.Errorf("a kid creates a task = %d, want 403", code)
	}
	if code, _ := ta.call(http.MethodPost, tasks, "", map[string]string{"title": "Ghost task"}); code != http.StatusUnauthorized {
		t.Errorf("an anonymous caller creates a task = %d, want 401", code)
	}
	var task Task
	ta.mustCall(http.MethodPost, tasks, bobTok,
		map[string]any{"title": "Pay rent", "amount_cents": 150000, "due_date": "2026-12-01"}, http.StatusCreated, &task)
	taskPath := "/api/v1/tasks/" + itoa(task.ID)

	if code := ta.status(http.MethodPost, taskPath+"/complete", kidTok); code != http.StatusForbidden {
		t.Errorf("a kid completes a task assigned to someone else = %d, want 403", code)
	}
	if code := ta.status(http.MethodPost, taskPath+"/complete", aliceTok); code != http.StatusOK {
		t.Errorf("an owner completes a task = %d, want 200", code)
	}
	// Marking paid: a kid is refused by role, an adult without a fresh
	// proof by the risky need, and an adult with one passes.
	if code := ta.status(http.MethodPost, taskPath+"/paid", kidTok); code != http.StatusForbidden {
		t.Errorf("a kid marks a task paid = %d, want 403", code)
	}
	if code, body := ta.call(http.MethodPost, taskPath+"/paid", ta.staleToken(bob), nil); code != http.StatusForbidden {
		t.Errorf("an adult with a stale proof marks a task paid = %d, want 403: %s", code, body)
	}
	if code := ta.status(http.MethodPost, taskPath+"/paid", bobTok); code != http.StatusOK {
		t.Errorf("an adult with a fresh proof marks a task paid = %d, want 200", code)
	}
}

func TestMoneyRoutes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, kid := ta.seedHousehold()
	aliceTok, kidTok := ta.tokenOf(alice), ta.tokenOf(kid)
	house := "/api/v1/households/" + itoa(hh)

	if code, _ := ta.call(http.MethodPost, house+"/expenses", kidTok, map[string]int{"amount_cents": 500}); code != http.StatusForbidden {
		t.Errorf("a kid records an expense = %d, want 403", code)
	}
	ta.mustCall(http.MethodPost, house+"/expenses", aliceTok, map[string]int{"amount_cents": 3000}, http.StatusCreated, nil)
	ta.mustCall(http.MethodGet, house+"/expenses", aliceTok, nil, http.StatusOK, nil)
	var bal struct {
		Items []Balance `json:"items"`
	}
	ta.mustCall(http.MethodGet, house+"/balances", aliceTok, nil, http.StatusOK, &bal)
	if len(bal.Items) != 3 {
		t.Fatalf("balances has %d people, want 3", len(bal.Items))
	}
	// Alice paid 3000 for three people: she's owed 2000, the others owe 1000.
	for _, b := range bal.Items {
		want := int64(-1000)
		if b.PersonID == alice.ID {
			want = 2000
		}
		if b.BalanceCents != want {
			t.Errorf("balance of %s = %d, want %d", b.PersonName, b.BalanceCents, want)
		}
	}
	if code, body := ta.call(http.MethodGet, house+"/ledger.csv", ta.staleToken(alice), nil); code != http.StatusForbidden {
		t.Errorf("exporting the ledger with a stale proof = %d, want 403: %s", code, body)
	}
	if code := ta.status(http.MethodGet, house+"/ledger.csv", aliceTok); code != http.StatusOK {
		t.Errorf("exporting the ledger with a fresh proof = %d, want 200", code)
	}
}

func TestInviteRoutes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	var inv struct {
		Token string `json:"token"`
	}
	ta.mustCall(http.MethodPost, "/api/v1/households/"+itoa(hh)+"/invites", ta.tokenOf(alice),
		map[string]string{"email": "new@example.com", "role": "adult"}, http.StatusCreated, &inv)
	link := "/api/v1/invites/" + inv.Token
	_, eveID := ta.seedPerson("eve@example.com", "Eve")
	_, newID := ta.seedPerson("new@example.com", "New")
	newTok := ta.token(newID)

	if code := ta.status(http.MethodGet, link, ""); code != http.StatusOK {
		t.Errorf("reading an invite without a sign-in = %d, want 200", code)
	}
	if code := ta.status(http.MethodPost, link+"/accept", ""); code != http.StatusUnauthorized {
		t.Errorf("accepting anonymously = %d, want 401", code)
	}
	if code := ta.status(http.MethodPost, link+"/accept", ta.token(eveID)); code != http.StatusForbidden {
		t.Errorf("accepting an invite sent to another address = %d, want 403", code)
	}
	if code := ta.status(http.MethodPost, link+"/accept", newTok); code != http.StatusOK {
		t.Errorf("accepting = %d, want 200", code)
	}
	if code := ta.status(http.MethodPost, link+"/accept", newTok); code != http.StatusConflict {
		t.Errorf("accepting twice = %d, want 409", code)
	}
}

func TestActivityWebhookRoutes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, kid := ta.seedHousehold()
	aliceTok, kidTok := ta.tokenOf(alice), ta.tokenOf(kid)
	house := "/api/v1/households/" + itoa(hh)

	var feed struct {
		Items []Activity `json:"items"`
	}
	ta.mustCall(http.MethodGet, house+"/activity", kidTok, nil, http.StatusOK, &feed)
	if len(feed.Items) == 0 || feed.Items[0].Action != "invite.accepted" {
		t.Errorf("the feed doesn't start with the newest entry: %+v", feed.Items)
	}
	hook := map[string]string{"url": "http://127.0.0.1:9/hook"}
	if code, _ := ta.call(http.MethodPost, house+"/webhooks", kidTok, hook); code != http.StatusForbidden {
		t.Errorf("a kid registers a webhook = %d, want 403", code)
	}
	if code, _ := ta.call(http.MethodPost, house+"/webhooks", aliceTok, map[string]string{"url": "file:///etc/passwd"}); code != http.StatusBadRequest {
		t.Errorf("registering a file URL = %d, want 400", code)
	}
	var wh Webhook
	ta.mustCall(http.MethodPost, house+"/webhooks", aliceTok, hook, http.StatusCreated, &wh)
	path := "/api/v1/webhooks/" + itoa(wh.ID)
	changed := map[string]string{"url": "http://127.0.0.1:9/changed"}
	if code, _ := ta.call(http.MethodPatch, path, kidTok, changed); code != http.StatusForbidden {
		t.Errorf("a kid changes a webhook = %d, want 403", code)
	}
	// Changing the URL is risky: the owner needs a fresh proof.
	if code, body := ta.call(http.MethodPatch, path, ta.staleToken(alice), changed); code != http.StatusForbidden {
		t.Errorf("changing a webhook with a stale proof = %d, want 403: %s", code, body)
	}
	ta.mustCall(http.MethodPatch, path, aliceTok, changed, http.StatusOK, nil)
	ta.mustCall(http.MethodDelete, path, aliceTok, nil, http.StatusOK, nil)
}

func TestAttachmentRoutes(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, kid := ta.seedHousehold()
	kidTok := ta.tokenOf(kid)
	task := ta.newTask(hh, ta.tokenOf(alice), "Upload receipt")

	code, body := ta.upload(kidTok, task, "receipt.png", pngHeader)
	if code != http.StatusCreated {
		t.Fatalf("a member uploads a PNG = %d, want 201: %s", code, body)
	}
	if code, _ = ta.upload(kidTok, task, "evil.png", []byte("<html>not a png</html>")); code != http.StatusUnsupportedMediaType {
		t.Errorf("uploading HTML named .png = %d, want 415", code)
	}
	var list struct {
		Items []Attachment `json:"items"`
	}
	ta.mustCall(http.MethodGet, "/api/v1/tasks/"+itoa(task)+"/attachments", kidTok, nil, http.StatusOK, &list)
	if len(list.Items) != 1 {
		t.Fatalf("the task has %d attachments, want 1", len(list.Items))
	}
	code, data := ta.call(http.MethodGet, "/api/v1/attachments/"+itoa(list.Items[0].ID), kidTok, nil)
	if code != http.StatusOK || !bytes.Equal(data, pngHeader) {
		t.Errorf("downloading the attachment = %d %q, want 200 and the PNG", code, data)
	}
}

func TestCursorPagination(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	aliceTok := ta.tokenOf(alice)
	for i := range 25 {
		ta.newTask(hh, aliceTok, fmt.Sprintf("task %02d", i))
	}
	tasks := "/api/v1/households/" + itoa(hh) + "/tasks"
	var page struct {
		Items      []Task `json:"items"`
		NextCursor string `json:"next_cursor"`
	}
	ta.mustCall(http.MethodGet, tasks, aliceTok, nil, http.StatusOK, &page)
	if len(page.Items) != pageSize || page.NextCursor == "" {
		t.Fatalf("the first page has %d items and cursor %q, want %d and a cursor", len(page.Items), page.NextCursor, pageSize)
	}
	page.NextCursor, page.Items = "", nil
	ta.mustCall(http.MethodGet, tasks+"?cursor="+itoa(int64(pageSize)), aliceTok, nil, http.StatusOK, &page)
	if len(page.Items) != 5 || page.NextCursor != "" {
		t.Errorf("the second page has %d items and cursor %q, want 5 and none", len(page.Items), page.NextCursor)
	}
}

func TestRecurringJob(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	aliceTok := ta.tokenOf(alice)
	tasks := "/api/v1/households/" + itoa(hh) + "/tasks"
	log := slog.New(slog.DiscardHandler)

	// A weekly task due on Monday 23 November 2026, completed.
	var task Task
	ta.mustCall(http.MethodPost, tasks, aliceTok,
		map[string]string{"title": "Mow lawn", "due_date": "2026-11-23", "recurrence": "every Monday"}, http.StatusCreated, &task)
	if task.RecurrenceKind != "weekly" {
		t.Fatalf("recurrence_kind = %q, want weekly", task.RecurrenceKind)
	}
	ta.mustCall(http.MethodPost, "/api/v1/tasks/"+itoa(task.ID)+"/complete", aliceTok, nil, http.StatusOK, nil)

	now := timeAt(2026, 11, 30)
	if created, err := runRecurringJobOnce(t.Context(), ta.db, ta.svc, log, now); err != nil || created != 1 {
		t.Fatalf("the first run created %d tasks (error %v), want 1", created, err)
	}
	if created, err := runRecurringJobOnce(t.Context(), ta.db, ta.svc, log, now); err != nil || created != 0 {
		t.Errorf("the second run created %d tasks (error %v), want 0", created, err)
	}
	var out struct {
		Items []Task `json:"items"`
	}
	ta.mustCall(http.MethodGet, tasks, aliceTok, nil, http.StatusOK, &out)
	var open []string
	for _, it := range out.Items {
		if it.Status == "open" && it.DueDate != nil {
			open = append(open, *it.DueDate)
		}
	}
	if len(open) != 1 || open[0] != "2026-11-30" {
		t.Errorf("open occurrences are due %v, want [2026-11-30]", open)
	}

	// An open task due before now is flagged overdue.
	var old Task
	ta.mustCall(http.MethodPost, tasks, aliceTok, map[string]string{"title": "Old chore", "due_date": "2026-11-01"}, http.StatusCreated, &old)
	if _, err := runRecurringJobOnce(t.Context(), ta.db, ta.svc, log, now); err != nil {
		t.Fatal(err)
	}
	ta.mustCall(http.MethodGet, "/api/v1/households/"+itoa(hh)+"/tasks?cursor="+itoa(old.ID-1), aliceTok, nil, http.StatusOK, &out)
	if len(out.Items) == 0 || !out.Items[0].Overdue {
		t.Errorf("the task due 2026-11-01 isn't flagged overdue: %+v", out.Items)
	}
}
