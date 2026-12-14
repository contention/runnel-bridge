package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestNotificationStoreFilteringDedupeAndAutoAck(t *testing.T) {
	store := NewNotificationStore()
	now := time.Unix(1797180000, 0)
	store.now = func() time.Time { return now }

	// 1. Noisy shell bell is filtered by denylist.
	if _, ok := store.Create(createNotificationRequest{
		Session:  "dev",
		WindowID: "@1",
		Source:   "bell",
		Command:  "zsh",
	}); ok {
		t.Fatalf("expected zsh bell to be filtered")
	}

	// 2. Agent bell is accepted and infers agent name.
	bell, ok := store.Create(createNotificationRequest{
		Session:    "dev",
		WindowID:   "@1",
		WindowName: "codex",
		Source:     "bell",
		Command:    "codex",
	})
	if !ok {
		t.Fatalf("expected codex bell to be accepted")
	}
	if bell.Agent != "codex" || bell.Kind != "bell" {
		t.Fatalf("unexpected bell metadata: %+v", bell)
	}

	// 3. Repeated bell within cooldown (5s) is throttled.
	now = now.Add(2 * time.Second)
	if _, ok := store.Create(createNotificationRequest{
		Session:  "dev",
		WindowID: "@1",
		Source:   "bell",
		Command:  "codex",
	}); ok {
		t.Fatalf("expected bell within cooldown to be throttled")
	}

	// 4. Structured hook event is accepted and suppresses a trailing bell within 3s.
	perm, ok := store.Create(createNotificationRequest{
		Session:  "dev",
		WindowID: "@2",
		PaneID:   "%5",
		Kind:     "permission",
		Agent:    "claude",
		Title:    "Permission requested",
		Body:     "Run go test",
		Source:   "hook",
	})
	if !ok || perm.Kind != "permission" {
		t.Fatalf("expected permission hook notification, got ok=%v %+v", ok, perm)
	}

	// Duplicate permission hook on same pane within 3s (e.g. Claude PermissionRequest + Notification) is deduped.
	now = now.Add(500 * time.Millisecond)
	if _, ok := store.Create(createNotificationRequest{
		Session:  "dev",
		WindowID: "@2",
		PaneID:   "%5",
		Kind:     "permission",
		Agent:    "claude",
		Title:    "Permission requested",
		Source:   "hook",
	}); ok {
		t.Fatalf("expected duplicate permission hook on same pane within 3s to be deduped")
	}

	now = now.Add(1 * time.Second)
	if _, ok := store.Create(createNotificationRequest{
		Session:  "dev",
		WindowID: "@2",
		PaneID:   "%5",
		Source:   "bell",
		Command:  "claude",
	}); ok {
		t.Fatalf("expected bell within 3s of hook on same pane to be suppressed")
	}

	// Bell on a DIFFERENT pane (%6) in the same window (@2) is NOT suppressed by %5's hook.
	siblingBell, ok := store.Create(createNotificationRequest{
		Session:  "dev",
		WindowID: "@2",
		PaneID:   "%6",
		Source:   "bell",
		Command:  "agy",
	})
	if !ok {
		t.Fatalf("expected bell on sibling pane %%6 to be accepted")
	}

	// Highest attention kind for session is permission (count = 3).
	count, highest := store.SessionSummary("dev")
	if count != 3 || highest != "permission" {
		t.Fatalf("expected (3, permission), got (%d, %q)", count, highest)
	}

	// 5. Done hook on same pane auto-clears prior unread permission alert on %5 while keeping %6.
	now = now.Add(2 * time.Second)
	done, ok := store.Create(createNotificationRequest{
		Session:  "dev",
		WindowID: "@2",
		PaneID:   "%5",
		Kind:     "done",
		Agent:    "claude",
		Source:   "hook",
	})
	if !ok || done.Kind != "done" {
		t.Fatalf("expected done notification")
	}

	unread := store.List(true)
	if len(unread) != 3 {
		t.Fatalf("expected 3 unread notifications (bell + siblingBell + done, perm auto-cleared), got %d: %+v", len(unread), unread)
	}
	for _, n := range unread {
		if n.ID == perm.ID {
			t.Fatalf("expected permission alert to be auto-cleared by done event")
		}
	}

	// 6. Ack by session + window + pane clears ONLY %5 while preserving sibling pane %6 in @2.
	acked := store.Ack(ackNotificationsRequest{Session: "dev", WindowID: "@2", PaneID: "%5"})
	if len(acked) != 1 || acked[0] != done.ID {
		t.Fatalf("expected only done notification on %%5 acked, got %v", acked)
	}
	if store.UnreadCount() != 2 {
		t.Fatalf("expected 2 unread remaining (@1 bell + @2 %%6 siblingBell), got %d", store.UnreadCount())
	}

	// Ack by session + window without pane clears remaining notification in @2 (%6).
	acked2 := store.Ack(ackNotificationsRequest{Session: "dev", WindowID: "@2"})
	if len(acked2) != 1 || acked2[0] != siblingBell.ID {
		t.Fatalf("expected siblingBell on %%6 acked, got %v", acked2)
	}
	if store.UnreadCount() != 1 {
		t.Fatalf("expected 1 unread remaining, got %d", store.UnreadCount())
	}
}

func TestNotificationsHTTPAndEventsWS(t *testing.T) {
	srv := NewServer(NewTmuxClient("nonexistent-socket-for-unit-test"), "super-secret-token-1234567890")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/events"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer super-secret-token-1234567890"}},
	})
	if err != nil {
		t.Fatalf("dial /events failed: %v", err)
	}
	defer conn.CloseNow()

	// 1. Initial snapshot frame.
	_, rawSnap, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read snapshot failed: %v", err)
	}
	var snap struct {
		Type          string         `json:"type"`
		Notifications []Notification `json:"notifications"`
	}
	if err := json.Unmarshal(rawSnap, &snap); err != nil || snap.Type != "snapshot" || len(snap.Notifications) != 0 {
		t.Fatalf("unexpected snapshot: %s (err=%v)", string(rawSnap), err)
	}

	// 2. POST /notifications broadcasts live notification frame to WS /events.
	postBody := `{"session":"runnel","window_id":"@3","window_name":"claude","kind":"permission","agent":"claude","title":"Permission requested","body":"Run xcodebuild","source":"hook"}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/notifications", bytes.NewBufferString(postBody))
	req.Header.Set("Authorization", "Bearer super-secret-token-1234567890")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /notifications failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", resp.StatusCode)
	}

	_, rawEvent, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read notification frame failed: %v", err)
	}
	var event struct {
		Type         string       `json:"type"`
		Notification Notification `json:"notification"`
	}
	if err := json.Unmarshal(rawEvent, &event); err != nil || event.Type != "notification" || event.Notification.Kind != "permission" {
		t.Fatalf("unexpected event frame: %s (err=%v)", string(rawEvent), err)
	}

	// 3. GET /notifications?unread=1 returns it.
	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/notifications?unread=1", nil)
	getReq.Header.Set("Authorization", "Bearer super-secret-token-1234567890")
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET /notifications failed: %v", err)
	}
	var listResp struct {
		Notifications []Notification `json:"notifications"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&listResp)
	getResp.Body.Close()
	if len(listResp.Notifications) != 1 || listResp.Notifications[0].ID != event.Notification.ID {
		t.Fatalf("unexpected GET /notifications response: %+v", listResp)
	}

	// 4. POST /notifications/ack clears it and broadcasts ack frame.
	ackReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/notifications/ack", bytes.NewBufferString(`{"session":"runnel","window_id":"@3"}`))
	ackReq.Header.Set("Authorization", "Bearer super-secret-token-1234567890")
	ackReq.Header.Set("Content-Type", "application/json")
	ackResp, err := http.DefaultClient.Do(ackReq)
	if err != nil {
		t.Fatalf("POST /notifications/ack failed: %v", err)
	}
	ackResp.Body.Close()
	if ackResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on ack, got %d", ackResp.StatusCode)
	}

	_, rawAck, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read ack frame failed: %v", err)
	}
	var ackEvent struct {
		Type string   `json:"type"`
		IDs  []string `json:"ids"`
	}
	if err := json.Unmarshal(rawAck, &ackEvent); err != nil || ackEvent.Type != "ack" || len(ackEvent.IDs) != 1 || ackEvent.IDs[0] != event.Notification.ID {
		t.Fatalf("unexpected ack frame: %s (err=%v)", string(rawAck), err)
	}
}

func TestVerifyPanePermissionSuppressesAutoApprovedCommands(t *testing.T) {
	const token = "verify-perm-test-token-123456789"
	var mu sync.Mutex
	var paneOutput string
	setPane := func(s string) {
		mu.Lock()
		paneOutput = s
		mu.Unlock()
	}

	srv := NewServer(NewTmuxClient("unused"), token)
	srv.permissionVerifyDelay = 15 * time.Millisecond
	srv.capturePaneTail = func(ctx context.Context, target string, lines int) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		return paneOutput, nil
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	post := func(body string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/notifications", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /notifications failed: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Auto-approved command: pane is actively working (even with "Esc to cancel") -> suppressed.
	setPane("● Running go test ./...\n  Working through checklist (2/4)\n  Esc to cancel\n")
	if code := post(`{"session":"dev","window_id":"@1","pane_id":"%3","kind":"permission","agent":"agy","title":"Antigravity: Approval requested","body":"go test ./...","source":"hook","verify_pane_permission":true}`); code != http.StatusNoContent {
		t.Fatalf("expected 204 for deferred verification, got %d", code)
	}
	time.Sleep(60 * time.Millisecond)
	if got := srv.notifications.UnreadCount(); got != 0 {
		t.Fatalf("expected auto-approved agy command to emit 0 notifications, got %d", got)
	}

	// 2. Real approval prompt waiting on pane -> emitted after verification delay.
	setPane("Run command outside sandbox:\n  git push origin main\n  1. Allow once\n  2. Always allow\n  3. Deny\n")
	if code := post(`{"session":"dev","window_id":"@1","pane_id":"%3","kind":"permission","agent":"agy","title":"Antigravity: Approval requested","body":"git push origin main","source":"hook","verify_pane_permission":true}`); code != http.StatusNoContent {
		t.Fatalf("expected 204 for deferred verification, got %d", code)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if srv.notifications.UnreadCount() == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	items := srv.notifications.List(true)
	if len(items) != 1 || items[0].Kind != "permission" || items[0].Body != "git push origin main" {
		t.Fatalf("expected verified permission notification, got %+v", items)
	}
}
