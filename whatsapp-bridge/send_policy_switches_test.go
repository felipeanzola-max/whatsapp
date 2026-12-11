package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

// WHATSAPP_ALLOW_FIRST_MESSAGES and WHATSAPP_ALLOW_REPEATED_TEXT: off by
// default (the rules refuse exactly as before), on they let the send through.
// Neither opens broadcasts or lifts the daily limit.

const welcomeText = "Hola, bienvenido a la plataforma. Cualquier duda nos escribes por aquí."

func TestConfigSendRuleSwitchesDefaultOff(t *testing.T) {
	t.Setenv("WHATSAPP_ALLOW_FIRST_MESSAGES", "")
	t.Setenv("WHATSAPP_ALLOW_REPEATED_TEXT", "")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowFirstMessages || cfg.AllowRepeatedText {
		t.Fatalf("defaults: AllowFirstMessages=%v AllowRepeatedText=%v, want both false", cfg.AllowFirstMessages, cfg.AllowRepeatedText)
	}
}

func TestConfigSendRuleSwitchesReadFromEnv(t *testing.T) {
	t.Setenv("WHATSAPP_ALLOW_FIRST_MESSAGES", "true")
	t.Setenv("WHATSAPP_ALLOW_REPEATED_TEXT", "1")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowFirstMessages || !cfg.AllowRepeatedText {
		t.Fatalf("set: AllowFirstMessages=%v AllowRepeatedText=%v, want both true", cfg.AllowFirstMessages, cfg.AllowRepeatedText)
	}
	rules := sendRulesFromConfig(cfg)
	if !rules.AllowFirstMessages || !rules.AllowRepeatedText || rules.DailyLimit != cfg.DailySendLimit {
		t.Fatalf("sendRulesFromConfig(%+v) = %+v", cfg, rules)
	}
}

func rulesCheck(t *testing.T, rules sendRules, send pendingSend, setup func(db testDB)) *sendRefusal {
	t.Helper()
	db := newSendsTestDB(t)
	if setup != nil {
		setup(testDB{t, db})
	}
	refusal, err := checkSendPolicy(t.Context(), db, rules, noon(), send)
	if err != nil {
		t.Fatalf("checkSendPolicy: %v", err)
	}
	return refusal
}

func TestAllowFirstMessagesSwitch(t *testing.T) {
	send := pendingSend{RecipientJID: policyPhone, SendType: "text", Text: welcomeText}

	off := rulesCheck(t, sendRules{DailyLimit: 10}, send, nil)
	if off == nil || off.Error != "no_existing_conversation" || off.Status != 403 {
		t.Fatalf("switch off: got %+v, want 403 no_existing_conversation", off)
	}
	if on := rulesCheck(t, sendRules{DailyLimit: 10, AllowFirstMessages: true}, send, nil); on != nil {
		t.Fatalf("switch on: a first message was refused: %+v", on)
	}
	// The other switch does not open first messages.
	if got := rulesCheck(t, sendRules{DailyLimit: 10, AllowRepeatedText: true}, send, nil); got == nil || got.Error != "no_existing_conversation" {
		t.Fatalf("only AllowRepeatedText on: got %+v, want no_existing_conversation", got)
	}
}

func TestAllowRepeatedTextSwitch(t *testing.T) {
	send := pendingSend{RecipientJID: policyOther, SendType: "text", Text: welcomeText}
	setup := func(db testDB) {
		db.message("m1", policyPhone)
		db.message("m2", policyOther)
		insertPolicySend(db.t, db.db, "s1", policyPhone, "text", welcomeText, "sent", noon().Add(-time.Hour))
	}

	off := rulesCheck(t, sendRules{DailyLimit: 10}, send, setup)
	if off == nil || off.Error != "same_text_to_several_chats" || off.Status != 403 {
		t.Fatalf("switch off: got %+v, want 403 same_text_to_several_chats", off)
	}
	if on := rulesCheck(t, sendRules{DailyLimit: 10, AllowRepeatedText: true}, send, setup); on != nil {
		t.Fatalf("switch on: the same text to a second chat was refused: %+v", on)
	}
	if got := rulesCheck(t, sendRules{DailyLimit: 10, AllowFirstMessages: true}, send, setup); got == nil || got.Error != "same_text_to_several_chats" {
		t.Fatalf("only AllowFirstMessages on: got %+v, want same_text_to_several_chats", got)
	}
}

// The welcome-message case: the same text, to people never written to before,
// passes only with both switches on.
func TestBothSwitchesLetAWelcomeMessageThrough(t *testing.T) {
	send := pendingSend{RecipientJID: policyOther, SendType: "text", Text: welcomeText}
	setup := func(db testDB) {
		insertPolicySend(db.t, db.db, "s1", policyPhone, "text", welcomeText, "sent", noon().Add(-time.Hour))
	}
	if got := rulesCheck(t, sendRules{DailyLimit: 40, AllowFirstMessages: true, AllowRepeatedText: true}, send, setup); got != nil {
		t.Fatalf("both switches on: got %+v, want nil", got)
	}
}

func TestSwitchesDoNotTouchBroadcastsOrTheDailyLimit(t *testing.T) {
	all := sendRules{DailyLimit: 10, AllowFirstMessages: true, AllowRepeatedText: true}
	for _, jid := range []string{"status@broadcast", "1234567890@broadcast", "120363000000000002@newsletter"} {
		got := rulesCheck(t, all, pendingSend{RecipientJID: jid, SendType: "text", Text: "hola"}, nil)
		if got == nil || got.Error != "broadcast_not_allowed" {
			t.Errorf("%s with both switches on: got %+v, want broadcast_not_allowed", jid, got)
		}
	}

	atLimit := func(db testDB) {
		for i := range 10 {
			insertPolicySend(db.t, db.db, fmt.Sprintf("t%d", i), newNumber(i), "text", fmt.Sprintf("today %d", i), "sent", noon())
		}
	}
	got := rulesCheck(t, all, pendingSend{RecipientJID: policyOther, SendType: "text", Text: "hola"}, atLimit)
	if got == nil || got.Error != "daily_send_limit" || got.Status != 429 {
		t.Fatalf("at 10 of 10 new contacts with both switches on: got %+v, want 429 daily_send_limit", got)
	}

	zero := sendRules{DailyLimit: 0, AllowFirstMessages: true, AllowRepeatedText: true}
	if got := rulesCheck(t, zero, pendingSend{RecipientJID: policyOther, SendType: "text", Text: "hola"}, nil); got == nil || got.Error != "daily_send_limit" {
		t.Fatalf("limit 0 with both switches on: got %+v, want daily_send_limit", got)
	}
}

// Both places confirm runs the rules, refuseSend (before any media upload)
// and refuseSendLocked (at the flip to 'confirmed'), read the switches from
// the server's config.
func TestConfirmChecksApplyTheSwitchesFromConfig(t *testing.T) {
	cases := []struct {
		name      string
		cfg       Config
		wantError string // "" = the send goes
	}{
		{"defaults refuse a first message", Config{DailySendLimit: 10}, "no_existing_conversation"},
		{"first messages only, repeated text still refused", Config{DailySendLimit: 10, AllowFirstMessages: true}, "same_text_to_several_chats"},
		{"both on", Config{DailySendLimit: 10, AllowFirstMessages: true, AllowRepeatedText: true}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newSendsTestDB(t)
			// A new person, and a welcome text that already went to someone else.
			insertPolicySend(t, db, "s1", policyPhone, "text", welcomeText, "sent", time.Now().Add(-time.Minute))
			cfg := tc.cfg
			s := &Server{cfg: &cfg, db: db}
			send := pendingSend{RecipientJID: policyOther, SendType: "text", Text: welcomeText}

			// Before the media upload.
			w := httptest.NewRecorder()
			refused := s.refuseSend(w, httptest.NewRequest("POST", "/api/sends/x/confirm", nil), send)
			checkRefusal(t, "refuseSend", refused, w, tc.wantError)

			// Under the lock, at the flip to 'confirmed'.
			flipped := false
			w = httptest.NewRecorder()
			refused = s.refuseSendLocked(w, httptest.NewRequest("POST", "/api/sends/x/confirm", nil), send, func() { flipped = true })
			checkRefusal(t, "refuseSendLocked", refused, w, tc.wantError)
			if flipped == refused {
				t.Errorf("refuseSendLocked: refused=%v but flip ran=%v", refused, flipped)
			}
		})
	}
}

func checkRefusal(t *testing.T, where string, refused bool, w *httptest.ResponseRecorder, wantError string) {
	t.Helper()
	if wantError == "" {
		if refused {
			t.Fatalf("%s refused (%d %s), want the send to go", where, w.Code, w.Body.String())
		}
		return
	}
	if !refused {
		t.Fatalf("%s let the send go, want %s", where, wantError)
	}
	var body sendRefusal
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: decoding %q: %v", where, w.Body.String(), err)
	}
	if w.Code != 403 || body.Error != wantError {
		t.Fatalf("%s: got %d %q, want 403 %q", where, w.Code, body.Error, wantError)
	}
}

type testDB struct {
	t  *testing.T
	db *sql.DB
}

func (d testDB) message(id, chat string) { insertPolicyMessage(d.t, d.db, id, chat, "text") }
