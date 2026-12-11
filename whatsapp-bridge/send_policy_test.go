package main

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	policyPhone = "15555550100@s.whatsapp.net"
	policyLID   = "77777777777777@lid"
	policyOther = "15555550199@s.whatsapp.net"
	policyGroup = "120363000000000001@g.us"
)

func insertPolicyMessage(t *testing.T, db *sql.DB, id, chat, kind string) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO messages (id, chat_jid, timestamp, type, content_text) VALUES (?, ?, 100, ?, 'hola')`,
		id, chat, kind,
	); err != nil {
		t.Fatalf("insert message %s: %v", id, err)
	}
}

func insertPolicySend(t *testing.T, db *sql.DB, id, recipient, sendType, text, status string, confirmedAt time.Time) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO sends (draft_id, recipient_jid, send_type, content_text, status, created_at, confirmed_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, recipient, sendType, text, status, confirmedAt.Unix(), confirmedAt.Unix(),
	); err != nil {
		t.Fatalf("insert send %s: %v", id, err)
	}
}

func policyCheck(t *testing.T, db *sql.DB, limit int, now time.Time, send pendingSend) *sendRefusal {
	t.Helper()
	refusal, err := checkSendPolicy(t.Context(), db, sendRules{DailyLimit: limit}, now, send)
	if err != nil {
		t.Fatalf("checkSendPolicy: %v", err)
	}
	return refusal
}

// noon keeps "today" and "yesterday" unambiguous in any local time zone.
func noon() time.Time {
	y, m, d := time.Now().Date()
	return time.Date(y, m, d, 12, 0, 0, 0, time.Local)
}

func TestSendPolicyNeverSendsToBroadcastsStatusOrChannels(t *testing.T) {
	db := newSendsTestDB(t)
	for _, jid := range []string{"status@broadcast", "1234567890@broadcast", "120363000000000002@newsletter"} {
		insertPolicyMessage(t, db, "m-"+jid, jid, "text")
		for _, kind := range []string{"text", "reaction"} {
			got := policyCheck(t, db, 10, noon(), pendingSend{RecipientJID: jid, SendType: kind, Text: "hola"})
			if got == nil || got.Error != "broadcast_not_allowed" {
				t.Errorf("%s (%s): got %+v, want broadcast_not_allowed", jid, kind, got)
			}
		}
	}
}

func TestSendPolicyOnlySendsIntoConversationsThatExist(t *testing.T) {
	db := newSendsTestDB(t)
	got := policyCheck(t, db, 10, noon(), pendingSend{RecipientJID: policyPhone, SendType: "text", Text: "hola qué tal"})
	if got == nil || got.Error != "no_existing_conversation" || got.Status != 403 {
		t.Fatalf("first contact: got %+v, want 403 no_existing_conversation", got)
	}
	if got.OpenInWhatsApp != "https://wa.me/15555550100?text=hola%20qu%C3%A9%20tal" {
		t.Errorf("open_in_whatsapp = %q", got.OpenInWhatsApp)
	}

	// A system row alone (an "encryption changed" notice) is not a conversation.
	insertPolicyMessage(t, db, "sys", policyPhone, "system")
	if got := policyCheck(t, db, 10, noon(), pendingSend{RecipientJID: policyPhone, SendType: "text", Text: "hola"}); got == nil {
		t.Fatal("a chat with only a system message was treated as an existing conversation")
	}

	// The conversation is stored under the person's LID; the draft names
	// their phone JID. The alias makes it the same conversation.
	insertPolicyMessage(t, db, "real", policyLID, "text")
	if _, err := db.Exec(`INSERT INTO jid_aliases (jid_a, jid_b, discovered_at, source) VALUES (?, ?, 1, 'test')`, policyPhone, policyLID); err != nil {
		t.Fatal(err)
	}
	if got := policyCheck(t, db, 10, noon(), pendingSend{RecipientJID: policyPhone, SendType: "text", Text: "hola"}); got != nil {
		t.Fatalf("existing conversation through an alias was refused: %+v", got)
	}
}

func newContactCheck(t *testing.T, db *sql.DB, limit int, now time.Time, send pendingSend) *sendRefusal {
	t.Helper()
	refusal, err := checkSendPolicy(t.Context(), db, sendRules{DailyLimit: limit, AllowFirstMessages: true, AllowRepeatedText: true}, now, send)
	if err != nil {
		t.Fatalf("checkSendPolicy: %v", err)
	}
	return refusal
}

func insertPolicyMessageAt(t *testing.T, db *sql.DB, id, chat string, at time.Time) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO messages (id, chat_jid, timestamp, type, content_text) VALUES (?, ?, ?, 'text', 'hola')`,
		id, chat, at.Unix(),
	); err != nil {
		t.Fatalf("insert message %s: %v", id, err)
	}
}

func insertPolicyAlias(t *testing.T, db *sql.DB, a, b string) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO jid_aliases (jid_a, jid_b, discovered_at, source) VALUES (?, ?, 1, 'test'), (?, ?, 1, 'test')`,
		a, b, b, a,
	); err != nil {
		t.Fatalf("insert alias: %v", err)
	}
}

func newNumber(i int) string { return fmt.Sprintf("1555560%04d@s.whatsapp.net", i) }

// Chats that already existed before today are never limited: not replies,
// not groups, not many messages to the same person.
func TestSendPolicyExistingChatsAreNotLimited(t *testing.T) {
	db := newSendsTestDB(t)
	insertPolicyMessage(t, db, "m1", policyPhone, "text")
	insertPolicyMessage(t, db, "m2", policyGroup, "text")
	now := noon()
	for i := range 150 {
		to := policyPhone
		if i%3 == 0 {
			to = policyGroup
		}
		insertPolicySend(t, db, fmt.Sprintf("t%d", i), to, "text", fmt.Sprintf("today %d", i), "sent", now)
	}
	for _, to := range []string{policyPhone, policyGroup} {
		if got := policyCheck(t, db, 10, now, pendingSend{RecipientJID: to, SendType: "text", Text: "one more"}); got != nil {
			t.Fatalf("150 sends into existing chats used up the day for %s: %+v", to, got)
		}
	}
	people, err := newContactsSince(t.Context(), db, localMidnight(now), nil)
	if err != nil || len(people) != 0 {
		t.Fatalf("new contacts today = %v (%v), want none", people, err)
	}
}

// At most `limit` new contacts a day; a new contact counts once however many
// messages it gets; failed sends, reactions, drafts and yesterday's sends do
// not use up the day.
func TestSendPolicyCapsNewContactsPerDay(t *testing.T) {
	db := newSendsTestDB(t)
	now := noon()
	yesterday := now.Add(-24 * time.Hour)
	insertPolicyMessage(t, db, "m1", policyPhone, "text")

	// Yesterday's first message to newNumber(90) makes it an existing chat today.
	insertPolicySend(t, db, "y", newNumber(90), "text", "ayer", "sent", yesterday)
	insertPolicySend(t, db, "failed", newNumber(91), "text", "f", "failed", now)
	insertPolicySend(t, db, "reaction", newNumber(92), "reaction", "👍", "sent", now)
	insertPolicySend(t, db, "draft", newNumber(93), "text", "d", "draft", now)

	// Three new contacts today, the first one three times.
	for i := range 3 {
		insertPolicySend(t, db, fmt.Sprintf("n%d", i), newNumber(i), "text", fmt.Sprintf("hola %d", i), "sent", now)
	}
	insertPolicySend(t, db, "n0b", newNumber(0), "text", "otra", "sent", now)
	insertPolicySend(t, db, "n0c", newNumber(0), "text", "y otra", "confirmed", now)
	// Someone who wrote first today is new too.
	insertPolicyMessageAt(t, db, "in4", newNumber(4), now.Add(-time.Hour))

	if got := newContactCheck(t, db, 4, now, pendingSend{RecipientJID: newNumber(4), SendType: "text", Text: "la cuarta"}); got != nil {
		t.Fatalf("the fourth new contact of four was refused: %+v", got)
	}
	insertPolicySend(t, db, "n4", newNumber(4), "text", "la cuarta", "confirmed", now)

	got := newContactCheck(t, db, 4, now, pendingSend{RecipientJID: newNumber(5), SendType: "text", Text: "la quinta"})
	if got == nil || got.Error != "daily_send_limit" || got.Status != 429 || got.NewContactsToday != 4 || got.NewContactLimit != 4 || got.DailyLimit != 4 {
		t.Fatalf("the fifth new contact: got %+v, want 429 daily_send_limit at 4 of 4", got)
	}
	if !strings.HasPrefix(got.OpenInWhatsApp, "https://wa.me/15555600005?text=") {
		t.Errorf("open_in_whatsapp = %q, want the wa.me link to copy it by hand", got.OpenInWhatsApp)
	}

	// At the limit, these still go: a new contact already written to today,
	// an existing chat, yesterday's first contact, a reaction.
	for _, to := range []string{newNumber(0), newNumber(4), policyPhone, newNumber(90)} {
		if got := newContactCheck(t, db, 4, now, pendingSend{RecipientJID: to, SendType: "text", Text: "seguimos"}); got != nil {
			t.Errorf("%s at the limit was refused: %+v", to, got)
		}
	}
	if got := newContactCheck(t, db, 4, now, pendingSend{RecipientJID: newNumber(5), SendType: "reaction", Text: "👍"}); got != nil {
		t.Errorf("a reaction at the limit was refused: %+v", got)
	}
}

// A person's phone JID and LID are one contact: history in either chat makes
// them existing, and writing to both today counts once.
func TestSendPolicyNewContactsAcrossPhoneAndLID(t *testing.T) {
	db := newSendsTestDB(t)
	now := noon()
	insertPolicyAlias(t, db, policyPhone, policyLID)

	insertPolicySend(t, db, "a", policyPhone, "text", "hola", "sent", now)
	insertPolicySend(t, db, "b", policyLID, "text", "hola otra vez", "sent", now)
	people, err := newContactsSince(t.Context(), db, localMidnight(now), nil)
	if err != nil || len(people) != 1 {
		t.Fatalf("phone + LID today = %v (%v), want one new contact", people, err)
	}
	if got := newContactCheck(t, db, 1, now, pendingSend{RecipientJID: policyLID, SendType: "text", Text: "tercera"}); got != nil {
		t.Fatalf("the same person by LID at 1 of 1 was refused: %+v", got)
	}

	// History before today in the LID chat makes the phone JID an existing chat.
	db2 := newSendsTestDB(t)
	insertPolicyAlias(t, db2, policyPhone, policyLID)
	insertPolicyMessageAt(t, db2, "old", policyLID, now.Add(-48*time.Hour))
	insertPolicySend(t, db2, "x", newNumber(1), "text", "hola", "sent", now)
	if got := newContactCheck(t, db2, 1, now, pendingSend{RecipientJID: policyPhone, SendType: "text", Text: "hola"}); got != nil {
		t.Fatalf("a contact with LID history was treated as new: %+v", got)
	}
}

func TestSendPolicyLimitZeroTurnsSendingOff(t *testing.T) {
	db := newSendsTestDB(t)
	insertPolicyMessage(t, db, "m1", policyPhone, "text")
	for _, kind := range []string{"text", "reaction"} {
		if got := policyCheck(t, db, 0, noon(), pendingSend{RecipientJID: policyPhone, SendType: kind, Text: "hola"}); got == nil || got.Error != "daily_send_limit" {
			t.Fatalf("limit 0, %s: got %+v, want daily_send_limit", kind, got)
		}
	}
}

// A reaction to a stranger must not open the door to a first message: the
// stored reaction row is not a conversation, and the reaction itself needs one.
func TestSendPolicyAReactionCannotOpenAConversation(t *testing.T) {
	db := newSendsTestDB(t)
	if got := policyCheck(t, db, 10, noon(), pendingSend{RecipientJID: policyPhone, SendType: "reaction", Text: "👍"}); got == nil || got.Error != "no_existing_conversation" {
		t.Fatalf("a reaction into no conversation: got %+v, want no_existing_conversation", got)
	}
	insertPolicyMessage(t, db, "my-reaction", policyPhone, "reaction")
	if got := policyCheck(t, db, 10, noon(), pendingSend{RecipientJID: policyPhone, SendType: "text", Text: "hola"}); got == nil || got.Error != "no_existing_conversation" {
		t.Fatalf("a stored reaction counted as a conversation: got %+v", got)
	}
}

// Writing to yourself ("message yourself", owner notifications) is not
// messaging anyone: no conversation needed, and it never uses up the day.
func TestSendPolicyMessagesToYourselfAreExempt(t *testing.T) {
	db := newSendsTestDB(t)
	own := []string{"15555550142@s.whatsapp.net", "88888888888888@lid"}
	insertPolicyMessage(t, db, "m1", policyPhone, "text")
	now := noon()
	for i := range 12 {
		insertPolicySend(t, db, fmt.Sprintf("self%d", i), own[0], "text", fmt.Sprintf("nota %d", i), "sent", now)
	}
	if got := policyCheck(t, db, 10, now, pendingSend{RecipientJID: own[1], SendType: "text", Text: "otra nota", Own: own}); got != nil {
		t.Fatalf("a note to yourself was refused: %+v", got)
	}
	if got := policyCheck(t, db, 10, now, pendingSend{RecipientJID: policyPhone, SendType: "text", Text: "hola", Own: own}); got != nil {
		t.Fatalf("twelve notes to yourself used up the day: %+v", got)
	}
}

// whatsmeow's own LID store can know a person's other JID before
// jid_aliases does (that table is backfilled at startup).
func TestSendPolicyUsesTheLIDStoreAlias(t *testing.T) {
	db := newSendsTestDB(t)
	insertPolicyMessage(t, db, "m1", policyLID, "text")
	if got := policyCheck(t, db, 10, noon(), pendingSend{RecipientJID: policyPhone, SendType: "text", Text: "hola", Alts: []string{policyLID}}); got != nil {
		t.Fatalf("a chat known only through the LID store was refused: %+v", got)
	}
}

func TestSendPolicyNeverSendsTheSameTextToSeveralChats(t *testing.T) {
	db := newSendsTestDB(t)
	insertPolicyMessage(t, db, "m1", policyPhone, "text")
	insertPolicyMessage(t, db, "m2", policyOther, "text")
	now := noon()
	insertPolicySend(t, db, "s1", policyPhone, "text", "Te comparto la propuesta para la reunión de mañana", "sent", now.Add(-2*time.Hour))

	// Same words, different case and spacing, to a different chat.
	got := policyCheck(t, db, 10, now, pendingSend{RecipientJID: policyOther, SendType: "text", Text: "te comparto  la propuesta para la reunión de MAÑANA"})
	if got == nil || got.Error != "same_text_to_several_chats" {
		t.Fatalf("same text to a second chat: got %+v, want same_text_to_several_chats", got)
	}
	if !strings.HasPrefix(got.OpenInWhatsApp, "https://wa.me/15555550199?text=") {
		t.Errorf("open_in_whatsapp = %q, want the link to send it by hand", got.OpenInWhatsApp)
	}
	// An invisible character does not make it a different message.
	if got := policyCheck(t, db, 10, now, pendingSend{RecipientJID: policyOther, SendType: "text", Text: "Te comparto la propuesta para la reunión de mañana​"}); got == nil {
		t.Error("a trailing zero-width space got the same text through")
	}
	// The same chat again is not "several chats".
	if got := policyCheck(t, db, 10, now, pendingSend{RecipientJID: policyPhone, SendType: "text", Text: "Te comparto la propuesta para la reunión de mañana"}); got != nil {
		t.Errorf("the same text to the same chat was refused: %+v", got)
	}
	// A short courtesy text is not a broadcast.
	insertPolicySend(t, db, "s2", policyPhone, "text", "Muchas gracias", "sent", now.Add(-time.Hour))
	if got := policyCheck(t, db, 10, now, pendingSend{RecipientJID: policyOther, SendType: "text", Text: "muchas gracias"}); got != nil {
		t.Errorf("a short courtesy text was refused: %+v", got)
	}
	// A day later it is not a burst any more.
	db2 := newSendsTestDB(t)
	insertPolicyMessage(t, db2, "m2", policyOther, "text")
	insertPolicySend(t, db2, "old", policyPhone, "text", "Te comparto la propuesta para la reunión de mañana", "sent", now.Add(-25*time.Hour))
	if got := policyCheck(t, db2, 10, now, pendingSend{RecipientJID: policyOther, SendType: "text", Text: "Te comparto la propuesta para la reunión de mañana"}); got != nil {
		t.Errorf("a text sent 25 hours ago blocked a new send: %+v", got)
	}
}

func TestLocalMidnightStartsTheMembersDay(t *testing.T) {
	bogota := time.FixedZone("COT", -5*3600)
	at := time.Date(2026, 10, 31, 0, 30, 0, 0, bogota)
	if got := localMidnight(at); !got.Equal(time.Date(2026, 10, 31, 0, 0, 0, 0, bogota)) {
		t.Errorf("localMidnight(%v) = %v", at, got)
	}
}
