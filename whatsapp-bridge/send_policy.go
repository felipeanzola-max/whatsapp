package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"go.mau.fi/whatsmeow/types"
)

// The rules every outbound message passes before it leaves. They live here,
// in the bridge, because its loopback API has no authentication: a limit in
// the MCP server or in an app that runs the bridge binds only the callers
// that go through them, while anything on the machine can POST to
// /api/sends. Drafting stays free; the rules bind at confirm.
//
//  1. Never to a broadcast list, status or channel.
//  2. Only into a conversation that already exists: the chat, or another JID
//     of the same person, has a stored message that someone wrote (not a
//     system notice, not a reaction). No first contact with strangers, and a
//     reaction cannot open a conversation either.
//  3. Never the same text to several chats: a text of at least
//     duplicateMinRunes characters already sent to a different chat within
//     duplicateWindow is refused. That is the burst pattern WhatsApp bans.
//  4. At most cfg.DailySendLimit NEW contacts a local calendar day. A contact
//     is new when neither side had written in its chat before today: no
//     message (not a system notice, not a reaction) in its @s.whatsapp.net or
//     its @lid chat dated before local midnight, and no send to it before
//     then. Replies and messages into chats that already existed are not
//     counted and never refused by this rule; a new contact counts once
//     however many messages it gets. Groups are not contacts and do not
//     count. A limit of 0 still means no sending at all, reactions included.
//
// Messages to the account's own chat ("message yourself") are exempt from
// 2 to 4: writing to yourself is not messaging anyone.
//
// Rules 2 and 3 can be turned off by the operator, each on its own:
// cfg.AllowFirstMessages (WHATSAPP_ALLOW_FIRST_MESSAGES) skips 2 and
// cfg.AllowRepeatedText (WHATSAPP_ALLOW_REPEATED_TEXT) skips 3. Both are off
// by default. Rules 1 and 4 cannot be turned off.

// sendRules is the part of the config the rules read. refuseSend builds it
// from s.cfg, so the check before the media upload and the one under the lock
// at the flip to 'confirmed' always apply the same switches.
type sendRules struct {
	DailyLimit         int
	AllowFirstMessages bool
	AllowRepeatedText  bool
}

func sendRulesFromConfig(cfg *Config) sendRules {
	return sendRules{
		DailyLimit:         cfg.DailySendLimit,
		AllowFirstMessages: cfg.AllowFirstMessages,
		AllowRepeatedText:  cfg.AllowRepeatedText,
	}
}

const (
	duplicateMinRunes = 20
	duplicateWindow   = 24 * time.Hour
)

// sendPolicyMu holds the rules check and the flip to 'confirmed' together,
// so two confirms racing at 99 of 100 new contacts cannot both pass.
var sendPolicyMu sync.Mutex

type sendRefusal struct {
	Status           int    `json:"-"`
	Error            string `json:"error"`
	Details          string `json:"details"`
	NewContactsToday int    `json:"new_contacts_today,omitempty"`
	NewContactLimit  int    `json:"new_contact_limit,omitempty"`
	// DailyLimit is NewContactLimit under its old name, for callers that read it.
	DailyLimit     int    `json:"daily_limit,omitempty"`
	OpenInWhatsApp string `json:"open_in_whatsapp,omitempty"`
}

type pendingSend struct {
	RecipientJID string
	SendType     string
	Text         string
	// Alts are other JIDs of the recipient that whatsmeow's own LID store
	// knows and jid_aliases may not have yet (it is backfilled at startup).
	Alts []string
	// Own are the account's own JIDs: its phone JID and its LID.
	Own []string
}

// checkSendPolicy returns nil when the send may go, or the refusal to return.
func checkSendPolicy(ctx context.Context, db *sql.DB, rules sendRules, now time.Time, send pendingSend) (*sendRefusal, error) {
	limit := rules.DailyLimit
	if isBroadcastJID(send.RecipientJID) {
		return &sendRefusal{
			Status:  403,
			Error:   "broadcast_not_allowed",
			Details: "This WhatsApp bridge never sends mass messages, so it does not send to broadcast lists, status or channels.",
		}, nil
	}
	aliases, err := resolveAliases(ctx, db, send.RecipientJID)
	if err != nil {
		return nil, err
	}
	aliases = appendNew(aliases, send.Alts...)
	if overlaps(aliases, send.Own) {
		return nil, nil
	}
	link := openInWhatsAppURL(aliases, send.Text)

	if send.SendType == "reaction" && limit == 0 {
		return &sendRefusal{Status: 429, Error: "daily_send_limit", Details: "Sending is turned off on this WhatsApp bridge.", DailyLimit: limit}, nil
	}

	if !rules.AllowFirstMessages {
		var exists int
		err = db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM (SELECT 1 FROM messages WHERE chat_jid IN (`+inClausePlaceholders(len(aliases))+`)
			 AND type NOT IN ('system', 'reaction') LIMIT 1)`,
			jidsToArgs(aliases)...,
		).Scan(&exists)
		if err != nil {
			return nil, fmt.Errorf("existing-conversation check: %w", err)
		}
		if exists == 0 {
			return &sendRefusal{
				Status:         403,
				Error:          "no_existing_conversation",
				Details:        "This WhatsApp bridge sends only into conversations that already exist, never a first message to someone new. Send the first message yourself in WhatsApp.",
				OpenInWhatsApp: link,
			}, nil
		}
	}
	if send.SendType == "reaction" {
		return nil, nil
	}

	if limit == 0 {
		return &sendRefusal{Status: 429, Error: "daily_send_limit", Details: "Sending is turned off on this WhatsApp bridge.", DailyLimit: limit}, nil
	}
	midnight := localMidnight(now)
	isNew, err := isNewContact(ctx, db, send.RecipientJID, aliases, midnight)
	if err != nil {
		return nil, err
	}
	if isNew {
		people, err := newContactsSince(ctx, db, midnight, send.Own)
		if err != nil {
			return nil, err
		}
		already := false
		for _, person := range people {
			if overlaps(person, aliases) {
				already = true
				break
			}
		}
		if !already && len(people) >= limit {
			return &sendRefusal{
				Status:           429,
				Error:            "daily_send_limit",
				Details:          fmt.Sprintf("This WhatsApp bridge writes to at most %d new contacts a day, and %d were written to today. Replies and chats that already existed are not limited. Copy this one and send it yourself in WhatsApp.", limit, len(people)),
				NewContactsToday: len(people),
				NewContactLimit:  limit,
				DailyLimit:       limit,
				OpenInWhatsApp:   link,
			}, nil
		}
	}

	if norm := normalizeSendText(send.Text); !rules.AllowRepeatedText && len([]rune(norm)) >= duplicateMinRunes {
		dup, err := sentElsewhere(ctx, db, norm, appendNew(aliases, send.Own...), now.Add(-duplicateWindow))
		if err != nil {
			return nil, err
		}
		if dup {
			return &sendRefusal{
				Status:         403,
				Error:          "same_text_to_several_chats",
				Details:        "This WhatsApp bridge never sends the same text to several chats, and this exact text went to another chat in the last day. Change it for this person, or send it yourself in WhatsApp.",
				OpenInWhatsApp: link,
			}, nil
		}
	}
	return nil, nil
}

// refuseSend writes the refusal and reports true when the rules stop this
// send. Only the rule's code is logged: the recipient and text stay out of
// the log.
func (s *Server) refuseSend(w http.ResponseWriter, r *http.Request, send pendingSend) bool {
	send.Own, send.Alts = s.ownJIDs(), s.altJIDs(r.Context(), send.RecipientJID)
	refusal, err := checkSendPolicy(r.Context(), s.db, sendRulesFromConfig(s.cfg), time.Now(), send)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "send rules check failed", Details: err.Error()})
		return true
	}
	if refusal == nil {
		return false
	}
	log.Printf("send refused: %s", refusal.Error)
	writeJSON(w, refusal.Status, refusal)
	return true
}

// refuseSendLocked is refuseSend under sendPolicyMu, released even if the
// check panics. A refused send returns true; otherwise flip runs under the
// same lock.
func (s *Server) refuseSendLocked(w http.ResponseWriter, r *http.Request, send pendingSend, flip func()) bool {
	sendPolicyMu.Lock()
	defer sendPolicyMu.Unlock()
	if s.refuseSend(w, r, send) {
		return true
	}
	flip()
	return false
}

func (s *Server) ownJIDs() []string {
	if s.bridge == nil || s.bridge.client == nil || s.bridge.client.Store == nil {
		return nil
	}
	var own []string
	if id := s.bridge.client.Store.ID; id != nil {
		own = append(own, id.ToNonAD().String())
	}
	if lid := s.bridge.client.Store.LID; !lid.IsEmpty() {
		own = append(own, lid.ToNonAD().String())
	}
	return own
}

func (s *Server) altJIDs(ctx context.Context, jid string) []string {
	if s.bridge == nil || s.bridge.client == nil || s.bridge.client.Store == nil {
		return nil
	}
	parsed, err := types.ParseJID(jid)
	if err != nil {
		return nil
	}
	alt, err := s.bridge.client.Store.GetAltJID(ctx, parsed)
	if err != nil || alt.IsEmpty() {
		return nil
	}
	return []string{alt.ToNonAD().String()}
}

// countSendsSince counts the messages that left (or are leaving) since t,
// leaving out messages to the account's own chat. A failed send did not
// reach anyone, so it does not use up the day.
func countSendsSince(ctx context.Context, db *sql.DB, t time.Time, own []string) (int, error) {
	query := `SELECT COUNT(*) FROM sends WHERE status IN ('confirmed', 'sent') AND send_type != 'reaction' AND confirmed_at >= ?`
	args := []any{t.Unix()}
	if len(own) > 0 {
		query += ` AND recipient_jid NOT IN (` + inClausePlaceholders(len(own)) + `)`
		args = append(args, jidsToArgs(own)...)
	}
	var n int
	if err := db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("daily send count: %w", err)
	}
	return n, nil
}

// isPersonJID reports whether jid is one person's chat (a phone number or a
// LID), the only kind of chat that can be a new contact.
func isPersonJID(jid string) bool {
	return strings.HasSuffix(jid, "@s.whatsapp.net") || strings.HasSuffix(jid, "@lid")
}

// isNewContact reports whether recipient is a person nobody had written to,
// or heard from, before midnight: none of its JIDs (aliases, which hold the
// @s.whatsapp.net and the @lid form) has a stored message dated before then,
// and no send to them was confirmed before then.
func isNewContact(ctx context.Context, db *sql.DB, recipient string, aliases []string, midnight time.Time) (bool, error) {
	if !isPersonJID(recipient) {
		return false, nil
	}
	in := inClausePlaceholders(len(aliases))
	args := append(jidsToArgs(aliases), midnight.Unix())
	args = append(args, jidsToArgs(aliases)...)
	args = append(args, midnight.Unix())
	var before int
	err := db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM messages WHERE chat_jid IN (`+in+`)
		   AND type NOT IN ('system', 'reaction') AND timestamp < ?)
		 OR EXISTS (SELECT 1 FROM sends WHERE recipient_jid IN (`+in+`)
		   AND status IN ('confirmed', 'sent') AND confirmed_at < ?)`,
		args...,
	).Scan(&before)
	if err != nil {
		return false, fmt.Errorf("new contact check: %w", err)
	}
	return before == 0, nil
}

// newContactsSince lists the new contacts written to since midnight, one
// entry per person (the JIDs known for them), leaving out the account's own
// chat, reactions and failed sends. A person written to through both their
// phone JID and their LID is one entry.
func newContactsSince(ctx context.Context, db *sql.DB, midnight time.Time, own []string) ([][]string, error) {
	query := `SELECT DISTINCT recipient_jid FROM sends WHERE status IN ('confirmed', 'sent') AND send_type != 'reaction' AND confirmed_at >= ?`
	args := []any{midnight.Unix()}
	if len(own) > 0 {
		query += ` AND recipient_jid NOT IN (` + inClausePlaceholders(len(own)) + `)`
		args = append(args, jidsToArgs(own)...)
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("new contacts count: %w", err)
	}
	var recipients []string
	for rows.Next() {
		var jid string
		if err := rows.Scan(&jid); err != nil {
			rows.Close()
			return nil, err
		}
		recipients = append(recipients, jid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var people [][]string
	for _, jid := range recipients {
		if !isPersonJID(jid) {
			continue
		}
		aliases, err := resolveAliases(ctx, db, jid)
		if err != nil {
			return nil, err
		}
		merged := false
		for i, person := range people {
			if overlaps(person, aliases) {
				people[i] = appendNew(person, aliases...)
				merged = true
				break
			}
		}
		if merged {
			continue
		}
		isNew, err := isNewContact(ctx, db, jid, aliases, midnight)
		if err != nil {
			return nil, err
		}
		if isNew {
			people = append(people, aliases)
		}
	}
	return people, nil
}

// sentElsewhere reports whether `norm` already went to a chat outside
// `same` (the recipient's JIDs and the account's own) since `since`.
func sentElsewhere(ctx context.Context, db *sql.DB, norm string, same []string, since time.Time) (bool, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT recipient_jid, COALESCE(content_text, '') FROM sends
		 WHERE status IN ('confirmed', 'sent') AND send_type != 'reaction' AND confirmed_at >= ?`,
		since.Unix(),
	)
	if err != nil {
		return false, fmt.Errorf("duplicate text check: %w", err)
	}
	defer rows.Close()
	skip := map[string]bool{}
	for _, jid := range same {
		skip[jid] = true
	}
	for rows.Next() {
		var jid, text string
		if err := rows.Scan(&jid, &text); err != nil {
			return false, err
		}
		if !skip[jid] && normalizeSendText(text) == norm {
			return true, nil
		}
	}
	return false, rows.Err()
}

// normalizeSendText compares texts the way a reader would: case, spacing and
// invisible characters (a zero-width space, a direction mark) do not make a
// message different.
func normalizeSendText(text string) string {
	visible := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text)
	return strings.Join(strings.Fields(strings.ToLower(visible)), " ")
}

func isBroadcastJID(jid string) bool {
	return strings.HasSuffix(jid, "@broadcast") || strings.HasSuffix(jid, "@newsletter")
}

// localMidnight is the start of the bridge's local calendar day, the day a
// member means by "10 a day".
func localMidnight(now time.Time) time.Time {
	y, m, d := now.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, now.Location())
}

// openInWhatsAppURL is a wa.me link that opens the chat with the text filled
// in, for the member to send by hand. Only a phone-number JID has one;
// groups and LID-only contacts get none.
func openInWhatsAppURL(aliases []string, text string) string {
	for _, jid := range aliases {
		phone, ok := strings.CutSuffix(jid, "@s.whatsapp.net")
		phone, _, _ = strings.Cut(phone, ":") // drop a device part
		if !ok || phone == "" {
			continue
		}
		link := "https://wa.me/" + phone
		if text != "" {
			// %20, not QueryEscape's "+": wa.me fills the text in literally.
			link += "?text=" + strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
		}
		return link
	}
	return ""
}

func appendNew(list []string, more ...string) []string {
	seen := map[string]bool{}
	for _, item := range list {
		seen[item] = true
	}
	for _, item := range more {
		if item != "" && !seen[item] {
			seen[item] = true
			list = append(list, item)
		}
	}
	return list
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}
