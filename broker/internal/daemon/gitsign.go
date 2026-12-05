package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/sshsig"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// The git-sign op signs one annotated git tag with a git-sign item's sealed
// key, after the owner approves that tag on the page. It is the program git
// runs for gpg.format = ssh, reached through `opgate git-sign`.
//
// It never goes through the SSH agent socket: the agent signs only SSH
// authentication requests, and an SSHSIG signature over arbitrary data would
// make it a signing oracle. Here the server reads the data itself, accepts
// only a git tag object, and shows the tag on the page before anything is
// signed.

const (
	// gitSignNamespace is the only SSHSIG namespace served. git signs and
	// verifies in it; a signature in another namespace (file, email) would
	// let an approval for a tag vouch for something else.
	gitSignNamespace = "git"
	// gitSignWaitMax caps how long one signature waits for approval, as for
	// per-use SSH signatures.
	gitSignWaitMax = 5 * time.Minute
)

type gitTag struct {
	object, objType, name, tagger, subject string
	lines                                  int // message lines
}

var gitObjectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// gitTagger is the ident git writes: a name with no angle brackets, the email
// in angle brackets, then seconds since the epoch and a zone offset.
var gitTagger = regexp.MustCompile(`^([^<>]+) <([^<>]*)> [0-9]+ [+-][0-9]{4}$`)

// signatureMarkers are the armor lines git recognises as a signature in a
// tag message. A payload that already holds one is refused: signing it again
// would produce a tag whose displayed signature is not the one checked.
var signatureMarkers = []string{
	"-----BEGIN PGP SIGNATURE-----",
	"-----BEGIN PGP MESSAGE-----",
	"-----BEGIN SSH SIGNATURE-----",
	"-----BEGIN SIGNED MESSAGE-----",
}

// parseGitTag accepts exactly the object `git tag -s` asks to have signed:
// four header lines (object, type, tag, tagger) in that order, a blank line,
// then the message. Anything else, a commit object included, is refused, as
// is invalid UTF-8 anywhere, a tag name git would refuse, and a tagger that
// is not a plain ident. Those checks keep every value the page shows to what
// git itself can produce, so a value can't pose as page text.
func parseGitTag(p []byte) (gitTag, error) {
	notTag := errors.New("not a git tag object")
	if bytes.IndexByte(p, 0) >= 0 || !utf8.Valid(p) {
		return gitTag{}, notTag
	}
	head, body, ok := bytes.Cut(p, []byte("\n\n"))
	if !ok {
		return gitTag{}, notTag
	}
	lines := strings.Split(string(head), "\n")
	keys := []string{"object", "type", "tag", "tagger"}
	if len(lines) != len(keys) {
		return gitTag{}, notTag
	}
	values := make([]string, len(keys))
	for i, k := range keys {
		v, ok := strings.CutPrefix(lines[i], k+" ")
		if !ok || v == "" || strings.ContainsFunc(v, isControl) {
			return gitTag{}, notTag
		}
		values[i] = v
	}
	t := gitTag{object: values[0], objType: values[1], name: values[2], tagger: values[3]}
	if !gitObjectID.MatchString(t.object) {
		return gitTag{}, notTag
	}
	switch t.objType {
	case "commit", "tag", "tree", "blob":
	default:
		return gitTag{}, notTag
	}
	if !validTagName(t.name) {
		return gitTag{}, errors.New("not a valid git tag name")
	}
	if !gitTagger.MatchString(t.tagger) {
		return gitTag{}, errors.New("not a valid git tagger line")
	}
	msg := strings.Split(strings.TrimRight(string(body), "\n"), "\n")
	for _, line := range msg {
		for _, m := range signatureMarkers {
			if strings.HasPrefix(line, m) {
				return gitTag{}, errors.New("the tag already contains a signature")
			}
		}
		if t.subject == "" {
			t.subject = strings.TrimSpace(line)
		}
	}
	if len(msg) > 1 || msg[0] != "" {
		t.lines = len(msg)
	}
	return t, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// validTagName applies git check-ref-format's rules to refs/tags/<name>, plus
// git tag's refusal of a leading "-".
func validTagName(name string) bool {
	if name == "" || name == "@" || strings.HasPrefix(name, "-") || strings.HasPrefix(name, "/") ||
		strings.HasSuffix(name, "/") || strings.HasSuffix(name, ".") ||
		strings.Contains(name, "..") || strings.Contains(name, "@{") || strings.Contains(name, "//") ||
		strings.ContainsAny(name, " ~^:?*[\\") || strings.ContainsFunc(name, isControl) {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

// facts are what the owner approves, one labelled value each, built from the
// bytes that will be signed. The page shows each in its own element, apart
// from the client's reason. They describe the tag object, not the tagged
// commit's contents.
func (t gitTag) facts() []store.Fact {
	ident := gitTagger.FindStringSubmatch(t.tagger)
	msg := bounded(t.subject, 120)
	if msg == "" {
		msg = "(empty)" // the page shows every fact with a value
	}
	if t.lines > 1 {
		msg += fmt.Sprintf(" (%d lines)", t.lines)
	}
	return []store.Fact{
		{Label: "Tag", Value: bounded(t.name, 128)},
		{Label: "Object", Value: t.objType + " " + t.object},
		{Label: "Tagger", Value: bounded(ident[1]+" <"+ident[2]+">", 128)},
		{Label: "Message", Value: msg},
	}
}

// detail names the tag in audit events.
func (t gitTag) detail() string {
	return fmt.Sprintf("tag=%q %s=%s", bounded(t.name, 64), t.objType, t.object)
}

// bounded replaces control characters and cuts s to n runes.
func bounded(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return '?'
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

func sameGitItem(a, b config.Item) bool {
	return a.Kind == "git-sign" && b.Kind == "git-sign" && a.Mode == b.Mode && a.Storage == b.Storage
}

// gitSignOp validates the whole request before it queues anything, then waits
// for the owner the way a per-use SSH signature does: one pending row, one
// waiting connection that alone can redeem the approval, the deny cooldown,
// and an end to the wait when the client disconnects.
//
// event is Handle's refusal event: a refusal is logged as a git-sign event
// naming the item and, once the payload has parsed, the tag.
// entry is the remote the caller was mapped to in Handle (zero for local).
func (b *broker) gitSignOp(ctx context.Context, caller audit.Caller, entry config.Remote, req rpc.Req, event *audit.Event) rpc.Resp {
	event.Type = "git-sign"
	if len(req.Args) != 3 {
		return failure("unsupported", "git-sign takes an item, a public key and a namespace")
	}
	name, keyLine, namespace := req.Args[0], req.Args[1], req.Args[2]
	event.Item = clean(name)
	if namespace != gitSignNamespace {
		return failure("unsupported", "git-sign signs only in the git namespace")
	}
	if len(req.Stdin) > rpc.GitSignPayloadMax {
		return failure(rpc.WordBadRequest, fmt.Sprintf("tag object exceeds %d bytes", rpc.GitSignPayloadMax))
	}
	tag, err := parseGitTag(req.Stdin)
	if err != nil {
		return failure("unsupported", err.Error())
	}
	event.Detail = tag.detail()
	pub, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(keyLine))
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return failure("unsupported", "not an OpenSSH public key line")
	}
	if req.Wait <= 0 {
		// A one-time approval goes only to a waiting connection.
		return failure("unsupported", "git-sign must wait for approval")
	}

	b.mu.Lock()
	item, ok := b.items.Items[name]
	switch {
	case b.ctx.Err() != nil:
		b.mu.Unlock()
		return failure("unavailable", "broker shutting down")
	case !ok || item.Kind != "git-sign":
		b.mu.Unlock()
		return failure("not_found", "no git-sign item "+clean(name))
	case b.publicKey(name) == nil:
		b.mu.Unlock()
		return failure("not_found", "git-sign item "+name+" has no key; create one with opgate-admin ssh-new "+name)
	case !b.sshKeyMatches(name, pub):
		b.mu.Unlock()
		return failure("unsupported", "the signing key is not the key of git-sign item "+name)
	case b.remoteRevoked(entry):
		b.mu.Unlock()
		return errRemoteRevoked()
	case b.waitSlotsFull(caller.Remote):
		b.mu.Unlock()
		return failure("not_approved", "too many waiting clients")
	}
	action := "git-sign " + name
	denyKey := remoteDenyKey(caller.Remote, action)
	if time.Now().Before(b.store.DeniedUntil("", denyKey)) {
		b.mu.Unlock()
		return failure("denied", "a signature for "+name+" was denied recently")
	}
	// Each distinct tag object gets its own row: Digest is part of the
	// identity the store merges on, so a second tag never hides behind the
	// first one's summary. The cooldown stays per item.
	digest := sha256.Sum256(req.Stdin)
	row, err := b.store.AddPending(store.Pending{Kind: store.KindAction, Action: action, Reason: bounded(strings.TrimSpace(req.Reason), 200),
		Facts: tag.facts(), Digest: hex.EncodeToString(digest[:]), DenyKey: denyKey, Sensitive: true, Waiting: 1, Origin: caller.Remote})
	if err != nil {
		b.mu.Unlock()
		if errors.Is(err, store.ErrPendingFull) {
			return failure("unavailable", "approval queue is full")
		}
		return internal()
	}
	b.takeWaitSlot(caller.Remote)
	defer b.releaseWaitSlot(caller.Remote)
	once := b.addWaiter(row)
	// Releasing the waiter after a decision is a no-op; before one (timeout,
	// disconnect) it answers the row not_approved, so a later approval
	// reports expired to opgate wait instead of reaching this connection.
	defer b.releaseWaiter(row.ID, once)
	b.notify(row, true)
	link := b.requestLink(row.ID)
	timeout := min(req.Wait, b.cfg.WaitMax, gitSignWaitMax)
	b.mu.Unlock()

	if r := b.waitFor(ctx, timeout, row, once); r.Word != "" {
		r.RequestID, r.PageURL = row.ID, link
		return r
	}
	return b.gitSign(ctx, caller, name, item, pub, tag, req.Stdin, once)
}

// gitSign signs an approved tag. The one-time grant is spent before the key
// is touched, so every path past this point uses it up.
func (b *broker) gitSign(ctx context.Context, caller audit.Caller, name string, item config.Item, pub ssh.PublicKey, tag gitTag, payload []byte, once *waiter) rpc.Resp {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.lockIdle()
	available := b.onceAvailable(once)
	b.discardOnce(once.key)
	switch {
	case ctx.Err() != nil:
		return failure("unavailable", "connection closed")
	case b.ctx.Err() != nil || !available:
		return failure("expired", "one-time approval expired")
	case !sameGitItem(b.items.Items[name], item) || !b.sshKeyMatches(name, pub):
		return failure("locked", "git-sign item changed")
	}
	key, err := b.seal.Get(sealedKeyName(item))
	if err != nil {
		return failure("locked", "signing key unavailable")
	}
	defer clear(key)
	sig, err := signGitTag(key, pub, payload)
	if err != nil {
		return failure("internal", "signing failed")
	}
	event := audit.Event{Type: "git-sign", Item: name, Result: "served", Caller: &caller,
		Detail: tag.detail() + " fp=" + ssh.FingerprintSHA256(pub)}
	// The signature leaves only with its audit record written.
	if err := b.writeAudit(event); err != nil {
		return internal()
	}
	b.log(audit.Event{Type: "grant-use", Item: name, Tier: "once", Result: "ok"})
	b.markUse(name)
	return rpc.Resp{OK: true, Out: sig}
}

// signGitTag parses the sealed key, checks it is the expected one, and signs.
// An ed25519 key's bytes are cleared after use; Go offers no reliable way to
// clear an RSA or ECDSA key, which is dropped instead.
func signGitTag(pemKey []byte, pub ssh.PublicKey, payload []byte) ([]byte, error) {
	raw, err := ssh.ParseRawPrivateKey(pemKey)
	if err != nil {
		return nil, err
	}
	defer func() {
		switch k := raw.(type) {
		case ed25519.PrivateKey:
			clear(k)
		case *ed25519.PrivateKey:
			clear(*k)
		}
	}()
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), pub.Marshal()) {
		return nil, errors.New("sealed key does not match the public key")
	}
	return sshsig.Sign(signer, gitSignNamespace, payload)
}
