package daemon

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// refIDMax bounds one ref-id request; each ref costs one op item get.
const refIDMax = 64

// refIDPerMinute bounds the lookups one caller can make in a minute, so a
// caller cannot spend the service account's request quota on guesses.
const refIDPerMinute = 256

type refIDCaller struct {
	uid    int
	remote string
}

type refIDWindow struct {
	start time.Time
	count int
}

// refIDOp converts references by name into the same references by ID, one
// output line per argument, in order.
//
// It returns only IDs, never a value, but a successful lookup confirms that a
// named vault, item and field exist, so it needs what a name lookup needs
// elsewhere: Daily Arm or the caller's open access. It never resolves a vault
// or item name in a sensitive vault; there only a field name is looked up,
// and only under the same rule that serving it would follow (mayResolveName).
// A failure names the argument it stopped at; nothing is printed for the refs
// after it.
func (b *broker) refIDOp(ctx context.Context, caller audit.Caller, req rpc.Req, project *manifest.Project) rpc.Resp {
	if len(req.Args) == 0 || len(req.Args) > refIDMax {
		return failure("unsupported", "ref-id takes 1 to 64 references")
	}
	refs := make([]manifest.Ref, len(req.Args))
	for i, arg := range req.Args {
		ref, err := manifest.ParseRef(arg)
		if err != nil {
			return failure("unsupported", "invalid 1Password reference")
		}
		refs[i] = ref
	}
	b.mu.Lock()
	// Checked before any vault name is looked up, so a locked caller cannot
	// tell a vault that exists from one that does not.
	if !b.grants.Armed() && !b.grants.OpenFor(caller.Remote, "shared") && !b.grants.OpenFor(caller.Remote, "project") {
		b.mu.Unlock()
		return failure("locked", "ref-id needs Daily Arm or open access")
	}
	if !b.takeRefIDBudget(caller, len(refs)) {
		b.mu.Unlock()
		return failure("unavailable", "too many ref-id lookups; try again in a minute")
	}
	b.mu.Unlock()
	var out strings.Builder
	for i, ref := range refs {
		line, resp := b.refID(ctx, caller, req, ref, project)
		if !resp.OK {
			if len(refs) > 1 {
				resp.Detail = "reference " + strconv.Itoa(i+1) + ": " + resp.Detail
			}
			return resp
		}
		out.WriteString(line + "\n")
	}
	return rpc.Resp{OK: true, Out: []byte(out.String())}
}

// takeRefIDBudget spends n lookups from the caller's budget for this minute.
// It needs b.mu.
func (b *broker) takeRefIDBudget(caller audit.Caller, n int) bool {
	if b.refIDUse == nil {
		b.refIDUse = map[refIDCaller]*refIDWindow{}
	}
	now := time.Now()
	k := refIDCaller{caller.UID, caller.Remote}
	w := b.refIDUse[k]
	if w == nil || now.Sub(w.start) >= time.Minute {
		if len(b.refIDUse) >= 1024 {
			for old, ow := range b.refIDUse {
				if now.Sub(ow.start) >= time.Minute {
					delete(b.refIDUse, old)
				}
			}
		}
		w = &refIDWindow{start: now}
		b.refIDUse[k] = w
	}
	if w.count+n > refIDPerMinute {
		return false
	}
	w.count += n
	return true
}

func (b *broker) refID(ctx context.Context, caller audit.Caller, req rpc.Req, ref manifest.Ref, project *manifest.Project) (string, rpc.Resp) {
	// Both are read before ref.Vault is replaced by the vault's ID.
	idPath, sectionOnly := ref.HasIDPath(), ref.OnlySectionIsName()
	b.mu.Lock()
	v := accountVaults{vaults{b.names}, req.Account, b.writeRoutes}
	vaultID := ref.Vault
	key, ok := v.ByID(vaultID)
	// A vault name can have the shape of an ID; the section-name exception
	// below needs the vault found by its ID.
	sectionOnly = sectionOnly && ok
	var err error
	if !ok {
		vaultID, key, err = v.ByName(ref.Vault, req.Account)
		if errors.Is(err, opcli.ErrAmbiguous) {
			b.mu.Unlock()
			return "", failure("ambiguous", "vault name matches more than one account; pass --account")
		}
		if err != nil {
			b.mu.Unlock()
			return "", failure("not_found", "vault not found")
		}
	}
	if req.Account != "" && key.Account != req.Account {
		b.mu.Unlock()
		return "", failure("not_found", "vault not found")
	}
	ref.Vault = vaultID
	sensitive := key.Set == "sensitive" || b.names.SensitiveVaults[vaultID]
	switch {
	// A section name, like a field name, only picks a field within the one
	// item the IDs fix, so ref-id takes it: that is how a ref in the form
	// earlier releases printed for the default "add more" section is
	// converted. Serving still requires the section by ID (HasIDPath).
	case sensitive && !idPath && !sectionOnly:
		b.mu.Unlock()
		return "", failure("name_ref", "a sensitive vault takes IDs for the vault and item; only the section and field may be names")
	case sensitive && !b.mayResolveName(caller.Remote, key, vaultID, ref.Item, project, project != nil):
		b.mu.Unlock()
		return "", failure("locked", "the item must be configured for this project and unlocked")
	case !sensitive && b.sensitiveUnknown(key.Account):
		b.mu.Unlock()
		return "", failure("locked", "sensitive vault inventory unavailable")
	case !sensitive && !b.grants.Armed() && !b.grants.OpenFor(caller.Remote, key.Set):
		b.mu.Unlock()
		return "", failure("locked", "ref-id needs Daily Arm or open access to this vault's set")
	}
	cfg := b.cfg
	token, err := b.seal.Get(tokenName(cfg, key))
	b.mu.Unlock()
	if err != nil {
		return "", failure("locked", "service account token unavailable while opgate is locked")
	}
	defer clear(token)
	lctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	id, err := b.runner(cfg).ToIDRef(lctx, token, ref.String())
	event := audit.Event{Type: "ref-id", Result: "ok", Ref: ref.String(), Account: key.Account, Caller: &caller}
	if err != nil {
		event.Result, event.Word = "failed", opFailureWord(err)
	}
	b.mu.Lock()
	if err != nil {
		b.logLimited(event)
	} else {
		b.log(event)
	}
	b.mu.Unlock()
	if err != nil {
		return "", opFailure(err)
	}
	return id, rpc.Resp{OK: true}
}
