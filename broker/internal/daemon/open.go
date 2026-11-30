package daemon

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

type openCommand struct {
	args       []string
	vault, set string
	write      bool
}
type opShape struct {
	min, max int
	write    bool
	flags    string
}

// Only options that take values, select output fields, or change item metadata
// are forwarded. File input/output and routing options are owned by the broker.
var openVerbs = map[string]opShape{
	"item.list":       {0, 0, false, "categories= favorite include-archive long tags= format="},
	"item.get":        {1, 1, false, "fields= include-archive reveal format="},
	"item.create":     {0, -1, true, "category= dry-run favorite generate-password? reveal tags= title= url= format="},
	"item.edit":       {1, -1, true, "dry-run favorite generate-password? reveal tags= title= url= format="},
	"item.delete":     {1, 1, true, "archive"},
	"document.get":    {1, 1, false, "include-archive force"},
	"document.list":   {0, 0, false, "include-archive format="},
	"document.create": {1, 1, true, "file-name= tags= title= format="},
	"document.edit":   {1, 2, true, "file-name= tags= title= format="},
	"document.delete": {1, 1, true, "archive"},
}
var assignment = regexp.MustCompile(`^[^\x00\r\n=\[\]\\]+(?:\[(?:text|password|concealed|email|url|otp|date|monthYear|menu|phone|delete)\])?=`)

func parseOpen(req rpc.Req) (openCommand, error) {
	shape, ok := openVerbs[req.Op]
	if !ok {
		return openCommand{}, errors.New("unsupported operation")
	}
	cmd := openCommand{args: strings.Split(req.Op, "."), write: shape.write}
	allowed := map[string]byte{"vault": '=', "set": '='}
	for _, f := range strings.Fields(shape.flags) {
		if name, ok := strings.CutSuffix(f, "="); ok {
			allowed[name] = '='
		} else if name, ok := strings.CutSuffix(f, "?"); ok {
			allowed[name] = '?'
		} else {
			allowed[f] = 'b'
		}
	}
	var pos []string
	for i := 0; i < len(req.Args); i++ {
		arg := req.Args[i]
		if strings.ContainsRune(arg, 0) {
			return openCommand{}, errors.New("invalid argument")
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			pos = append(pos, arg)
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			return openCommand{}, errors.New("unsupported option")
		}
		name, value, has := strings.Cut(arg[2:], "=")
		kind, ok := allowed[name]
		if !ok {
			return openCommand{}, errors.New("unsupported option")
		}
		if kind == '=' && !has {
			i++
			if i == len(req.Args) {
				return openCommand{}, errors.New("missing option value")
			}
			value, has = req.Args[i], true
		}
		if kind == 'b' && has {
			return openCommand{}, errors.New("unexpected option value")
		}
		if has && (value == "" || strings.ContainsRune(value, 0)) {
			return openCommand{}, errors.New("invalid option value")
		}
		switch name {
		case "vault":
			if cmd.vault != "" {
				return openCommand{}, errors.New("duplicate vault")
			}
			cmd.vault = value
		case "set":
			if cmd.set != "" {
				return openCommand{}, errors.New("duplicate set")
			}
			cmd.set = value
		default:
			if has {
				cmd.args = append(cmd.args, "--"+name+"="+value)
			} else {
				cmd.args = append(cmd.args, "--"+name)
			}
		}
	}
	if len(pos) < shape.min || (shape.max >= 0 && len(pos) > shape.max) {
		return openCommand{}, errors.New("invalid arguments")
	}
	if cmd.vault == "" {
		return openCommand{}, errors.New("an explicit --vault is required")
	}
	if shape.write && cmd.set != "shared" && cmd.set != "project" {
		return openCommand{}, errors.New("writes need --set shared or --set project")
	}
	if !shape.write && cmd.set != "" {
		return openCommand{}, errors.New("--set is only for writes")
	}
	switch req.Op {
	case "document.create":
		if pos[0] != "-" {
			return openCommand{}, errors.New("document contents must come from stdin")
		}
	case "document.edit":
		if pos[0] == "-" || (len(pos) > 1 && pos[1] != "-") {
			return openCommand{}, errors.New("document contents must come from stdin")
		}
	case "item.create", "item.edit":
		i := 0
		if req.Op == "item.edit" {
			if pos[0] == "-" {
				return openCommand{}, errors.New("an item identifier is required")
			}
			i = 1
		}
		for _, s := range pos[i:] {
			if !assignment.MatchString(s) {
				return openCommand{}, errors.New("expected item field assignments")
			}
		}
	default:
		for _, s := range pos {
			if s == "-" {
				return openCommand{}, errors.New("an item identifier is required")
			}
		}
	}
	cmd.args = append(cmd.args, pos...)
	return cmd, nil
}

func (b *broker) openOp(ctx context.Context, caller audit.Caller, req rpc.Req) rpc.Resp {
	b.mu.Lock()
	locked := true
	defer func() {
		if locked {
			b.mu.Unlock()
		}
	}()
	if ctx.Err() != nil {
		return failure("unavailable", "connection closed")
	}
	var cmd openCommand
	var token opcli.TokenKey
	var err error
	var vaultID string
	var idRef manifest.Ref
	v := vaults{b.names}
	switch req.Op {
	case "whoami":
		if len(req.Args) != 0 {
			return failure("unsupported", "whoami takes no arguments")
		}
		for _, a := range b.cfg.Accounts {
			if req.Account != "" && a.Name != req.Account {
				continue
			}
			for _, set := range []string{"project", "shared"} {
				if a.Sets[set] == "" || !b.grants.OpenFor(set) {
					continue
				}
				if token.Account != "" && token.Account != a.Name {
					return failure("ambiguous", "select an account")
				}
				if token.Account == "" {
					token = opcli.TokenKey{Account: a.Name, Set: set}
				}
			}
		}
		cmd.args = []string{"whoami"}
	case "ref-id":
		if len(req.Args) != 1 {
			return failure("unsupported", "ref-id needs one reference")
		}
		ref, parseErr := manifest.ParseRef(req.Args[0])
		if parseErr != nil {
			return failure("unsupported", "invalid 1Password reference")
		}
		cmd.vault = ref.Vault
		idRef = ref
	default:
		cmd, err = parseOpen(req)
		if err != nil {
			return failure("unsupported", err.Error())
		}
	}
	if cmd.vault != "" {
		var ok bool
		vaultID = cmd.vault
		token, ok = v.ByID(vaultID)
		if !ok {
			vaultID, token, err = v.ByName(cmd.vault, req.Account)
			if errors.Is(err, opcli.ErrAmbiguous) {
				return failure("ambiguous", "select a vault ID")
			}
			if err != nil {
				return failure("not_found", "vault not found")
			}
		}
		routes := b.writeRoutes[vaultID]
		if token.Set == "sensitive" || b.names.SensitiveVaults[vaultID] {
			return failure("locked", "sensitive vault")
		}
		if cmd.write {
			token = opcli.TokenKey{}
			for _, route := range routes[cmd.set] {
				if req.Account != "" && route.Account != req.Account {
					continue
				}
				if token.Account != "" {
					return failure("ambiguous", "select a write account")
				}
				token = opcli.TokenKey{Account: route.Account, Set: route.Set}
			}
			if token.Account == "" {
				return failure("not_found", "vault is outside the selected set")
			}
		} else if req.Account != "" && token.Account != req.Account {
			return failure("not_found", "vault not found")
		}
		cmd.args = append(cmd.args, "--vault="+vaultID)
	}
	if (token.Set != "shared" && token.Set != "project") || !b.grants.OpenFor(token.Set) {
		return failure("locked", "open access is locked")
	}
	secret, err := b.seal.Get(tokenName(b.cfg, token))
	if err != nil {
		return failure("locked", "service account token unavailable")
	}
	defer clear(secret)
	event := audit.Event{Type: "served", Result: "served", Tier: "open", Ref: vaultID, Account: token.Account, Caller: &caller, Detail: req.Op}
	// A storage mutation starts only after its authorization has been logged.
	if cmd.write {
		authorized := event
		authorized.Type, authorized.Result = "write-authorized", "ok"
		if b.writeAudit(authorized) != nil {
			return internal()
		}
	}
	cfg := b.cfg
	runner := b.runner(cfg)
	expiry := b.grants.Snapshot().Open
	if !time.Now().Before(expiry) {
		return failure("expired", "open access expired")
	}
	b.mu.Unlock()
	locked = false
	var out []byte
	if req.Op == "ref-id" {
		var ref string
		idRef.Vault = vaultID
		ref, err = runner.ToIDRef(ctx, secret, idRef.String())
		out = []byte(ref + "\n")
	} else {
		out, err = runner.Run(ctx, secret, cmd.args, req.Stdin)
	}
	if err != nil {
		return failure("not_found", "1Password command failed")
	}
	if ctx.Err() != nil {
		return failure("unavailable", "connection closed")
	}
	b.mu.Lock()
	locked = true
	if b.cfg != cfg || !time.Now().Before(expiry) || !b.grants.OpenFor(token.Set) {
		return failure("expired", "open access expired")
	}
	if b.writeAudit(event) != nil {
		return internal()
	}
	b.markUse("open")
	return rpc.Resp{OK: true, Out: out}
}
