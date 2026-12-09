package daemon

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// Hold reasons the daemon gives the minter manager.
const (
	cfEnrolReason = "enrol"
	cfArmReason   = "arm-verify"
)

// cfVerifyTimeout bounds one enrolment or arm-time verification: two
// Cloudflare calls, each with its own client timeout.
const cfVerifyTimeout = 25 * time.Second

// initCF builds the Cloudflare minter manager. It runs once, from newBroker.
func (b *broker) initCF(items *config.Items) {
	b.cfAPI = cfapi.NewHTTP(cfapi.DefaultBaseURL, nil)
	b.cfCfg.Store(items.Cloudflare)
	b.cf = cfmint.New(cfmint.Deps{
		API:    cfClient{b},
		Store:  b.store,
		Sealed: b.seal.Get,
		Config: b.cfCfg.Load,
		Arm: func() cfmint.ArmState {
			until, epoch, all := b.grants.ArmState()
			return cfmint.ArmState{Until: until, Epoch: epoch, AllEpoch: all}
		},
		Log: b.log,
		Now: time.Now,
	})
}

// cfClient forwards each call to b.cfAPI, so replacing the field (a test
// hook) takes effect without rebuilding the manager.
type cfClient struct{ b *broker }

func (c cfClient) Verify(ctx context.Context, m cfapi.Minter) (cfapi.Verified, error) {
	return c.b.cfAPI.Verify(ctx, m)
}
func (c cfClient) PermissionGroups(ctx context.Context, m cfapi.Minter) ([]cfapi.PermissionGroup, error) {
	return c.b.cfAPI.PermissionGroups(ctx, m)
}
func (c cfClient) Create(ctx context.Context, m cfapi.Minter, s cfapi.TokenSpec) (cfapi.Token, error) {
	return c.b.cfAPI.Create(ctx, m, s)
}
func (c cfClient) Get(ctx context.Context, m cfapi.Minter, id string) (cfapi.Token, error) {
	return c.b.cfAPI.Get(ctx, m, id)
}
func (c cfClient) Update(ctx context.Context, m cfapi.Minter, id string, s cfapi.TokenSpec) error {
	return c.b.cfAPI.Update(ctx, m, id, s)
}
func (c cfClient) Delete(ctx context.Context, m cfapi.Minter, id string) error {
	return c.b.cfAPI.Delete(ctx, m, id)
}
func (c cfClient) List(ctx context.Context, m cfapi.Minter) ([]cfapi.Token, error) {
	return c.b.cfAPI.List(ctx, m)
}
func (c cfClient) ZoneID(ctx context.Context, m cfapi.Minter, accountID, zone string) (string, error) {
	return c.b.cfAPI.ZoneID(ctx, m, accountID, zone)
}

// enrollCFMinter seals the minting token read from the request's input and
// verifies it. A refusal before anything is written (an unknown minter, a bad
// token, a missing or wrong approval) comes back as the second result. The
// token is only ever passed to seal.Put and read back through the manager.
// Caller holds b.mu.
func (b *broker) enrollCFMinter(req AdminRequest, redeem func() AdminResponse) (string, *AdminResponse, error) {
	name := req.Args[0]
	refuse := func(r AdminResponse) (string, *AdminResponse, error) { return "", &r, nil }
	if cf := b.items.Cloudflare; cf == nil || !hasMinter(cf, name) {
		return refuse(adminError(64, "no Cloudflare minter is configured under that name"))
	}
	input := bytes.TrimSpace(req.Input)
	if len(input) == 0 || bytes.IndexAny(input, "\x00\r\n") >= 0 {
		return refuse(adminError(64, "invalid minting token"))
	}
	defer b.lockIdle()
	var refused enrollmentRefused
	if err := b.enrollmentKey(req); errors.As(err, &refused) {
		return refuse(refused.AdminResponse)
	} else if err != nil {
		return "", nil, err
	}
	if r := redeem(); r.Code != 0 {
		return refuse(r)
	}
	if err := b.seal.Put(cfmint.SealName(name), input); err != nil {
		return "", nil, err
	}
	// The token is saved whatever verification says, so a failure is
	// reported as the minter's status, never as a failed enrolment. Reload
	// replaces any copy a hold kept from an earlier token. The network call
	// is not made here: b.mu is held. verify runs once the caller releases it.
	if err := b.cf.Reload(name, cfEnrolReason); err != nil {
		return "minter saved\nstatus: not verified (" + cfErrText(err) + ")\n", nil, nil
	}
	*req.after = func() string {
		defer b.cf.Release(name, cfEnrolReason)
		ctx, cancel := context.WithTimeout(b.ctx, cfVerifyTimeout)
		defer cancel()
		st, err := b.cf.Verify(ctx, name)
		if err != nil {
			return "status: not verified (" + cfErrText(err) + ")\n"
		}
		return cfStatusLine(st)
	}
	return "minter saved\n", nil, nil
}

func hasMinter(cf *config.Cloudflare, name string) bool {
	_, ok := cf.Minters[name]
	return ok
}

// cfStatusLine is the owner-facing result of a verification.
func cfStatusLine(st store.CFMinterStatus) string {
	out := "status: " + st.Status + "\n"
	if st.LastError != "" && st.LastError != st.Status {
		out += st.LastError + "\n"
	}
	return out
}

func cfErrText(err error) string {
	var ce *cfmint.Error
	if errors.As(err, &ce) {
		return ce.Word + ": " + ce.Detail
	}
	return "verification did not run"
}

// cfVerifyAtArm re-verifies every configured, enrolled minter at a daily arm.
// The seal is open now, so each minter is read here, under b.mu; the network
// calls run in a goroutine that holds no lock. Verify drops the minter from
// memory when it finishes, unless something holds it.
func (b *broker) cfVerifyAtArm() {
	cf := b.items.Cloudflare
	if cf == nil {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(cf.Minters)) {
		if !b.seal.Has(cfmint.SealName(name)) {
			continue
		}
		if err := b.cf.Load(name, cfArmReason); err != nil {
			b.log(audit.Event{Type: "cf-minter-verify", Result: "failed", Detail: "minter " + name + " not verified at arm: " + cfErrText(err), CF: &audit.CF{Minter: name}})
			continue
		}
		go func() {
			defer b.cf.Release(name, cfArmReason)
			ctx, cancel := context.WithTimeout(b.ctx, cfVerifyTimeout)
			defer cancel()
			if _, err := b.cf.Verify(ctx, name); err != nil {
				b.log(audit.Event{Type: "cf-minter-verify", Result: "failed", Detail: "minter " + name + " not verified at arm: " + cfErrText(err), CF: &audit.CF{Minter: name}})
			}
		}()
	}
}
