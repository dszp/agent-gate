package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// cfStoredWriter writes stored-mode Cloudflare token items with one vault's
// project service account. The token value travels only in the item
// template on op's stdin, never on its argv; the service-account token only
// in op's environment, as for every other op call. The writer borrows the
// service-account token: cfmint.Manager.Stored owns and zeroes it.
type cfStoredWriter struct {
	run   opcli.Runner
	token []byte
}

// opTemplateField and opTemplate are the parts of op's item JSON template a
// stored item uses.
type opTemplateField struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
	Label   string `json:"label"`
	Value   string `json:"value"`
}

type opTemplate struct {
	Title    string            `json:"title"`
	Category string            `json:"category"`
	Tags     []string          `json:"tags"`
	Fields   []opTemplateField `json:"fields"`
}

// storedTemplate is the API Credential item for a stored token. The caller
// clears it.
func storedTemplate(item cfmint.StoredItem) ([]byte, error) {
	tags := item.Tags
	if tags == nil {
		tags = []string{}
	}
	return json.Marshal(opTemplate{Title: item.Title, Category: "API_CREDENTIAL", Tags: tags, Fields: []opTemplateField{
		{ID: "credential", Type: "CONCEALED", Label: "credential", Value: item.Credential},
		{ID: "notesPlain", Type: "STRING", Purpose: "NOTES", Label: "notesPlain", Value: item.Notes},
	}})
}

func checkStoredIDs(ids ...string) error {
	for _, id := range ids {
		if !manifest.IsID(id) {
			return errors.New("not a 1Password ID")
		}
	}
	return nil
}

func (w cfStoredWriter) Create(ctx context.Context, vaultID string, item cfmint.StoredItem) (string, error) {
	if err := checkStoredIDs(vaultID); err != nil {
		return "", &cfmint.WriteFailure{Class: "not a 1Password ID"}
	}
	tmpl, err := storedTemplate(item)
	if err != nil {
		return "", err
	}
	defer clear(tmpl)
	// op reads the template from stdin when "-" is its first assignment.
	out, err := w.run.Run(ctx, w.token, []string{"item", "create", "--vault=" + vaultID, "--format=json", "-"}, tmpl)
	// op echoes the created item, value included: only its ID is read.
	defer clear(out)
	if err != nil {
		return "", opClass(err)
	}
	var got struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(out, &got) != nil || checkStoredIDs(got.ID) != nil {
		return "", &cfmint.WriteFailure{Class: "op named no item ID"}
	}
	return got.ID, nil
}

func (w cfStoredWriter) Update(ctx context.Context, vaultID, itemID string, item cfmint.StoredItem) error {
	if err := checkStoredIDs(vaultID, itemID); err != nil {
		return &cfmint.WriteFailure{Class: "not a 1Password ID"}
	}
	tmpl, err := storedTemplate(item)
	if err != nil {
		return err
	}
	defer clear(tmpl)
	// op item edit takes a piped template without a "-".
	out, err := w.run.Run(ctx, w.token, []string{"item", "edit", itemID, "--vault=" + vaultID, "--format=json"}, tmpl)
	clear(out)
	return opClass(err)
}

func (w cfStoredWriter) Delete(ctx context.Context, vaultID, itemID string) error {
	if err := checkStoredIDs(vaultID, itemID); err != nil {
		return &cfmint.WriteFailure{Class: "not a 1Password ID"}
	}
	_, err := w.run.Run(ctx, w.token, []string{"item", "delete", itemID, "--vault=" + vaultID}, nil)
	return opClass(err)
}

// opClass reduces an op failure to what cfmint may record and log: a
// missing item, a timeout, or op's exit status. op's stderr never leaves
// here (ruling: the line is cut before it is scrubbed, so a scrub could
// miss a truncated copy of a value).
func opClass(err error) error {
	var xe *opcli.ExitError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, opcli.ErrNotFound):
		return cfmint.ErrItemNotFound
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		// op was killed and may have written before it was.
		return &cfmint.WriteFailure{Class: "op timed out", Unclear: true}
	case errors.As(err, &xe):
		return &cfmint.WriteFailure{Class: fmt.Sprintf("op exit %d", xe.Code)}
	}
	return &cfmint.WriteFailure{Class: "op did not run"}
}

// cfStoredVault is cfmint's Deps.Vault: a writer bound to a service-account
// token, with the op runner the current config names. It takes b.mu only to
// read the config, so Stored must never run under b.mu.
func (b *broker) cfStoredVault(saToken []byte) cfmint.StoredWriter {
	b.mu.Lock()
	run := b.runner(b.cfg)
	b.mu.Unlock()
	return cfStoredWriter{run: run, token: saToken}
}

// errNotProjectVault refuses a stored-mode vault outside the project set.
var errNotProjectVault = errors.New("stored mode needs a project vault: one that a single account's project token reaches and no shared or sensitive token does")

// projectVault returns the write route of a vault that may hold stored
// tokens: store.ProjectRoute's rule, with the account's project token
// configured and its sensitive vaults known. Needs b.mu.
func (b *broker) projectVault(vaultID string) (opcli.TokenKey, error) {
	r, ok := store.ProjectRoute(b.writeRoutes, b.names.SensitiveVaults, vaultID)
	if !ok || b.sensitiveUnknown(r.Account) {
		return opcli.TokenKey{}, errNotProjectVault
	}
	key := opcli.TokenKey{Account: r.Account, Set: r.Set}
	if tokenName(b.cfg, key) == "" {
		return opcli.TokenKey{}, errNotProjectVault
	}
	return key, nil
}

// projectToken reads the project service-account token of vaultID, a vault
// that may hold stored items: errNotProjectVault when it no longer may, and
// seal.ErrLocked while the seal is closed. The caller zeroes it. Needs b.mu.
func (b *broker) projectToken(vaultID string) ([]byte, error) {
	key, err := b.projectVault(vaultID)
	if err != nil {
		return nil, err
	}
	return b.seal.Get(tokenName(b.cfg, key))
}
