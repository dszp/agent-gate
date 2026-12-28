// Package manifest parses 1Password secret references and the per-project
// manifest (<root>/.agents/vault.json) that lists the refs a project may use.
package manifest

import (
	"fmt"
	"regexp"
	"strings"
)

// Error carries a stable machine word that the client maps to an exit code,
// plus human-readable detail.
type Error struct {
	Word   string // "no_manifest" or "unsupported"
	Detail string
}

func (e *Error) Error() string { return e.Word + ": " + e.Detail }

func unsupported(format string, a ...any) *Error {
	return &Error{Word: "unsupported", Detail: fmt.Sprintf(format, a...)}
}

// Ref is a parsed op:// reference. Segments are stored verbatim (no
// percent-decoding). Field is empty for an item-level ref.
type Ref struct {
	Vault, Item, Section, Field string
}

// ParseRef accepts op://vault/item, op://vault/item/field and
// op://vault/item/section/field. Any query string is unsupported.
func ParseRef(s string) (Ref, error) {
	rest, ok := strings.CutPrefix(s, "op://")
	if !ok {
		return Ref{}, unsupported("reference %q must start with op://", s)
	}
	if strings.Contains(rest, "?") {
		return Ref{}, unsupported("reference %q: query strings (including attribute=otp) are not supported", s)
	}
	parts := strings.Split(rest, "/")
	for _, p := range parts {
		if p == "" {
			return Ref{}, unsupported("reference %q has an empty segment", s)
		}
	}
	switch len(parts) {
	case 2:
		return Ref{Vault: parts[0], Item: parts[1]}, nil
	case 3:
		return Ref{Vault: parts[0], Item: parts[1], Field: parts[2]}, nil
	case 4:
		return Ref{Vault: parts[0], Item: parts[1], Section: parts[2], Field: parts[3]}, nil
	}
	return Ref{}, unsupported("reference %q must have 2 to 4 segments after op://", s)
}

// MaxRefBytes is the longest ref the broker accepts from a client.
const MaxRefBytes = 256

var idRe = regexp.MustCompile(`^[a-z0-9]{26}$`)

// builtinFields are the fixed field IDs of 1Password's built-in fields. The
// SSH Key category labels its fields "private key" and "public key"; those
// labels are names, not IDs, and stay subject to name resolution.
var builtinFields = map[string]bool{
	"password": true, "credential": true, "username": true,
	"notesPlain": true, "private_key": true, "public_key": true,
}

// IsID reports whether a segment has the shape of a 1Password ID.
func IsID(segment string) bool { return idRe.MatchString(segment) }

// IsFieldID also recognizes the fixed IDs of built-in fields.
func IsFieldID(segment string) bool { return IsID(segment) || builtinFields[segment] }

// IsIDOnly reports whether the ref names its vault, item and (if present)
// section by 1Password ID, so a rename cannot redirect it. A field may be an
// ID or a built-in field name.
func (r Ref) IsIDOnly() bool {
	if !idRe.MatchString(r.Vault) || !idRe.MatchString(r.Item) {
		return false
	}
	if r.Section != "" && !idRe.MatchString(r.Section) {
		return false
	}
	if r.Field == "" {
		return r.Section == ""
	}
	return IsFieldID(r.Field)
}

// fieldSegment is a field ID as 1Password reports it. Generated IDs are 26
// characters, but an item created from a JSON template keeps the IDs the
// template chose (client-id, token-id), so any segment that round-trips
// through ParseRef and prints safely is accepted.
var fieldSegment = regexp.MustCompile(`^[^/?\x00-\x20\x7f]{1,128}$`)

// HasIDPath reports whether the ref names its vault, item and (if present)
// section by 1Password ID; the field may be a name. This is what projects
// and sensitive vaults require: vault and item names stay out of committed
// files, and a field name can only pick a field within the one item the IDs
// fix. A field name is resolved to its ID before anything is approved.
func (r Ref) HasIDPath() bool {
	if !idRe.MatchString(r.Vault) || !idRe.MatchString(r.Item) {
		return false
	}
	return r.Section == "" || idRe.MatchString(r.Section)
}

// OnlySectionIsName reports whether r names its vault and item by ID and
// its section by something that is not a generated ID.
func (r Ref) OnlySectionIsName() bool {
	return idRe.MatchString(r.Vault) && idRe.MatchString(r.Item) && r.Section != "" && !idRe.MatchString(r.Section)
}

// NameRefDetail is the detail of a name_ref refusal for r. A ref whose only
// name is its section gets the form that works: a section with no generated
// ID, such as the 1Password app's default "add more" section, is left out.
func (r Ref) NameRefDetail() string {
	if r.OnlySectionIsName() {
		return "use IDs, not names; name a field in a section with no ID (such as \"add more\") as op://<vault id>/<item id>/<field id>, or run opgate ref-id"
	}
	return "use IDs, not names"
}

// IsCanonical reports whether r has the shape of an identity the broker
// verified against 1Password: vault, item and any section by generated ID,
// and the field by the ID 1Password returned, whatever its shape. Consumers
// of a canonical ref must match its field by ID only, never by label.
// Requested refs keep IsIDOnly, which treats such a field as a name.
func (r Ref) IsCanonical() bool {
	if !idRe.MatchString(r.Vault) || !idRe.MatchString(r.Item) {
		return false
	}
	if r.Section != "" && !idRe.MatchString(r.Section) {
		return false
	}
	if r.Field == "" {
		return r.Section == ""
	}
	return fieldSegment.MatchString(r.Field) && !strings.HasPrefix(r.Field, "-")
}

// Covers reports whether a grant for r authorises o. An item-level ref covers
// every ref in the same vault and item; a field-level ref covers only itself.
func (r Ref) Covers(o Ref) bool {
	if r.Field == "" && r.Section == "" {
		return r.Vault == o.Vault && r.Item == o.Item
	}
	return r == o
}

// String returns the canonical op:// text for r. It is the key approvals are
// recorded under, so it must not vary for equal refs.
func (r Ref) String() string {
	parts := []string{r.Vault, r.Item}
	if r.Section != "" {
		parts = append(parts, r.Section)
	}
	if r.Field != "" {
		parts = append(parts, r.Field)
	}
	return "op://" + strings.Join(parts, "/")
}
