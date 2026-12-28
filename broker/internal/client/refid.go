package client

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// refInFile finds op:// references in a file. Vault and item titles often
// contain spaces, so a quoted reference runs to its closing quote and an
// unquoted one to the end of the line, a quote, a backtick, angle brackets
// or a brace (so {{ op://... }} templates work); trailing blanks are
// trimmed. A match that is not a valid reference, such as one followed by a
// comment, fails the rewrite rather than being left behind silently.
var refInFile = regexp.MustCompile(`"(op://[^"\n]+)"|'(op://[^'\n]+)'|(op://[^"'` + "`" + `<>{}\n]+)`)

const rewriteMax = 1 << 20

// rewriteRefs replaces every name reference in path with the same reference
// by ID, so vault and item names stay out of a file that may be committed.
// References already by ID are left alone. The file keeps its mode.
func (s *session) rewriteRefs(req rpc.Req, o opts, path string, keepField bool) error {
	if !filepath.IsAbs(path) {
		path = filepath.Join(s.Cwd, path)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return fail("not_found", "cannot read %s: %v", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fail("unsupported", "%s is not a regular file", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fail("not_found", "cannot read %s: %v", path, err)
	}
	data, err := io.ReadAll(io.LimitReader(f, rewriteMax+1))
	f.Close()
	if err != nil {
		return fail("internal", "cannot read %s: %v", path, err)
	}
	if len(data) > rewriteMax {
		return fail("unsupported", "%s is larger than 1 MiB", path)
	}

	type hit struct {
		start, end int
		ref        string
	}
	var hits []hit
	var unique []string
	seen := map[string]bool{}
	for _, m := range refInFile.FindAllSubmatchIndex(data, -1) {
		for g := 1; g <= 3; g++ {
			if m[2*g] < 0 {
				continue
			}
			start, end := m[2*g], m[2*g+1]
			for end > start && (data[end-1] == ' ' || data[end-1] == '\t' || data[end-1] == '\r') {
				end--
			}
			ref := string(data[start:end])
			r, err := manifest.ParseRef(ref)
			if err != nil {
				return fail("unsupported", "%s: cannot parse %q as a 1Password reference; quote it or fix it by hand", path, ref)
			}
			if r.IsIDOnly() {
				break
			}
			hits = append(hits, hit{start, end, ref})
			if !seen[ref] {
				seen[ref] = true
				unique = append(unique, ref)
			}
			break
		}
	}
	if len(unique) == 0 {
		fmt.Fprintf(s.Stderr, "opgate: no name references in %s\n", path)
		return nil
	}
	ids := map[string]string{}
	const batch = 64
	for i := 0; i < len(unique); i += batch {
		part := unique[i:min(i+batch, len(unique))]
		r := req
		r.Args = part
		var out []byte
		if err := s.simple(r, o, false, func(resp rpc.Resp) error { out = resp.Out; return nil }); err != nil {
			return err
		}
		out, err := finalRefs(part, out, keepField)
		if err != nil {
			return err
		}
		lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if len(lines) != len(part) {
			return fail("internal", "ref-id returned %d references for %d", len(lines), len(part))
		}
		for k, ref := range part {
			if _, err := manifest.ParseRef(lines[k]); err != nil {
				return fail("internal", "ref-id returned an invalid reference")
			}
			ids[ref] = lines[k]
		}
	}
	var buf bytes.Buffer
	last := 0
	for _, h := range hits {
		buf.Write(data[last:h.start])
		buf.WriteString(ids[h.ref])
		last = h.end
	}
	buf.Write(data[last:])

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fail("internal", "cannot write %s: %v", path, err)
	}
	tmp := filepath.Join(filepath.Dir(path), ".opgate-"+hex.EncodeToString(rnd[:])+".tmp")
	w, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, fi.Mode().Perm())
	if err != nil {
		return fail("internal", "cannot write %s: %v", path, err)
	}
	_, err = w.Write(buf.Bytes())
	if err == nil {
		err = w.Chmod(fi.Mode().Perm())
	}
	if err == nil {
		err = w.Sync()
	}
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return fail("internal", "cannot write %s: %v", path, err)
	}
	fmt.Fprintf(s.Stderr, "opgate: rewrote %d references (%d distinct) in %s\n", len(hits), len(unique), path)
	return nil
}

// finalRefs is the output of ref-id for refs in: the broker's ID forms, with
// the original field names back when keep is set. Each must fit the bytes a
// request may carry, or it could not be used once printed; the check comes
// after --keep-field, which can shorten a long field ID to its name.
func finalRefs(in []string, out []byte, keep bool) ([]byte, error) {
	if keep {
		kept, err := keepFields(in, out)
		if err != nil {
			return nil, err
		}
		out = kept
	}
	for i, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		if len(line) > manifest.MaxRefBytes {
			return nil, fail("unsupported", "reference %d: its ID form is longer than %d bytes; give the field a shorter ID, or use --keep-field", i+1, manifest.MaxRefBytes)
		}
	}
	return out, nil
}

// keepFields puts each input ref's own field segment back on its ID form:
// vault, item and section stay IDs, and the field keeps the name the caller
// wrote (op://<vaultid>/<itemid>[/<sectionid>]/<field name>). The broker
// resolves the name to the field's ID before anything is approved.
func keepFields(in []string, out []byte) ([]byte, error) {
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != len(in) {
		return nil, fail("internal", "ref-id returned %d references for %d", len(lines), len(in))
	}
	var b strings.Builder
	for i, line := range lines {
		orig, err1 := manifest.ParseRef(in[i])
		id, err2 := manifest.ParseRef(line)
		if err1 != nil || err2 != nil {
			return nil, fail("internal", "ref-id returned an invalid reference")
		}
		// A section with no generated ID is left out of the ID form, so the
		// section a field name was looked up in cannot be kept with it. A
		// field already given by its ID needs no section.
		if orig.Section != "" && id.Section == "" && orig.Field != id.Field {
			return nil, fail("unsupported", "reference %d: its section has no 1Password ID, so the field name cannot be kept; run without --keep-field", i+1)
		}
		if orig.Field != "" {
			// A request refuses these, so a ref holding one could not be used.
			if strings.ContainsAny(orig.Field, "\x00\r\n") {
				return nil, fail("unsupported", "reference %d: the field name has a line break or NUL", i+1)
			}
			id.Field = orig.Field
		}
		b.WriteString(id.String() + "\n")
	}
	return []byte(b.String()), nil
}
