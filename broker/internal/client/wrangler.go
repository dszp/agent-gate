package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"github.com/BurntSushi/toml"

	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/manifest"
)

const (
	cfDraftUsage    = "usage: opgate cf draft [--env <name>] [--minter <name>]"
	maxWranglerFile = 1 << 20
)

// wranglerFiles is the order wrangler itself prefers them in.
var wranglerFiles = []string{"wrangler.jsonc", "wrangler.json", "wrangler.toml"}

// bindingKinds are the arrays of {binding = "..."} tables a Worker can hold
// that a scope may want a permission group for.
var bindingKinds = []string{"kv_namespaces", "d1_databases", "r2_buckets"}

// cfDraft is "cf draft": it reads the project's wrangler config and prints a
// proposed cloudflare scope entry on stdout and notes on stderr. It never
// talks to the daemon and grants nothing.
func (s *session) cfDraft(args []string) error {
	fs := s.flagSet("cf draft", &opts{})
	env := fs.String("env", "", "")
	minter := fs.String("minter", "main", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if len(pos) != 0 || (set["env"] && *env == "") || *minter == "" {
		return fail("unsupported", "%s", cfDraftUsage)
	}
	dir := s.Cwd
	// A linked worktree can resolve to its main checkout, which is not above
	// cwd; the config to read is the one in the tree being worked in.
	if root, err := manifest.FindRoot(s.Cwd); err == nil && within(s.Cwd, root) {
		dir = root
	}
	w, err := readWrangler(dir)
	if err != nil {
		return err
	}
	scope, notes := cfscope.Draft(w, *env, *minter)
	for _, n := range notes {
		fmt.Fprintln(s.Stderr, "opgate: "+clean(n))
	}
	var out bytes.Buffer
	if err := json.Indent(&out, scope.Canonical(), "", "  "); err != nil {
		return fail("internal", "cannot format the draft: %v", err)
	}
	out.WriteByte('\n')
	_, err = s.Stdout.Write(out.Bytes())
	return err
}

// within reports whether dir is root or lies below it.
func within(dir, root string) bool {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, real)
	return err == nil && filepath.IsLocal(rel)
}

// readWrangler reads wrangler.jsonc, wrangler.json or wrangler.toml from dir,
// the first that exists.
func readWrangler(dir string) (cfscope.WranglerConfig, error) {
	for _, name := range wranglerFiles {
		path := filepath.Join(dir, name)
		f, err := os.Open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return cfscope.WranglerConfig{}, fail("unsupported", "cannot read %s: %v", name, err)
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxWranglerFile+1))
		f.Close()
		if err != nil {
			return cfscope.WranglerConfig{}, fail("unsupported", "cannot read %s: %v", name, err)
		}
		if len(raw) > maxWranglerFile {
			return cfscope.WranglerConfig{}, fail("bad_request", "%s is larger than 1 MiB", name)
		}
		var m map[string]any
		if filepath.Ext(name) == ".toml" {
			err = toml.Unmarshal(raw, &m)
		} else {
			var clean []byte
			if clean, err = stripJSONC(raw); err == nil {
				err = json.Unmarshal(clean, &m)
			}
		}
		if err != nil {
			return cfscope.WranglerConfig{}, fail("bad_request", "%s: %v", name, err)
		}
		return wranglerOf(m), nil
	}
	return cfscope.WranglerConfig{}, fail("not_found", "no wrangler.toml, wrangler.json or wrangler.jsonc")
}

// wranglerOf reads the fields a draft needs from a decoded config, tolerating
// any other shape: a field of the wrong type is as good as absent.
func wranglerOf(m map[string]any) cfscope.WranglerConfig {
	w := cfscope.WranglerConfig{}
	w.Name, _ = m["name"].(string)
	if r, ok := m["route"]; ok {
		addRoute(&w, r)
	}
	for _, r := range listOf(m["routes"]) {
		addRoute(&w, r)
	}
	for _, kind := range bindingKinds {
		w.Bindings = append(w.Bindings, bindingsOf(kind, m[kind])...)
	}
	if q, ok := m["queues"].(map[string]any); ok {
		w.Bindings = append(w.Bindings, bindingsOf("queues", q["producers"])...)
	}
	sort.Strings(w.Bindings)
	for _, e := range listOf(m["d1_databases"]) {
		if em, ok := e.(map[string]any); ok {
			if b, _ := em["binding"].(string); b != "" {
				if id, _ := em["database_id"].(string); id == "" {
					if w.D1NoID == nil {
						w.D1NoID = map[string]bool{}
					}
					w.D1NoID["d1_databases "+b] = true
				}
			}
		}
	}
	if envs, ok := m["env"].(map[string]any); ok {
		w.Envs = map[string]cfscope.WranglerConfig{}
		for name, e := range envs {
			if em, ok := e.(map[string]any); ok {
				ec := wranglerOf(em)
				ec.Envs = nil
				w.Envs[name] = ec
			}
		}
	}
	return w
}

// addRoute files a route (a pattern string, or a table with pattern and
// zone_name) under ZoneNames when it names its zone, else under Routes.
func addRoute(w *cfscope.WranglerConfig, r any) {
	switch r := r.(type) {
	case string:
		w.Routes = append(w.Routes, r)
	case map[string]any:
		if z, _ := r["zone_name"].(string); z != "" {
			w.ZoneNames = append(w.ZoneNames, z)
		} else if p, _ := r["pattern"].(string); p != "" {
			w.Routes = append(w.Routes, p)
		}
	}
}

// listOf is v as a list. JSON decodes arrays to []any; TOML decodes an array
// of tables to []map[string]any.
func listOf(v any) []any {
	switch v := v.(type) {
	case []any:
		return v
	case []map[string]any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = e
		}
		return out
	}
	return nil
}

func bindingsOf(kind string, v any) []string {
	var out []string
	for _, e := range listOf(v) {
		if m, ok := e.(map[string]any); ok {
			if b, _ := m["binding"].(string); b != "" {
				out = append(out, kind+" "+b)
			}
		}
	}
	return out
}

// stripJSONC turns JSON with comments into JSON: it removes // and /* */
// comments and trailing commas, leaving string contents alone.
func stripJSONC(in []byte) ([]byte, error) {
	in = bytes.TrimPrefix(in, []byte("\xef\xbb\xbf"))
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '"':
			j := i + 1
			for j < len(in) && in[j] != '"' {
				if in[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(in) {
				return nil, errors.New("unterminated string")
			}
			out = append(out, in[i:j+1]...)
			i = j
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			end := bytes.Index(in[i+2:], []byte("*/"))
			if end < 0 {
				return nil, errors.New("unterminated /* comment")
			}
			i += end + 3
			out = append(out, ' ')
		default:
			out = append(out, c)
		}
	}
	// Comments are gone, so a comma followed by only whitespace and a closer
	// is trailing. Strings are skipped as above.
	res := make([]byte, 0, len(out))
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch c {
		case '"':
			j := i + 1
			for j < len(out) && out[j] != '"' {
				if out[j] == '\\' {
					j++
				}
				j++
			}
			res = append(res, out[i:min(j+1, len(out))]...)
			i = j
		case ',':
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				continue
			}
			res = append(res, c)
		default:
			res = append(res, c)
		}
	}
	return res, nil
}
