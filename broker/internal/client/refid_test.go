package client

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// idHandler answers ref-id by mapping each argument through ids.
type idHandler struct {
	mu   sync.Mutex
	ids  map[string]string
	args [][]string
}

func (h *idHandler) Handle(_ context.Context, _ audit.Caller, req rpc.Req, _ *os.File) (rpc.Resp, func(bool)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.args = append(h.args, req.Args)
	var out strings.Builder
	for _, a := range req.Args {
		id, ok := h.ids[a]
		if !ok {
			return rpc.Resp{Word: "not_found", Detail: "vault not found"}, nil
		}
		out.WriteString(id + "\n")
	}
	return rpc.Resp{OK: true, Out: []byte(out.String())}, nil
}

func TestRefIDRewriteReplacesNameRefsInPlace(t *testing.T) {
	v, i, i2 := strings.Repeat("v", 26), strings.Repeat("i", 26), strings.Repeat("j", 26)
	h := &idHandler{ids: map[string]string{
		"op://Example vault/Example item/password": "op://" + v + "/" + i + "/password",
		"op://Example vault/Other item/client-id":  "op://" + v + "/" + i2 + "/client-id",
	}}
	sock := serve(t, h)
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	already := "op://" + v + "/" + i + "/username"
	in := "A=op://Example vault/Other item/client-id\n" +
		"B=\"op://Example vault/Example item/password\"\n" +
		"C='op://Example vault/Example item/password'\n" +
		"D=" + already + "\n" +
		"E={{ op://Example vault/Other item/client-id }}\n"
	if err := os.WriteFile(path, []byte(in), 0o640); err != nil {
		t.Fatal(err)
	}
	r := do(t, sock, dir, nil, "", "ref-id", "--rewrite", ".env")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	got, _ := os.ReadFile(path)
	want := "A=op://" + v + "/" + i2 + "/client-id\n" +
		"B=\"op://" + v + "/" + i + "/password\"\n" +
		"C='op://" + v + "/" + i + "/password'\n" +
		"D=" + already + "\n" +
		"E={{ op://" + v + "/" + i2 + "/client-id }}\n"
	if string(got) != want {
		t.Fatalf("rewritten file:\n%s\nwant:\n%s", got, want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed to %v", fi.Mode().Perm())
	}
	if len(h.args) != 1 || len(h.args[0]) != 2 {
		t.Fatalf("server saw %v; want one request with the two distinct name refs", h.args)
	}
	if !strings.Contains(r.err, "rewrote 4 references (2 distinct)") {
		t.Fatalf("stderr %q", r.err)
	}
}

func TestRefIDRewriteLeavesFileOnFailure(t *testing.T) {
	sock := serve(t, &idHandler{ids: map[string]string{}})
	dir := t.TempDir()
	path := filepath.Join(dir, "x.env")
	in := "A=op://Example vault/Missing/password\n"
	os.WriteFile(path, []byte(in), 0o600)
	r := do(t, sock, dir, nil, "", "ref-id", "--rewrite", path)
	if r.code == 0 {
		t.Fatal("rewrite succeeded with an unresolvable ref")
	}
	if got, _ := os.ReadFile(path); string(got) != in {
		t.Fatalf("file changed: %q", got)
	}
}

func TestRefIDAcceptsSeveralRefs(t *testing.T) {
	h := &idHandler{ids: map[string]string{"op://A/b/c": "op://x/y/c", "op://A/d/c": "op://x/z/c"}}
	r := do(t, serve(t, h), t.TempDir(), nil, "", "ref-id", "op://A/b/c", "op://A/d/c")
	if r.code != 0 || r.stdout != "op://x/y/c\nop://x/z/c\n" {
		t.Fatalf("got %d %q %q", r.code, r.stdout, r.err)
	}
}

func TestRefIDKeepFieldKeepsTheFieldName(t *testing.T) {
	v, i, s := strings.Repeat("v", 26), strings.Repeat("i", 26), strings.Repeat("s", 26)
	h := &idHandler{ids: map[string]string{"op://Example vault/Example item/Prod/Client ID": "op://" + v + "/" + i + "/" + s + "/" + strings.Repeat("f", 26)}}
	sock := serve(t, h)
	r := do(t, sock, t.TempDir(), nil, "", "ref-id", "--keep-field", "op://Example vault/Example item/Prod/Client ID")
	if want := "op://" + v + "/" + i + "/" + s + "/Client ID\n"; r.code != 0 || r.stdout != want {
		t.Fatalf("got %d %q %q; want %q", r.code, r.stdout, r.err, want)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	os.WriteFile(path, []byte("A=\"op://Example vault/Example item/Prod/Client ID\"\n"), 0o600)
	if r := do(t, sock, dir, nil, "", "ref-id", "--keep-field", "--rewrite", ".env"); r.code != 0 {
		t.Fatalf("rewrite exit %d: %s", r.code, r.err)
	}
	if got, _ := os.ReadFile(path); string(got) != "A=\"op://"+v+"/"+i+"/"+s+"/Client ID\"\n" {
		t.Fatalf("rewritten: %q", got)
	}
}

// A field in a section with no generated ID, such as the 1Password app's
// default "add more" section, has an ID form without its section. A file
// holding that section by name, including the form earlier releases
// printed, is rewritten to the form opgate serves.
func TestRefIDRewriteDefaultSectionRefs(t *testing.T) {
	v, i, fid := strings.Repeat("v", 26), strings.Repeat("i", 26), strings.Repeat("f", 26)
	want := "op://" + v + "/" + i + "/" + fid
	old := "op://" + v + "/" + i + "/add more/" + fid
	h := &idHandler{ids: map[string]string{
		"op://Example vault/Example item/add more/Zone": want,
		old: want,
	}}
	sock := serve(t, h)
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	os.WriteFile(path, []byte("A=op://Example vault/Example item/add more/Zone\nB=\""+old+"\"\n"), 0o600)
	if r := do(t, sock, dir, nil, "", "ref-id", "--rewrite", ".env"); r.code != 0 {
		t.Fatalf("rewrite exit %d: %s", r.code, r.err)
	}
	if got, _ := os.ReadFile(path); string(got) != "A="+want+"\nB=\""+want+"\"\n" {
		t.Fatalf("rewritten: %q", got)
	}
	// A field already given by its ID converts with --keep-field.
	if r := do(t, sock, t.TempDir(), nil, "", "ref-id", "--keep-field", old); r.code != 0 || r.stdout != want+"\n" {
		t.Fatalf("--keep-field of an ID ref = %d %q %q", r.code, r.stdout, r.err)
	}
	r := do(t, sock, t.TempDir(), nil, "", "ref-id", "--keep-field", "op://Example vault/Example item/add more/Zone")
	if r.code == 0 || !strings.Contains(r.err, "cannot be kept") {
		t.Fatalf("--keep-field with a dropped section = %d %q %q", r.code, r.stdout, r.err)
	}
}

// A printed ref must fit 256 bytes after --keep-field: a long template
// field ID is refused in ID form and kept by its short name.
func TestRefIDCapsPrintedRefs(t *testing.T) {
	v, i := strings.Repeat("v", 26), strings.Repeat("i", 26)
	long := "op://" + v + "/" + i + "/" + strings.Repeat("é", 100)
	in := "op://Example vault/Example item/long"
	sock := serve(t, &idHandler{ids: map[string]string{in: long}})
	if r := do(t, sock, t.TempDir(), nil, "", "ref-id", in); r.code == 0 || !strings.Contains(r.err, "longer than 256 bytes") {
		t.Fatalf("plain = %d %q %q", r.code, r.stdout, r.err)
	}
	want := "op://" + v + "/" + i + "/long\n"
	if r := do(t, sock, t.TempDir(), nil, "", "ref-id", "--keep-field", in); r.code != 0 || r.stdout != want {
		t.Fatalf("--keep-field = %d %q %q", r.code, r.stdout, r.err)
	}
	// A kept name with a line break would print an unusable ref.
	nl := "op://Example vault/Example item/a\nb"
	sock2 := serve(t, &idHandler{ids: map[string]string{nl: "op://" + v + "/" + i + "/" + strings.Repeat("f", 26)}})
	if r := do(t, sock2, t.TempDir(), nil, "", "ref-id", "--keep-field", nl); r.code == 0 || !strings.Contains(r.err, "line break") {
		t.Fatalf("--keep-field with a newline = %d %q %q", r.code, r.stdout, r.err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	os.WriteFile(path, []byte("A="+in+"\n"), 0o600)
	if r := do(t, sock, dir, nil, "", "ref-id", "--rewrite", ".env"); r.code == 0 {
		t.Fatal("rewrite to an over-long ref succeeded")
	}
	if got, _ := os.ReadFile(path); string(got) != "A="+in+"\n" {
		t.Fatalf("file changed: %q", got)
	}
}
