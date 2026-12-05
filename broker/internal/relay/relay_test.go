package relay

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
		has  bool
	}{
		{"no manifest", nil, false},
		{"manifest", []byte("0123456789"), true},
		{"empty manifest", []byte{}, true},
	} {
		var buf bytes.Buffer
		if err := WriteHeader(&buf, tc.body, tc.has); err != nil {
			t.Fatalf("%s: write: %v", tc.name, err)
		}
		buf.WriteString("request\n")
		r := bufio.NewReader(&buf)
		got, has, err := ReadHeader(r)
		if err != nil || has != tc.has || !bytes.Equal(got, tc.body) {
			t.Errorf("%s: got %q, %v, %v", tc.name, got, has, err)
		}
		// The reader stops exactly at the request line.
		if rest, _ := r.ReadString('\n'); rest != "request\n" {
			t.Errorf("%s: rest = %q", tc.name, rest)
		}
	}
}

func TestHeaderLimits(t *testing.T) {
	long := make([]byte, 4)
	binary.BigEndian.PutUint32(long, MaxManifest+1)
	for name, in := range map[string][]byte{
		"bad version":    {0x02, 'N'},
		"zero version":   {0x00, 'N'},
		"unknown marker": {Version, 'X'},
		"over the limit": append([]byte{Version, 'M'}, long...),
		"short body":     {Version, 'M', 0, 0, 0, 10, 'a', 'b'},
		"short length":   {Version, 'M', 0, 0},
		"empty":          {},
		"version only":   {Version},
	} {
		if _, _, err := ReadHeader(bufio.NewReader(bytes.NewReader(in))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The limit itself is allowed.
	var buf bytes.Buffer
	if err := WriteHeader(&buf, make([]byte, MaxManifest), true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadHeader(bufio.NewReader(&buf)); err != nil {
		t.Errorf("manifest at the limit refused: %v", err)
	}
	if err := WriteHeader(&bytes.Buffer{}, make([]byte, MaxManifest+1), true); err == nil {
		t.Error("WriteHeader accepted an oversize manifest")
	}
}
