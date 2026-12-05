package main

import (
	"slices"
	"testing"
)

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{nil, 64},
		{[]string{"bogus"}, 64},
		{[]string{"read"}, 64},
	}
	for _, c := range cases {
		if got := run(c.args); got != c.want {
			t.Errorf("run(%v) = %d, want %d", c.args, got, c.want)
		}
	}
}

func TestGitSignLinkName(t *testing.T) {
	if got := argsFor("/home/user/.local/bin/opgate-git-sign", []string{"-Y", "sign"}); !slices.Equal(got, []string{"git-sign", "-Y", "sign"}) {
		t.Errorf("link name: %v", got)
	}
	if got := argsFor("/usr/local/bin/opgate", []string{"status"}); !slices.Equal(got, []string{"status"}) {
		t.Errorf("plain name: %v", got)
	}
}
