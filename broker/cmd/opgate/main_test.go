package main

import "testing"

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{nil, 64},
		{[]string{"bogus"}, 64},
		{[]string{"serve"}, 70},
		{[]string{"read"}, 70},
	}
	for _, c := range cases {
		if got := run(c.args); got != c.want {
			t.Errorf("run(%v) = %d, want %d", c.args, got, c.want)
		}
	}
}
