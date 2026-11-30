package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/daemon"
)

func admin(args []string, stdin io.Reader, stdout, stderr io.Writer, call func(daemon.AdminRequest) daemon.AdminResponse) int {
	if len(args) == 0 {
		return usageError(stderr, errors.New("usage: opgate admin <operation>"))
	}
	if args[0] == "validate-config" {
		flags, err := adminFlags(args[1:], "kind", "file")
		if err != nil {
			return usageError(stderr, err)
		}
		if err = config.ValidateFile(flags["kind"], flags["file"]); err != nil {
			fmt.Fprintln(stderr, "opgate:", err)
			return 70
		}
		return 0
	}
	req, err := adminRequest(args, stdin)
	if err != nil {
		return usageError(stderr, err)
	}
	defer clear(req.Input)
	resp := call(req)
	if resp.Code != 0 {
		if resp.Detail != "" {
			fmt.Fprintln(stderr, "opgate:", resp.Detail)
		}
		return resp.Code
	}
	if _, err = io.WriteString(stdout, resp.Out); err != nil {
		return 70
	}
	return 0
}

func adminRequest(args []string, stdin io.Reader) (daemon.AdminRequest, error) {
	op, args := args[0], args[1:]
	req := daemon.AdminRequest{Op: op}
	switch op {
	case "request":
		p, err := parseAdminPayload(args)
		req.Payload = p
		return req, err
	case "consume":
		if len(args) < 1 {
			return req, errors.New("consume needs a request ID")
		}
		flags, err := adminFlags(args[1:], "token-file")
		if err != nil {
			return req, err
		}
		tok, err := daemon.TokenFromFile(flags["token-file"])
		if err != nil {
			return req, err
		}
		req.Args = []string{args[0], tok}
		return req, nil
	default:
		count, ok := map[string]int{"status": 0, "cancel": 1, "enroll-code": 0, "enroll-token": 2, "enroll-pushover": 0, "ssh-import": 1, "ssh-new": 1}[op]
		if !ok || len(args) != count {
			return req, errors.New("invalid admin operation or arguments")
		}
		req.Args = args
		switch op {
		case "enroll-token", "enroll-pushover", "ssh-import":
			var err error
			req.Input, err = daemon.ReadInput(stdin, 64<<10)
			return req, err
		default:
			return req, nil
		}
	}
}

func adminFlags(args []string, names ...string) (map[string]string, error) {
	flags := make(map[string]string, len(names))
	for _, name := range names {
		flags[name] = ""
	}
	for i := 0; i < len(args); i += 2 {
		name, ok := strings.CutPrefix(args[i], "--")
		old, known := flags[name]
		if !ok || !known || old != "" || i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
			return nil, errors.New("invalid admin options")
		}
		flags[name] = args[i+1]
	}
	for _, name := range names {
		if flags[name] == "" {
			return nil, fmt.Errorf("missing --%s", name)
		}
	}
	return flags, nil
}

func parseAdminPayload(args []string) (approve.Payload, error) {
	if len(args) == 0 {
		return approve.Payload{}, errors.New("request needs an approval kind")
	}
	p := approve.Payload{Action: args[0]}
	args = args[1:]
	switch p.Action {
	case "install":
		f, err := adminFlags(args, "commit", "subject-file", "diffstat-file", "sha256")
		if err != nil {
			return p, err
		}
		subject, err := daemon.ReadAdminFile(f["subject-file"], 64<<10)
		if err != nil {
			return p, err
		}
		diffstat, err := daemon.ReadAdminFile(f["diffstat-file"], 128<<10)
		if err != nil {
			return p, err
		}
		p.Install = &approve.Install{Commit: f["commit"], Subject: subject, DiffStat: diffstat, SHA256: f["sha256"]}
	case "config":
		f, err := adminFlags(args, "file", "diff-file", "sha256")
		if err != nil {
			return p, err
		}
		diff, err := daemon.ReadAdminFile(f["diff-file"], 256<<10)
		if err != nil {
			return p, err
		}
		p.Config = &approve.ConfigChange{File: f["file"], Diff: diff, NewSHA256: f["sha256"]}
	case "admin":
		f, err := adminFlags(args, "op")
		if err != nil {
			return p, err
		}
		p.Admin = f["op"]
	default:
		return p, errors.New("unknown admin approval kind")
	}
	return p, p.Validate()
}
