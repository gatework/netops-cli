package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveCommandChannelsAndWireVersion(t *testing.T) {
	t.Parallel()
	const placeholder = "RECEIVER"
	for _, tc := range []struct {
		name string
		args []string
		in   string
		code int
		want string
	}{
		{"help", []string{"--help"}, "", 0, "--recover"},
		{"machine help", []string{"--help", "--json"}, "", 0, "https://github.com/gatework"},
		{"machine help only", []string{"--json", "--root", placeholder}, "", 2, ""},
		{"default help", nil, "", 0, "--root"},
		{"release and protocol", []string{"--version"}, "", 0, "(archive protocol 3)\n"},
		{"extra operand", []string{"--root", placeholder, "unexpected"}, "", 2, ""},
		{"missing root", []string{"--recover", "a.cfg"}, "", 2, ""},
		{"wrong version", []string{"--root", placeholder}, "{\"version\":2,\"op\":\"probe\"}\n", 1, ""},
		{"probe", []string{"--root", placeholder}, "{\"version\":3,\"op\":\"probe\"}\n", 0, "{\"version\":3,\"op\":\"ready\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "receiver")
			for i, arg := range tc.args {
				if arg == placeholder {
					tc.args[i] = dir
				}
			}
			var out, diag bytes.Buffer
			code := run(t.Context(), tc.args, io.NopCloser(strings.NewReader(tc.in)), &out, &diag)
			if code != tc.code || !strings.Contains(out.String(), tc.want) || (code == 0) != (diag.Len() == 0) || (code != 0 && out.Len() != 0) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &out, &diag)
			}
			if tc.name != "probe" {
				if _, err := os.Stat(dir); !os.IsNotExist(err) {
					t.Fatal("unexpected worker state", err)
				}
			} else if out.String() != tc.want {
				t.Fatalf("unexpected protocol bytes: %q", out.String())
			}
		})
	}
}
