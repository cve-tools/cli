package scan

import "testing"

func TestIsInteresting(t *testing.T) {
	match := []string{
		"nginx", "nginx-core", "openssl", "libssl3", "openssh-server",
		"python3", "python3.11", "docker-ce", "containerd.io", "bind9-libs",
		"postgresql-16", "openjdk-17-jre", "log4j-core",
	}
	for _, n := range match {
		if !isInteresting(n) {
			t.Errorf("isInteresting(%q) = false, want true", n)
		}
	}

	// The tricky false positives token matching must reject.
	skip := []string{
		"autossh",                    // would-be "ssh" — not a token
		"gir1.2-javascriptcoregtk-4.1", // would-be "java" — token is javascriptcoregtk
		"x86-64-linux-gnu",           // "linux" removed from the list entirely
		"cpp-13-x86-64-linux-gnu",
		"fonts-dejavu",               // "java"-ish noise
		"libreoffice-core",
		"", // empty
	}
	for _, n := range skip {
		if isInteresting(n) {
			t.Errorf("isInteresting(%q) = true, want false", n)
		}
	}
}

func TestOnlyDigits(t *testing.T) {
	cases := map[string]bool{"": false, "3": true, "11": true, "3a": false, "scriptcoregtk": false, "1.2": false}
	for in, want := range cases {
		if got := onlyDigits(in); got != want {
			t.Errorf("onlyDigits(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestParseTabbed(t *testing.T) {
	out := "nginx\t1.24.0\n" +
		"fonts-dejavu\t1.0\n" + // filtered out unless all
		"openssl\t3.0.11\n" +
		"nginx\t1.24.0\n" + // duplicate → deduped
		"\n" + // blank line ignored
		"curl\t8.5.0\n"

	// Curated (all=false): only interesting, deduped.
	entries := parseTabbed(out, "deb", false)
	if len(entries) != 3 {
		t.Fatalf("curated: got %d entries, want 3 (%+v)", len(entries), entries)
	}
	got := map[string]string{}
	for _, e := range entries {
		got[e.Vendor] = e.Version
		if e.Source != "os-scan" || e.Ecosystem != "deb" {
			t.Errorf("entry %+v: wrong source/ecosystem", e)
		}
	}
	if got["nginx"] != "1.24.0" || got["openssl"] != "3.0.11" || got["curl"] != "8.5.0" {
		t.Errorf("unexpected curated entries: %+v", got)
	}
	if _, ok := got["fonts-dejavu"]; ok {
		t.Error("fonts-dejavu should have been filtered out")
	}

	// all=true keeps everything (still deduped).
	allEntries := parseTabbed(out, "deb", true)
	if len(allEntries) != 4 {
		t.Fatalf("all: got %d entries, want 4", len(allEntries))
	}
}

func TestSplitApk(t *testing.T) {
	cases := []struct{ in, name, ver string }{
		{"busybox-1.36.1-r5", "busybox", "1.36.1-r5"},
		{"openssl-3.1.4-r5", "openssl", "3.1.4-r5"},
		{"ca-certificates-bundle-20240226-r0", "ca-certificates-bundle", "20240226-r0"},
		{"noversion", "noversion", ""},
	}
	for _, c := range cases {
		name, ver := splitApk(c.in)
		if name != c.name || ver != c.ver {
			t.Errorf("splitApk(%q) = (%q,%q), want (%q,%q)", c.in, name, ver, c.name, c.ver)
		}
	}
}

func TestParseTabbedWindowsStyle(t *testing.T) {
	// Windows DisplayName<TAB>DisplayVersion lines with human names + a missing version.
	out := "OpenSSH Server\t8.1\nGoogle Chrome\t120.0\nNoVersionApp\t\n"
	entries := parseTabbed(out, "windows", true)
	if len(entries) != 3 {
		t.Fatalf("got %d, want 3", len(entries))
	}
	if entries[0].Vendor != "openssh server" || entries[0].Version != "8.1" {
		t.Errorf("unexpected first windows entry: %+v", entries[0])
	}
	if entries[2].Version != "" {
		t.Errorf("missing version should be empty, got %q", entries[2].Version)
	}
}
