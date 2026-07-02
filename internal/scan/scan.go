// Package scan reads the local machine's installed software into stack entries.
// The CLI is a sensor: it only builds the inventory — the server does the CVE
// matching. Linux: dpkg (Debian/Ubuntu), rpm (RHEL/SUSE), apk (Alpine).
// Windows: installed programs from the Uninstall registry via PowerShell.
package scan

import (
	"bufio"
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"github.com/wippy-projects/cvetools-cli/internal/api"
)

// interesting is the default allow-list of package-name substrings worth
// tracking (network-facing services, runtimes, common libraries with CVE
// history). Without --all we skip the long tail of fonts/icons/docs/dev headers
// that would otherwise drown the stack — the exact noise a busy admin warned us
// about.
var interesting = []string{
	"nginx", "apache2", "httpd", "openssl", "openssh", "bind9",
	"mysql", "mariadb", "postgresql", "postgres", "redis", "memcached", "mongodb",
	"php", "python", "python3", "perl", "ruby", "nodejs", "openjdk", "jdk", "jre",
	"tomcat", "jetty", "wildfly", "jboss",
	"samba", "vsftpd", "proftpd", "postfix", "exim4", "dovecot", "sendmail",
	"haproxy", "varnish", "squid", "dnsmasq", "unbound",
	"docker", "containerd", "kubelet", "kubernetes", "kubectl",
	"wordpress", "drupal", "joomla",
	"curl", "wget", "libxml2", "zlib", "libssl", "glibc", "sudo", "polkit",
	"systemd", "grafana", "prometheus", "elasticsearch",
	"rabbitmq", "kafka", "jenkins", "gitlab", "log4j",
}

// isInteresting matches a package name against the allow-list at TOKEN level
// (split on -._), so "openssh-server" and "python3.11" match while
// "javascriptcoregtk" (would-be "java") and "autossh" (would-be "ssh") don't. A
// token matches a term when it equals it, or starts with it followed only by
// digits/dots (version suffixes like python3, libssl3).
func isInteresting(name string) bool {
	for _, tok := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '-' || r == '.' || r == '_'
	}) {
		for _, term := range interesting {
			if tok == term {
				return true
			}
			if strings.HasPrefix(tok, term) {
				if rest := tok[len(term):]; onlyDigits(rest) {
					return true
				}
			}
		}
	}
	return false
}

func onlyDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Manager returns the detected inventory source: "windows", or one of the Linux
// package managers ("dpkg-query"/"rpm"/"apk"), or "" if none.
func Manager() string {
	if runtime.GOOS == "windows" {
		return "windows"
	}
	for _, m := range []string{"dpkg-query", "rpm", "apk"} {
		if _, err := exec.LookPath(m); err == nil {
			return m
		}
	}
	return ""
}

// ScanOS returns installed software as stack entries. When all is false, only
// entries matching the interesting allow-list are returned.
func ScanOS(all bool) ([]api.StackEntryInput, error) {
	switch Manager() {
	case "windows":
		return scanWindows(all)
	case "dpkg-query":
		return run("deb", all, "dpkg-query", "-W", "-f", "${Package}\t${Version}\n")
	case "rpm":
		return run("rpm", all, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\n")
	case "apk":
		return runApk(all)
	default:
		return nil, fmt.Errorf("no supported inventory source found (dpkg/rpm/apk/windows)")
	}
}

// scanWindows reads installed programs from the 64- and 32-bit Uninstall
// registry hives via PowerShell (name<TAB>version per line). This is the fast,
// complete inventory Windows admins expect — Win32_Product would only see MSI
// packages and is slow. DisplayNames are human strings, so the allow-list rarely
// curates them well; use --all on Windows to dump everything.
func scanWindows(all bool) ([]api.StackEntryInput, error) {
	const tab = "`t" // PowerShell tab escape (backtick-t)
	ps := "Get-ItemProperty " +
		"'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'," +
		"'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' " +
		"-ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | " +
		"ForEach-Object { \"$($_.DisplayName)" + tab + "$($_.DisplayVersion)\" }"
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps).Output()
	if err != nil {
		return nil, fmt.Errorf("powershell: %w", err)
	}
	return parseTabbed(string(out), "windows", all), nil
}

func run(ecosystem string, all bool, name string, args ...string) ([]api.StackEntryInput, error) {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return parseTabbed(string(out), ecosystem, all), nil
}

func parseTabbed(out, ecosystem string, all bool) []api.StackEntryInput {
	var entries []api.StackEntryInput
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		pkg := strings.ToLower(strings.TrimSpace(parts[0]))
		ver := ""
		if len(parts) > 1 {
			ver = strings.TrimSpace(parts[1])
		}
		if pkg == "" || (!all && !isInteresting(pkg)) {
			continue
		}
		key := pkg + "\x00" + ver
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, api.StackEntryInput{
			Vendor: pkg, Version: ver, Ecosystem: ecosystem, Source: "os-scan",
		})
	}
	return entries
}

// runApk parses `apk info -v` lines of the form "name-1.2.3-r4". The version is
// the trailing "-<ver>-r<rel>"; everything before it is the (possibly hyphenated)
// package name.
func runApk(all bool) ([]api.StackEntryInput, error) {
	out, err := exec.Command("apk", "info", "-v").Output()
	if err != nil {
		return nil, fmt.Errorf("apk: %w", err)
	}
	var entries []api.StackEntryInput
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		pkg, ver := splitApk(line)
		pkg = strings.ToLower(pkg)
		if pkg == "" || (!all && !isInteresting(pkg)) {
			continue
		}
		key := pkg + "\x00" + ver
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, api.StackEntryInput{
			Vendor: pkg, Version: ver, Ecosystem: "apk", Source: "os-scan",
		})
	}
	return entries, nil
}

// splitApk splits "busybox-1.36.1-r5" → ("busybox", "1.36.1-r5"). The version
// begins at the first "-<digit>" segment.
func splitApk(s string) (name, version string) {
	segs := strings.Split(s, "-")
	for i := 1; i < len(segs); i++ {
		if segs[i] != "" && segs[i][0] >= '0' && segs[i][0] <= '9' {
			return strings.Join(segs[:i], "-"), strings.Join(segs[i:], "-")
		}
	}
	return s, ""
}
