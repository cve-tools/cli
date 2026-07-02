package sbom

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParsePurl(t *testing.T) {
	cases := []struct {
		purl                        string
		typ, namespace, name, version string
	}{
		{"pkg:deb/debian/nginx@1.24.0", "deb", "debian", "nginx", "1.24.0"},
		{"pkg:npm/lodash@4.17.21", "npm", "", "lodash", "4.17.21"},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven", "org.apache.logging.log4j", "log4j-core", "2.14.1"},
		{"pkg:golang/github.com/foo/bar@v1.2.3", "golang", "github.com/foo", "bar", "v1.2.3"},
		{"pkg:deb/debian/openssl@3.0.11?arch=amd64", "deb", "debian", "openssl", "3.0.11"},
		{"pkg:generic/jenkins", "generic", "", "jenkins", ""},
	}
	for _, c := range cases {
		typ, ns, name, ver := parsePurl(c.purl)
		if typ != c.typ || ns != c.namespace || name != c.name || ver != c.version {
			t.Errorf("parsePurl(%q) = (%q,%q,%q,%q), want (%q,%q,%q,%q)",
				c.purl, typ, ns, name, ver, c.typ, c.namespace, c.name, c.version)
		}
	}
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseCycloneDX(t *testing.T) {
	p := writeTemp(t, "sbom.cdx.json", `{
      "bomFormat": "CycloneDX", "specVersion": "1.5",
      "components": [
        {"type":"library","name":"nginx","version":"1.24.0","purl":"pkg:deb/debian/nginx@1.24.0"},
        {"type":"library","name":"openssl","version":"3.0.11","purl":"pkg:deb/debian/openssl@3.0.11"},
        {"type":"library","name":"nginx","version":"1.24.0","purl":"pkg:deb/debian/nginx@1.24.0"}
      ]
    }`)
	entries, err := Parse(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 { // the duplicate nginx is deduped
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	if entries[0].Vendor != "nginx" || entries[0].Version != "1.24.0" || entries[0].Ecosystem != "deb" || entries[0].Source != "sbom" {
		t.Errorf("unexpected first entry: %+v", entries[0])
	}
}

func TestParseSPDX(t *testing.T) {
	p := writeTemp(t, "sbom.spdx.json", `{
      "spdxVersion": "SPDX-2.3",
      "packages": [
        {"name":"curl","versionInfo":"7.88.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/curl@7.88.0"}]},
        {"name":"log4j-core","versionInfo":"2.14.1"}
      ]
    }`)
	entries, err := Parse(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	// purl-derived
	if entries[0].Vendor != "curl" || entries[0].Ecosystem != "deb" {
		t.Errorf("unexpected curl entry: %+v", entries[0])
	}
	// name/version fallback (no purl)
	if entries[1].Vendor != "log4j-core" || entries[1].Version != "2.14.1" {
		t.Errorf("unexpected log4j entry: %+v", entries[1])
	}
}

func TestParseUnknownFormat(t *testing.T) {
	p := writeTemp(t, "junk.json", `{"foo":"bar"}`)
	if _, err := Parse(p); err == nil {
		t.Error("expected error for unrecognized format")
	}
}
