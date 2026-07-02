// Package sbom parses CycloneDX / SPDX SBOM files into stack entries.
//
// The mapping is deliberately simple and match-oriented: a package's NAME
// becomes the stack `vendor` (CVE Tools' cve_affected vendors are very often
// named after the product itself — nginx, openssl, log4j — so a vendor-level
// watch on the package name yields the broadest useful matches), the version is
// carried through, and the purl type becomes the ecosystem. The distro/registry
// namespace (e.g. "debian", "npm") is intentionally dropped — it's noise for CVE
// vendor matching. Entries are tagged source="sbom".
package sbom

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/wippy-projects/cvetools-cli/internal/api"
)

// Parse reads an SBOM file, auto-detects CycloneDX vs SPDX, and returns deduped
// stack entries. Returns an error only when the file can't be read or parsed as
// either format.
func Parse(path string) ([]api.StackEntryInput, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read SBOM: %w", err)
	}

	var probe struct {
		BomFormat   string `json:"bomFormat"`
		SPDXVersion string `json:"spdxVersion"`
	}
	_ = json.Unmarshal(raw, &probe)

	switch {
	case probe.SPDXVersion != "":
		return parseSPDX(raw)
	case strings.EqualFold(probe.BomFormat, "CycloneDX"):
		return parseCycloneDX(raw)
	default:
		// Fall back: try CycloneDX (has "components"), then SPDX.
		if strings.Contains(string(raw), "\"components\"") {
			return parseCycloneDX(raw)
		}
		if strings.Contains(string(raw), "\"packages\"") {
			return parseSPDX(raw)
		}
		return nil, fmt.Errorf("unrecognized SBOM format (expected CycloneDX or SPDX JSON)")
	}
}

type cyclonedxDoc struct {
	Components []struct {
		Type    string `json:"type"`
		Group   string `json:"group"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	} `json:"components"`
}

func parseCycloneDX(raw []byte) ([]api.StackEntryInput, error) {
	var doc cyclonedxDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse CycloneDX: %w", err)
	}
	var out []api.StackEntryInput
	seen := map[string]bool{}
	for _, comp := range doc.Components {
		e := entryFrom(comp.Purl, comp.Name, comp.Version)
		if e.Vendor == "" {
			continue
		}
		key := e.Vendor + "\x00" + e.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out, nil
}

type spdxDoc struct {
	Packages []struct {
		Name         string `json:"name"`
		VersionInfo  string `json:"versionInfo"`
		ExternalRefs []struct {
			ReferenceType    string `json:"referenceType"`
			ReferenceLocator string `json:"referenceLocator"`
		} `json:"externalRefs"`
	} `json:"packages"`
}

func parseSPDX(raw []byte) ([]api.StackEntryInput, error) {
	var doc spdxDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse SPDX: %w", err)
	}
	var out []api.StackEntryInput
	seen := map[string]bool{}
	for _, pkg := range doc.Packages {
		purl := ""
		for _, ref := range pkg.ExternalRefs {
			if strings.EqualFold(ref.ReferenceType, "purl") {
				purl = ref.ReferenceLocator
				break
			}
		}
		e := entryFrom(purl, pkg.Name, pkg.VersionInfo)
		if e.Vendor == "" {
			continue
		}
		key := e.Vendor + "\x00" + e.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out, nil
}

// entryFrom builds a stack entry from a purl (preferred) or a bare name/version.
func entryFrom(purl, name, version string) api.StackEntryInput {
	e := api.StackEntryInput{Source: "sbom"}
	if purl != "" {
		typ, _, pname, pver := parsePurl(purl)
		if pname != "" {
			e.Vendor = strings.ToLower(pname)
			e.Ecosystem = strings.ToLower(typ)
			if pver != "" {
				e.Version = pver
			}
		}
	}
	if e.Vendor == "" && name != "" {
		e.Vendor = strings.ToLower(strings.TrimSpace(name))
	}
	if e.Version == "" {
		e.Version = strings.TrimSpace(version)
	}
	return e
}

// parsePurl splits a Package URL "pkg:type/namespace/name@version?quals#sub"
// into (type, namespace, name, version). Missing parts come back empty.
func parsePurl(purl string) (typ, namespace, name, version string) {
	s := strings.TrimPrefix(purl, "pkg:")
	// strip qualifiers/subpath
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	// version
	if i := strings.LastIndex(s, "@"); i >= 0 {
		version = s[i+1:]
		s = s[:i]
	}
	parts := strings.Split(s, "/")
	if len(parts) == 0 {
		return
	}
	typ = parts[0]
	rest := parts[1:]
	switch {
	case len(rest) == 0:
		// nothing
	case len(rest) == 1:
		name = rest[0]
	default:
		name = rest[len(rest)-1]
		namespace = strings.Join(rest[:len(rest)-1], "/")
	}
	return
}
