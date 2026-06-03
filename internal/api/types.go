package api

// Profile is the response from GET /api/v1/profile.
type Profile struct {
	User     ProfileUser     `json:"user"`
	Security ProfileSecurity `json:"security"`
}

type ProfileUser struct {
	UserID    string `json:"user_id"`
	Email     string `json:"email"`
	FullName  string `json:"full_name"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

type ProfileSecurity struct {
	Groups  []string `json:"groups"`
	IsAdmin bool     `json:"is_admin"`
}

// CVEListResponse is the response from GET /api/v1/cve/list and /search.
type CVEListResponse struct {
	Items      []CVEListItem `json:"items"`
	Total      int           `json:"total"`
	Page       int           `json:"page"`
	Limit      int           `json:"limit"`
	TotalPages int           `json:"total_pages"`
}

type CVEListItem struct {
	ID              string  `json:"id"`
	State           string  `json:"state"`
	Title           string  `json:"title"`
	DatePublished   string  `json:"date_published"`
	DateUpdated     string  `json:"date_updated"`
	CVSSScore       float64 `json:"cvss_score"`
	CVSSVersion     string  `json:"cvss_version"`
	CVSSSeverity    string  `json:"cvss_severity"`
	Priority        string  `json:"priority"`
	Description     string  `json:"description"`
	Products        string  `json:"products"`
	CWEIDs          string  `json:"cwe_ids"`
	AttackTactics   string  `json:"attack_tactics"`
	InKEV           bool    `json:"in_kev"`
	EPSSScore       float64 `json:"epss_score"`
	EPSSPercentile  float64 `json:"epss_percentile"`
	NVDCVSSScore    float64 `json:"nvd_cvss_score"`
	ExploitCount    int     `json:"exploit_count"`
	HasExploit      bool    `json:"has_exploit"`
	HasSolution     bool    `json:"has_solution"`
	HasWorkaround   bool    `json:"has_workaround"`
}

// CVEDetail is the response from GET /api/v1/cve/detail/{id}.
type CVEDetail struct {
	ID               string            `json:"id"`
	State            string            `json:"state"`
	Title            string            `json:"title"`
	DatePublished    string            `json:"date_published"`
	DateUpdated      string            `json:"date_updated"`
	CVSSScore        float64           `json:"cvss_score"`
	CVSSVersion      string            `json:"cvss_version"`
	CVSSVector       string            `json:"cvss_vector"`
	CVSSSeverity     string            `json:"cvss_severity"`
	Priority         string            `json:"priority"`
	EPSSScore        float64           `json:"epss_score"`
	EPSSPercentile   float64           `json:"epss_percentile"`
	NVDCVSSScore     float64           `json:"nvd_cvss_score"`
	NVDCVSSVector    string            `json:"nvd_cvss_vector"`
	NVDCVSSSeverity  string            `json:"nvd_cvss_severity"`
	InKEV            bool              `json:"in_kev"`
	KEVDateAdded     string            `json:"kev_date_added"`
	KEVRansomwareUse bool              `json:"kev_ransomware_use"`
	KEVDetail        *KEVDetail        `json:"kev_detail"`
	HasExploit       bool              `json:"has_exploit"`
	HasSolution      bool              `json:"has_solution"`
	HasWorkaround    bool              `json:"has_workaround"`
	AISummary        string            `json:"ai_summary"`
	Descriptions     []Description     `json:"descriptions"`
	Affected         []AffectedProduct `json:"affected"`
	References       []Reference       `json:"references"`
	CPEs             []CPE             `json:"cpes"`
	Weaknesses       []Weakness        `json:"weaknesses"`
	Remediations     *Remediations     `json:"remediations"`
	ExploitLinks     []ExploitLink     `json:"exploit_links"`
	AttackTechniques []AttackTechnique `json:"attack_techniques"`
	NucleiTemplates  []NucleiTemplate  `json:"nuclei_templates"`
	Sources          []Source          `json:"sources"`
}

type KEVDetail struct {
	VendorProject     string `json:"vendor_project"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerability_name"`
	DateAdded         string `json:"date_added"`
	ShortDescription  string `json:"short_description"`
	RequiredAction    string `json:"required_action"`
	DueDate           string `json:"due_date"`
	RansomwareCampaign string `json:"ransomware_campaign_use"`
}

type Description struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type AffectedProduct struct {
	Vendor           string            `json:"vendor"`
	Product          string            `json:"product"`
	AffectedVersions []AffectedVersion `json:"affected_versions"`
}

type AffectedVersion struct {
	Version       string `json:"version"`
	VersionStatus string `json:"version_status"`
}

type Reference struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

type CPE struct {
	CPE     string `json:"cpe"`
	Status  string `json:"status"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

type Weakness struct {
	CWEID        string `json:"cwe_id"`
	WeaknessName string `json:"weakness_name"`
}

type Remediations struct {
	Workarounds []Description `json:"workarounds"`
	Solutions   []Description `json:"solutions"`
	Exploits    []Description `json:"exploits"`
}

type ExploitLink struct {
	URL              string `json:"url"`
	Source            string `json:"source"`
	ExploitDBID      string `json:"exploit_db_id"`
	MetasploitModule string `json:"metasploit_module"`
	NucleiTemplateID string `json:"nuclei_template_id"`
	GitHubRepo       string `json:"github_repo"`
	GitHubStars      int    `json:"github_stars"`
	Description      string `json:"description"`
}

type AttackTechnique struct {
	TechniqueID   string `json:"technique_id"`
	TechniqueName string `json:"technique_name"`
	Tactic        string `json:"tactic"`
	TacticName    string `json:"tactic_name"`
	Confidence    string `json:"confidence"`
}

type NucleiTemplate struct {
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Protocol  string `json:"protocol"`
	Verified  bool   `json:"verified"`
	Author    string `json:"author"`
	GitHubURL string `json:"github_url"`
}

type Source struct {
	Source string `json:"source"`
}

// StatsOverview is the response from GET /api/v1/cve/stats/overview.
type StatsOverview struct {
	Total          int                `json:"total"`
	ByPriority     map[string]int     `json:"by_priority"`
	BySeverity     map[string]int     `json:"by_severity"`
	InKEV          int                `json:"in_kev"`
	HighEPSS       int                `json:"high_epss"`
	WithExploits   int                `json:"with_exploits"`
	ByExploitSource map[string]int    `json:"by_exploit_source"`
	ByProductType  map[string]int     `json:"by_product_type"`
}

// ErrorResponse is returned by the API on errors.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

// TokenExchangeResponse is the response from POST /api/v1/cli/auth.
type TokenExchangeResponse struct {
	Token     string   `json:"token"`
	ExpiresIn int      `json:"expires_in"`
	UserID    string   `json:"user_id"`
	Scopes    []string `json:"scopes"`
}

// APIKey is a key as returned by GET /api/v1/api-keys.
type APIKey struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	KeyPrefix  string   `json:"key_prefix"`
	Scopes     []string `json:"scopes"`
	LastUsedAt string   `json:"last_used_at"`
	ExpiresAt  string   `json:"expires_at"`
	CreatedAt  string   `json:"created_at"`
}

// CreateAPIKeyResponse is returned by POST /api/v1/api-keys, including the
// only time the full key is ever returned.
type CreateAPIKeyResponse struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Key       string   `json:"key"`
	KeyPrefix string   `json:"key_prefix"`
	Scopes    []string `json:"scopes"`
	ExpiresAt string   `json:"expires_at"`
	CreatedAt string   `json:"created_at"`
}
