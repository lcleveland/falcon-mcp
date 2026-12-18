// Command gen writes ../ops_gen.go, the Falcon operation table, and
// ../../guides, the query guides.
//
// Routes come from FalconPy's endpoint tables, and scopes and guides from the
// official falcon-mcp server, both at pinned commits fetched over the
// network. Run it by hand (go generate ./internal/falcon) when bumping a pin
// or adding operations; the Nix build never runs it. The guides need python3
// (standard library only).
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"go/format"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	falconpyRev = "4cf8fb3424351c49cab9024c96fe24343cc8c0a4" // v1.6.7
	upstreamRev = "608986fa620e4d24f461992f021c0c941d3fbcbe" // falcon-mcp v0.20.0
)

// extra are operations the tool table uses beyond upstream's scope map,
// mostly writes from the capability map that upstream does not expose.
var extra = map[string]string{
	"PerformActionV2":                       "Hosts:write",
	"indicator_update_v1":                   "IOC Management:write",
	"update_rule_group":                     "Firewall Management:write",
	"get_rule_groupsMixin0":                 "Custom IOA Rules:read",
	"BatchInitSessions":                     "Real time response:read",
	"BatchRefreshSessions":                  "Real time response:read",
	"BatchCmd":                              "Real time response:read",
	"RTR_ExecuteActiveResponderCommand":     "Real time response:write",
	"RTR_CheckActiveResponderCommandStatus": "Real time response:write",
	"BatchActiveResponderCmd":               "Real time response:write",
	"WorkflowDefinitionsAction":             "Workflows:write",
	"WorkflowDefinitionsDelete":             "Workflows:write",
	"WorkflowDefinitionsExport":             "Workflows:read",
	"WorkflowDefinitionsImport":             "Workflows:write",
	"WorkflowDefinitionsUpdate":             "Workflows:write",
	"QueryHiddenDevices":                    "Hosts:read",
	"GetOnlineState_V1":                     "Hosts:read",
	"QueryDeviceLoginHistoryV2":             "Hosts:read",
	"QueryGetNetworkAddressHistoryV1":       "Hosts:read",
	"indicator_get_device_count_v1":         "IOC Management:read",
	"indicator_get_devices_ran_on_v1":       "IOC Management:read",
	"indicator_get_processes_ran_on_v1":     "IOC Management:read",
	"query_logins":                          "Assets:read",
	"get_logins":                            "Assets:read",
	"query_accounts":                        "Assets:read",
	"get_accounts":                          "Assets:read",
	"queryCombinedSensorUpdateBuilds":       "Sensor Update Policies:read",
	"queryCombinedSensorUpdateKernels":      "Sensor Update Policies:read",
	"GetCombinedSensorInstallersByQueryV3":  "Sensor Download:read",
	"revealUninstallToken":                  "Sensor Update Policies:write",
	"patchDeviceControlPoliciesClassesV1":   "Device Control Policies:write",
	"get_policy_rules":                      "Identity Protection Policy Rules:read",
	"get_policy_rules_query":                "Identity Protection Policy Rules:read",
	"post_policy_rules":                     "Identity Protection Policy Rules:write",
	"delete_policy_rules":                   "Identity Protection Policy Rules:write",
	"entities_alert_evidence_post_v2":       "Cases:write",
	"entities_user_evidence_post_v1":        "Cases:write",
	"entities_custom_evidence_post_v1":      "Cases:write",
	"entities_case_access_tags_post_v1":     "Cases:write",
	"entities_case_access_tags_delete_v1":   "Cases:write",
	"queries_access_tags_get_v1":            "Case Templates:read",
	"entities_access_tags_get_v1":           "Case Templates:read",
	// Scope names for these follow the console's names for the scope IDs
	// network-containment-allowlist, it-automation-patch-management,
	// usermgmt and ngsiem-scheduled-reports.
	"QueryContainmentAllowlistRules":    "Network Containment Allowlist:read",
	"GetContainmentAllowlistRules":      "Network Containment Allowlist:read",
	"CreateContainmentAllowlistRules":   "Network Containment Allowlist:write",
	"UpdateContainmentAllowlistRules":   "Network Containment Allowlist:write",
	"DeleteContainmentAllowlistRules":   "Network Containment Allowlist:write",
	"CombinedOSAssessments":             "IT Automation - Patch Management:read",
	"CombinedOSAssessmentScan":          "IT Automation - Patch Management:read",
	"GetDeploymentConfigsByQueryV1":     "IT Automation - Patch Management:read",
	"GetDeploymentExecutionsByQueryV1":  "IT Automation - Patch Management:read",
	"GetHostDeploymentsByQueryV1":       "IT Automation - Patch Management:read",
	"GetHostDeploymentPatchesByQueryV1": "IT Automation - Patch Management:read",
	"CreateDeploymentConfig":            "IT Automation - Patch Management:write",
	"UpdateDeploymentConfig":            "IT Automation - Patch Management:write",
	"DeleteDeploymentConfigs":           "IT Automation - Patch Management:write",
	"CancelDeploymentExecutionsV1":      "IT Automation - Patch Management:write",
	"queriesPermissionsV1":              "User Management:read",
	"entitiesPermissionsGETV1":          "User Management:read",
	"entitiesRolePermissionsV1":         "User Management:read",
	"entitiesPermissionGroupsGETV1":     "User Management:read",
	"ListScheduledReports":              "NGSIEM Scheduled Reports:read",
	"GetScheduledReport":                "NGSIEM Scheduled Reports:read",
	"CreateScheduledReport":             "NGSIEM Scheduled Reports:write",
	"UpdateScheduledReport":             "NGSIEM Scheduled Reports:write",
	"DeleteScheduledReport":             "NGSIEM Scheduled Reports:write",
	// Added 2026-12 from the capability review. Upstream's scope map lacks
	// these; names follow the console's scope labels where known.
	"PostCombinedAlertsV1":                        "Alerts:read",
	"getRemediationsV2":                           "Vulnerabilities:read",
	"combinedQueryEvaluationLogic":                "Vulnerabilities:read",
	"combinedQueryInstalledPatches":               "Vulnerabilities:read",
	"CreateQueryJob":                              "Audit Logs:read",
	"PollQueryJobStatus":                          "Audit Logs:read",
	"GetQueryResults":                             "Audit Logs:read",
	"ExportQueryResults":                          "Audit Logs:read",
	"queries_states_v1":                           "Device Content:read",
	"entities_states_v1":                          "Device Content:read",
	"query_scans":                                 "On-demand scans (ODS):read",
	"get_scans_by_scan_ids_v2":                    "On-demand scans (ODS):read",
	"query_scheduled_scans":                       "On-demand scans (ODS):read",
	"get_scheduled_scans_by_scan_ids":             "On-demand scans (ODS):read",
	"query_malicious_files":                       "On-demand scans (ODS):read",
	"get_malicious_files_by_ids":                  "On-demand scans (ODS):read",
	"query_scan_host_metadata":                    "On-demand scans (ODS):read",
	"get_scan_host_metadata_by_ids":               "On-demand scans (ODS):read",
	"create_scan":                                 "On-demand scans (ODS):write",
	"schedule_scan":                               "On-demand scans (ODS):write",
	"cancel_scans":                                "On-demand scans (ODS):write",
	"delete_scheduled_scans":                      "On-demand scans (ODS):write",
	"ITAutomationGetTasksByQuery":                 "IT Automation - Tasks:read",
	"ITAutomationGetTaskExecutionsByQuery":        "IT Automation - Task Executions:read",
	"ITAutomationGetTaskExecution":                "IT Automation - Task Executions:read",
	"ITAutomationGetTaskExecutionHostStatus":      "IT Automation - Task Executions:read",
	"ITAutomationStartExecutionResultsSearch":     "IT Automation - Task Executions:read",
	"ITAutomationGetExecutionResultsSearchStatus": "IT Automation - Task Executions:read",
	"ITAutomationGetExecutionResults":             "IT Automation - Task Executions:read",
	"ITAutomationStartTaskExecution":              "IT Automation - Task Executions:write",
	"ITAutomationRunLiveQuery":                    "IT Automation - Task Executions:write",
	"ITAutomationCancelTaskExecution":             "IT Automation - Task Executions:write",
	"highVolumeQueryChanges":                      "Falcon FileVantage:read",
	"getChanges":                                  "Falcon FileVantage:read",
	"queryRuleGroups":                             "Falcon FileVantage:read",
	"getRuleGroups":                               "Falcon FileVantage:read",
	"queryPolicies":                               "Falcon FileVantage:read",
	"getPolicies":                                 "Falcon FileVantage:read",
	"combined_detections":                         "Network Scan:read",
	"combined_zones":                              "Network Scan:read",
	"query_scansMixin0":                           "Network Scan:read",
	"get_scans":                                   "Network Scan:read",
	"query_scan_runs":                             "Network Scan:read",
	"get_scan_runs":                               "Network Scan:read",
	// Probe routes for read scopes upstream reaches only through POSTs,
	// required filters or write scopes.
	"query_hosts":          "Assets:read",
	"QuerySensorsByFilter": "Identity Protection Entities:read",
	// Upstream's key for this predates FalconPy's rename; upstream also lists
	// four read scopes, but GraphQL:write is the one the call needs.
	"post_graphql": "Identity Protection GraphQL:write",
}

// dropped are upstream keys that are not FalconPy operation IDs.
var dropped = []string{"api_preempt_proxy_post_graphql", "aidr_events_query"}

// reads are the non-GET operations that change nothing, so they may be
// retried. Every other non-GET is a write. Falcon has many POST reads (ids in
// a body, aggregates), so the method alone is not enough.
var reads = []string{
	"PostEntitiesAlertsV2", "PostAggregatesAlertsV2", "PostDeviceDetailsV2",
	"entities_cases_post_v2", "aggregates_slas_post_v1", "aggregates_templates_post_v1",
	"aggregates_access_tags_post_v1", "aggregates_notification_groups_post_v2", "aggregates_file_details_post_v1",
	"RTR_ListSessions", "RTR_AggregateSessions", "GetQuarantineFiles",
	"AggregateNotificationsV1", "AggregateNotificationsExposedDataRecordsV1", "PreviewRuleV1",
	"StartSearchV1", "StopSearchV1", "post_graphql",
	"QueryDeviceLoginHistoryV2", "QueryGetNetworkAddressHistoryV1",
	"entitiesPermissionsGETV1", "entitiesPermissionGroupsGETV1",
	"PostCombinedAlertsV1", "CreateQueryJob", "ITAutomationStartExecutionResultsSearch",
}

var (
	endpointRe = regexp.MustCompile(`\[\s*"(\w+)",\s*"(GET|POST|PUT|PATCH|DELETE)",\s*"([^"]+)"`)
	scopeRe    = regexp.MustCompile(`(?s)"(\w+)":\s*\[(.*?)\]`)
	quotedRe   = regexp.MustCompile(`"([^"]+)"`)
)

type route struct{ method, path, file string }

func main() {
	log.SetFlags(0)
	routes := falconpyRoutes()
	scopes := upstreamScopes()
	for id, s := range extra {
		scopes[id] = s
	}
	for id, r := range routes {
		if r.file == "_aidr.py" {
			scopes[id] = "AIDR:read"
		}
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "// Code generated by internal/falcon/gen from FalconPy %s and falcon-mcp %s; DO NOT EDIT.\n\npackage falcon\n\nvar ops = map[string]Op{\n", falconpyRev[:7], upstreamRev[:7])
	for _, id := range slices.Sorted(maps.Keys(scopes)) {
		r, ok := routes[id]
		if !ok {
			log.Fatalf("op %s has a scope but no FalconPy route", id)
		}
		write := r.method != http.MethodGet && !slices.Contains(reads, id)
		fmt.Fprintf(&b, "\t%q: {%q, %q, %q, %t},\n", id, r.method, r.path, scopes[id], write)
	}
	b.WriteString("}\n")
	for _, id := range reads {
		if _, ok := scopes[id]; !ok {
			log.Fatalf("reads lists %s, which is not in the table", id)
		}
	}
	src, err := format.Source(b.Bytes())
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("ops_gen.go", src, 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %d ops", len(scopes))
	writeGuides()
}

//go:embed guides.py
var guidesPy []byte

// writeGuides replaces ../../guides/*.md with upstream's guides, one file per
// falcon:// URI, and copies upstream's licence beside them.
func writeGuides() {
	src, err := os.MkdirTemp("", "falcon-mcp-upstream")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(src)
	untar(fetch("https://codeload.github.com/CrowdStrike/falcon-mcp/tar.gz/"+upstreamRev), src)

	cmd := exec.Command("python3", "-", src)
	cmd.Stdin = bytes.NewReader(guidesPy)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		log.Fatalf("extracting guides: %v", err)
	}
	var guides map[string]string
	if err := json.Unmarshal(out, &guides); err != nil {
		log.Fatal(err)
	}
	if len(guides) < 50 { // upstream had 54 at the pin
		log.Fatalf("only %d guides extracted; has falcon_mcp/resources changed?", len(guides))
	}

	const dir = "../../guides"
	// Stale guides would be embedded, so clear them first.
	old, _ := filepath.Glob(filepath.Join(dir, "*.md"))
	for _, f := range old {
		if err := os.Remove(f); err != nil {
			log.Fatal(err)
		}
	}
	for uri, text := range guides {
		name, ok := strings.CutPrefix(uri, "falcon://")
		if !ok || strings.Contains(name, ".") {
			log.Fatalf("unexpected guide URI %q", uri)
		}
		write(filepath.Join(dir, strings.ReplaceAll(name, "/", ".")+".md"), []byte(text))
	}
	lic, err := os.ReadFile(filepath.Join(src, "LICENSE"))
	if err != nil {
		log.Fatal(err)
	}
	write(filepath.Join(dir, "LICENSE"), append([]byte("Guides extracted from CrowdStrike/falcon-mcp "+upstreamRev+".\n\n"), lic...))
	log.Printf("wrote %d guides", len(guides))
}

// untar unpacks a GitHub tarball into dir, dropping its top-level folder.
func untar(tgz []byte, dir string) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		log.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			log.Fatal(err)
		}
		_, rel, _ := strings.Cut(h.Name, "/")
		if h.Typeflag != tar.TypeReg || rel == "" || !filepath.IsLocal(rel) {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			log.Fatal(err)
		}
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			log.Fatal(err)
		}
		write(p, b)
	}
}

func write(p string, b []byte) {
	if err := os.WriteFile(p, b, 0o644); err != nil {
		log.Fatal(err)
	}
}

// falconpyRoutes parses every src/falconpy/_endpoint/*.py in the tarball.
func falconpyRoutes() map[string]route {
	gz, err := gzip.NewReader(bytes.NewReader(fetch("https://codeload.github.com/CrowdStrike/falconpy/tar.gz/" + falconpyRev)))
	if err != nil {
		log.Fatal(err)
	}
	routes := map[string]route{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Fatal(err)
		}
		dir, file := path.Split(h.Name)
		if !strings.HasSuffix(dir, "src/falconpy/_endpoint/") || !strings.HasPrefix(file, "_") || !strings.HasSuffix(file, ".py") {
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			log.Fatal(err)
		}
		for _, m := range endpointRe.FindAllStringSubmatch(string(body), -1) {
			r := route{m[2], m[3], file}
			if old, ok := routes[m[1]]; ok && (old.method != r.method || old.path != r.path) {
				log.Fatalf("op %s has two routes: %s %s and %s %s", m[1], old.method, old.path, r.method, r.path)
			} else if !ok {
				routes[m[1]] = r
			}
		}
	}
	if len(routes) < 1000 {
		log.Fatalf("only %d FalconPy routes parsed; has the table format changed?", len(routes))
	}
	return routes
}

// upstreamScopes parses API_SCOPE_REQUIREMENTS. Every kept entry must list
// exactly one scope.
func upstreamScopes() map[string]string {
	src := string(fetch("https://raw.githubusercontent.com/CrowdStrike/falcon-mcp/" + upstreamRev + "/falcon_mcp/common/api_scopes.py"))
	start := strings.Index(src, "API_SCOPE_REQUIREMENTS = {")
	end := strings.Index(src[start:], "\n}\n")
	if start < 0 || end < 0 {
		log.Fatal("API_SCOPE_REQUIREMENTS not found in api_scopes.py")
	}
	scopes := map[string]string{}
	for _, m := range scopeRe.FindAllStringSubmatch(src[start:start+end], -1) {
		if slices.Contains(dropped, m[1]) {
			continue
		}
		q := quotedRe.FindAllStringSubmatch(m[2], -1)
		if len(q) != 1 {
			log.Fatalf("op %s lists %d scopes; add it to extra with the one the call needs", m[1], len(q))
		}
		scopes[m[1]] = q[0][1]
	}
	if len(scopes) < 200 {
		log.Fatalf("only %d upstream scopes parsed; has api_scopes.py changed?", len(scopes))
	}
	return scopes
}

func fetch(url string) []byte {
	resp, err := http.Get(url)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}
	return b
}
