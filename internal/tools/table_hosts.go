package tools

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/lcleveland/falcon-mcp/internal/falcon"
)

var (
	hostBrief  = []string{"device_id", "hostname", "platform_name", "os_version", "local_ip", "external_ip", "last_seen", "status", "agent_version", "tags"}
	assetBrief = []string{"id", "hostname", "entity_type", "platform_name", "os_version", "current_local_ip", "last_seen_timestamp", "criticality"}
)

var hostsTools = []Tool{
	{Name: "falcon_host", Group: "hosts", Title: "Hosts",
		Description: "Hosts running the Falcon sensor: identity, OS, network, sensor version, policies and containment status.",
		Actions: []Action{
			{Name: "search", Help: "hosts matching filter; sort e.g. last_seen.desc. Windows hostnames are cut to 15 characters, so for a longer name match its first 15 or a prefix (hostname:'PREFIX*').", Kind: Search,
				Op: "QueryDevicesByFilter", Hydrate: "PostDeviceDetailsV2", IDs: "body:ids", Brief: hostBrief,
				Guide: "falcon://hosts/search/fql-guide"},
			{Name: "get", Help: "full hosts by device id (ids).", Kind: Get, Op: "PostDeviceDetailsV2", IDs: "body:ids"},
			{Name: "search_hidden", Help: "hidden hosts (removed from the console by hide_host) matching filter.", Kind: Search,
				Op: "QueryHiddenDevices", Hydrate: "PostDeviceDetailsV2", IDs: "body:ids", Brief: hostBrief,
				Guide: "falcon://hosts/search/fql-guide"},
			{Name: "get_online_state", Help: "whether hosts are online, offline or unknown now, by device id (ids).", Kind: Get, Op: "GetOnlineState_V1"},
			{Name: "get_login_history", Help: "recent interactive logins (user, time, logon type) on hosts by device id (ids); params from and to (RFC 3339) bound the window, limit (1-100) the logins per host.", Kind: Get,
				Op: "QueryDeviceLoginHistoryV2", IDs: "body:ids", Params: []string{"from", "to", "limit"}},
			{Name: "search_content_state", Help: "each host's content state (the channel and version of rapid-response and template content it runs), matching filter.", Kind: Search,
				Op: "queries_states_v1", Hydrate: "entities_states_v1"},
			{Name: "get_content_state", Help: "content state by device id (ids).", Kind: Get, Op: "entities_states_v1"},
			{Name: "get_network_history", Help: "the local IP and MAC addresses hosts have had, with when each was first seen, by device id (ids).", Kind: Get,
				Op: "QueryGetNetworkAddressHistoryV1", IDs: "body:ids"},
			{Name: "add_tags", Help: "add Falcon grouping tags (tags, at most 50) to hosts by device id (ids), or by filter with confirm=<count>. Dynamic host groups can match tags, so this can change a host's policies.",
				Kind: Write, Capability: "host-tags", Op: "UpdateDeviceTags", Target: TargetIDs, Resolve: "QueryDevicesByFilter", MaxIDs: 5000,
				Inputs: []string{"tags"}, Guide: "falcon://hosts/search/fql-guide", Send: hostTags("add")},
			{Name: "remove_tags", Help: "remove Falcon grouping tags (tags) from hosts by device id (ids), or by filter with confirm=<count>.",
				Kind: Write, Capability: "host-tags", Op: "UpdateDeviceTags", Target: TargetIDs, Resolve: "QueryDevicesByFilter", MaxIDs: 5000,
				Inputs: []string{"tags"}, Guide: "falcon://hosts/search/fql-guide", Send: hostTags("remove")},
			{Name: "contain", Help: "network-contain one host by device id (id), with confirm=<its hostname>: it can then reach only the Falcon cloud. The reason is sent as the action's note.",
				Kind: Write, Capability: "containment", Op: "PerformActionV2", Target: TargetHost, Send: hostAction("contain")},
			{Name: "lift_containment", Help: "lift network containment from one host by device id (id), with confirm=<its hostname>. The reason is sent as the action's note.",
				Kind: Write, Capability: "containment", Op: "PerformActionV2", Target: TargetHost, Send: hostAction("lift_containment")},
			{Name: "search_containment_allowlist", Help: "the network containment allowlist: IP ranges (ip_range), DNS servers (ip_dns) and domains (fqdn) contained hosts can still reach.", Kind: Search,
				Op: "QueryContainmentAllowlistRules", Hydrate: "GetContainmentAllowlistRules", NoFilter: true, Filter: "context:'containment'",
				Brief: []string{"id", "type", "rule", "label", "options.allow_subdomain", "created_by", "created_on"}},
			{Name: "get_containment_allowlist", Help: "containment allowlist rules by id (ids).", Kind: Get, Op: "GetContainmentAllowlistRules"},
			{Name: "create_containment_allowlist_rule", Help: "add a rule to the network containment allowlist, which applies to every contained host; body {type (ip_range|ip_dns|fqdn), rule (CIDR, IP or domain), label, options: {allow_subdomain}}. fqdn rules need an ip_dns rule to exist first.",
				Kind: Write, Capability: "containment", Op: "CreateContainmentAllowlistRules", Inputs: []string{"body"}, Send: allowlistRule(false)},
			{Name: "update_containment_allowlist_rule", Help: "update containment allowlist rule id; body {label} (only the label can change: delete and re-create to change the rule).",
				Kind: Write, Capability: "containment", Op: "UpdateContainmentAllowlistRules", Inputs: []string{"id", "body"}, Send: allowlistRule(true)},
			{Name: "delete_containment_allowlist_rule", Help: "delete containment allowlist rule by id (ids, one at a time); contained hosts lose access to it at once.",
				Kind: Write, Capability: "containment", Op: "DeleteContainmentAllowlistRules", Target: TargetIDs, MaxIDs: 1, Send: deleteIDs(false)},
			{Name: "suppress_detections", Help: "stop reporting detections from one host by device id (id), with confirm=<its hostname>. The reason is sent as the action's note.",
				Kind: Write, Capability: "detection-remove", Op: "PerformActionV2", Target: TargetHost, Send: hostAction("detection_suppress")},
			{Name: "unsuppress_detections", Help: "resume reporting detections from one host by device id (id), with confirm=<its hostname>.",
				Kind: Write, Capability: "detection-remove", Op: "PerformActionV2", Target: TargetHost, Send: hostAction("detection_unsuppress")},
			{Name: "hide_host", Help: "hide one host by device id (id), with confirm=<its hostname>: it leaves the console and no new detections from it are reported. unhide_host undoes it.",
				Kind: Write, Capability: "destructive", Op: "PerformActionV2", Target: TargetHost, Send: hostAction("hide_host")},
			{Name: "unhide_host", Help: "restore one hidden host by device id (id), with confirm=<its hostname>.",
				Kind: Write, Capability: "destructive", Op: "PerformActionV2", Target: TargetHost, Send: hostAction("unhide_host")},
			{Name: "reveal_uninstall_token", Help: "the uninstall (maintenance) token of one host by device id (id), with confirm=<its hostname>: it lets anyone at that host remove or downgrade the sensor. The reason is sent as Falcon's audit message. The bulk token is never revealed.",
				Kind: Write, Capability: "uninstall-token", Op: "revealUninstallToken", Target: TargetHost, Send: uninstallToken},
		}},
	{Name: "falcon_host_group", Group: "hosts", Title: "Host groups",
		Description: "Host groups, which policies are assigned to, and their members.",
		Actions: []Action{
			{Name: "search", Help: "host groups matching filter.", Kind: Search, Op: "queryCombinedHostGroups",
				Brief: []string{"id", "name", "group_type", "description", "assignment_rule", "modified_timestamp"},
				Guide: "falcon://host-groups/search/fql-guide"},
			{Name: "search_members", Help: "hosts in host group id, matching filter.", Kind: Search, Op: "queryCombinedGroupMembers",
				Param: "id", Brief: hostBrief, Guide: "falcon://hosts/search/fql-guide"},
			{Name: "create", Help: "create a host group; body {name, group_type (static|dynamic|staticByID), description, assignment_rule (FQL, dynamic groups)}.",
				Kind: Write, Capability: "fleet-config", Op: "createHostGroups", Inputs: []string{"body"}, Send: entity("resources", false, false)},
			{Name: "update", Help: "update host group id; body is the fields to set {name, description, assignment_rule}. A new assignment_rule can move many hosts, and their policies, at once.",
				Kind: Write, Capability: "fleet-config", Op: "updateHostGroups", Inputs: []string{"id", "body"}, Send: entity("resources", true, false)},
			{Name: "delete", Help: "delete host groups by id (ids); their hosts lose the policies assigned through them.",
				Kind: Write, Capability: "fleet-config", Op: "deleteHostGroups", Target: TargetIDs, MaxIDs: maxQueryIDs, Send: deleteIDs(false)},
			{Name: "add_hosts", Help: "add hosts by device id (ids; find them with falcon_host search) to static host group id.",
				Kind: Write, Capability: "fleet-config", Op: "performGroupAction", Target: TargetIDs, Inputs: []string{"id"}, Send: groupMembers("add-hosts")},
			{Name: "remove_hosts", Help: "remove hosts by device id (ids; find them with falcon_host search) from static host group id.",
				Kind: Write, Capability: "fleet-config", Op: "performGroupAction", Target: TargetIDs, Inputs: []string{"id"}, Send: groupMembers("remove-hosts")},
		}},
	{Name: "falcon_discover", Group: "hosts", Title: "Asset inventory",
		Description: "Falcon Discover: applications and assets found across the network, including hosts without a sensor.",
		Actions: []Action{
			{Name: "search_applications", Help: "installed applications matching filter (required), e.g. name:'Chrome'.", Kind: Search,
				Op: "combined_applications", Paging: After,
				Brief: []string{"id", "name", "vendor", "version", "software_type", "host.id"},
				Guide: "falcon://discover/applications/fql-guide"},
			{Name: "search_unmanaged_assets", Help: "assets with no Falcon sensor, matching filter.", Kind: Search,
				Op: "combined_hosts", Paging: After, Filter: "entity_type:'unmanaged'", Brief: assetBrief,
				Guide: "falcon://discover/hosts/fql-guide"},
			{Name: "search_managed_assets", Help: "sensor hosts by asset posture: the console's System insights (CPU, memory and disk usage, drive encryption, Windows OS security such as Secure Boot), plus hardware, criticality and exposure, matching filter.", Kind: Search,
				Op: "combined_hosts", Paging: After, Filter: "entity_type:'managed'", Brief: assetBrief,
				Set:   map[string][]string{"facet": {"system_insights"}},
				Guide: "falcon://discover/managed-assets/fql-guide"},
			// No upstream guide covers logins or accounts, so the help names the fields.
			{Name: "search_logins", Help: "logins seen on hosts, one per account, host and day, matching filter on account_name, username, hostname, aid, login_type, login_status (Successful|Failed), login_timestamp, local_ip, remote_ip, admin_privileges (Yes|No), is_suspicious; e.g. username:'jdoe'+login_timestamp:>'2026-01-01'; sort login_timestamp|desc.", Kind: Search,
				Op: "query_logins", Hydrate: "get_logins", MaxLimit: 100,
				Brief: []string{"id", "account_name", "hostname", "aid", "login_type", "login_status", "login_timestamp", "remote_ip", "admin_privileges"}},
			{Name: "search_accounts", Help: "user accounts seen on hosts, matching filter on account_name, username, account_type (Local|Domain), admin_privileges, login_domain, last_successful_login_hostname, last_successful_login_timestamp, last_failed_login_timestamp, password_last_set_timestamp; e.g. admin_privileges:'Yes'+account_type:'Local'; sort username|asc.", Kind: Search,
				Op: "query_accounts", Hydrate: "get_accounts", MaxLimit: 100,
				Brief: []string{"id", "account_name", "username", "account_type", "admin_privileges", "login_domain", "last_successful_login_timestamp", "last_successful_login_hostname", "last_failed_login_timestamp", "password_last_set_timestamp"}},
		}},
	{Name: "falcon_zta", Group: "hosts", Title: "Zero Trust Assessment",
		Description: "Zero Trust Assessment scores (0-100) of hosts' sensor and OS hardening. Results name hosts by device id (aid).",
		Actions: []Action{
			{Name: "search", Help: "device ids (aid) and scores, e.g. filter score:<=50; sort score|asc for weakest first. Then get by aid for the signals.", Kind: Search,
				Op: "getAssessmentsByScoreV1", Paging: After, Filter: "score:>=0", Brief: []string{"aid", "score"}},
			{Name: "get", Help: "full assessments by device id (ids).", Kind: Get, Op: "getAssessmentV1"},
			{Name: "get_audit", Help: "the tenant-wide score summary: per platform, its score, host count and gaps (signals met by fewer than all hosts, with the share that meet them); params detail (true for every signal).",
				Kind: Custom, Op: "getAuditV1", Run: ztaAudit, Params: []string{"detail"}},
		}},
	{Name: "falcon_patch", Group: "hosts", Title: "Falcon for IT",
		Description: "Falcon for IT: patch management (OS patch assessments of hosts, patch deployments, their runs and each host's result), and tasks and live queries (scripts and osquery run on hosts) with their executions and results.",
		Actions: []Action{
			{Name: "search_assessments", Help: "missing and installed OS patches per host, matching filter; params facets (vulnerability_counts, the default, or vulnerabilities).", Kind: Search,
				Op: "CombinedOSAssessments", Paging: After, Params: []string{"facets"},
				Brief: []string{"id", "host.name", "host.aid", "patch.name", "patch.severity", "installation_status", "install_date", "last_scanned"}},
			{Name: "search_assessment_scans", Help: "OS assessment scans of hosts matching filter.", Kind: Search,
				Op: "CombinedOSAssessmentScan", Paging: After,
				Brief: []string{"id", "hostname", "host_id", "platform", "scan_status", "started_at", "completed_at", "error_message"}},
			{Name: "search_deployments", Help: "patch deployment configurations matching filter.", Kind: Search,
				Op:    "GetDeploymentConfigsByQueryV1",
				Brief: []string{"id", "name", "platform", "disabled", "recurring", "target_hosts", "target_patches", "last_run", "next_run", "run_count"}},
			{Name: "search_executions", Help: "deployment runs matching filter, e.g. deployment_config.id:'<id>' or status:'<status>'.", Kind: Search,
				Op:    "GetDeploymentExecutionsByQueryV1",
				Brief: []string{"id", "deployment_config.id", "deployment_config.name", "status", "hosts_targeted", "patches_targeted", "initiated_at", "completed_at"}},
			{Name: "search_host_deployments", Help: "each host's result in deployment runs, matching filter, e.g. deployment_execution_id:'<id>'.", Kind: Search,
				Op:    "GetHostDeploymentsByQueryV1",
				Brief: []string{"id", "aid", "hostname", "deployment_execution_id", "status", "stage", "installed_patches", "total_patches", "completed_at"}},
			{Name: "search_host_deployment_patches", Help: "the patches of one host deployment; filter must include host_deployment_id:'<id>', optionally status:'installed' or 'not-installed'.", Kind: Search,
				Op:    "GetHostDeploymentPatchesByQueryV1",
				Brief: []string{"id", "host_deployment_id", "name", "version", "severity", "status", "error_msg"}},
			{Name: "search_tasks", Help: "Falcon for IT tasks (saved scripts and queries) matching filter.", Kind: Search,
				Op: "ITAutomationGetTasksByQuery"},
			{Name: "search_task_executions", Help: "task and live-query executions matching filter, e.g. task_id:'<id>'.", Kind: Search,
				Op: "ITAutomationGetTaskExecutionsByQuery"},
			{Name: "get_task_executions", Help: "task executions by id (ids).", Kind: Get, Op: "ITAutomationGetTaskExecution"},
			{Name: "get_task_host_status", Help: "each host's status in task executions by id (ids); params filter, sort, offset, limit.", Kind: Get,
				Op: "ITAutomationGetTaskExecutionHostStatus", Params: []string{"filter", "sort", "offset", "limit"}},
			{Name: "start_results_search", Help: "start a search of one execution's results; body {task_execution_id, start, end, filter_expressions, group_by_fields}. Returns a search id for results_search_status and get_results.", Kind: Aggregate,
				Op: "ITAutomationStartExecutionResultsSearch", NoFilter: true},
			{Name: "results_search_status", Help: "whether a results search is done, by search id (ids, one).", Kind: Get,
				Op: "ITAutomationGetExecutionResultsSearchStatus", IDs: "one:id"},
			{Name: "get_results", Help: "a finished results search's rows, by search id (ids, one); params offset, limit, sort.", Kind: Get,
				Op: "ITAutomationGetExecutionResults", IDs: "one:id", Params: []string{"offset", "limit", "sort"}},
			{Name: "run_task", Help: "run a Falcon for IT task on hosts; body {task_id, target (FQL over hosts), arguments, guardrails: {run_time_limit_millis}, discover_new_hosts, discover_offline_hosts, distribute, expiration_interval}. " +
				"It runs the task's script on every matching host.",
				Kind: Write, Capability: "it-automation", Op: "ITAutomationStartTaskExecution", Inputs: []string{"body"}, Send: entity("", false, false)},
			{Name: "run_live_query", Help: "run an ad-hoc script or osquery on hosts; body {target (FQL over hosts), osquery, or queries: {windows|linux|mac: {action_type: script, language, content, args}}, output_parser_config, guardrails, ...}.",
				Kind: Write, Capability: "it-automation", Op: "ITAutomationRunLiveQuery", Inputs: []string{"body"}, Send: entity("", false, false)},
			{Name: "cancel_task_execution", Help: "cancel task execution id; hosts that already ran it keep the effects.",
				Kind: Write, Capability: "it-automation", Op: "ITAutomationCancelTaskExecution", Inputs: []string{"id"}, Send: cancelTaskExecution},
			{Name: "create_deployment", Help: "create a patch deployment configuration; body {name, platform, target_hosts (FQL), target_patches (FQL), schedule, reboot_options, recurring, run_now_no_schedule, disabled, ...}. " +
				"An enabled deployment installs patches (and may reboot hosts) on its schedule, or at once with run_now_no_schedule.",
				Kind: Write, Capability: "fleet-config", Op: "CreateDeploymentConfig", Inputs: []string{"body"}, Send: entity("", false, false)},
			{Name: "update_deployment", Help: "update patch deployment configuration id; body is the fields to set, as for create_deployment.",
				Kind: Write, Capability: "fleet-config", Op: "UpdateDeploymentConfig", Inputs: []string{"id", "body"}, Send: entity("", true, false)},
			{Name: "delete_deployments", Help: "delete patch deployment configurations by id (ids).",
				Kind: Write, Capability: "fleet-config", Op: "DeleteDeploymentConfigs", Target: TargetIDs, MaxIDs: maxQueryIDs, Send: deleteIDs(false)},
			{Name: "cancel_executions", Help: "cancel deployment runs by id (ids); patches already installed stay.",
				Kind: Write, Capability: "fleet-config", Op: "CancelDeploymentExecutionsV1", Target: TargetIDs, MaxIDs: maxQueryIDs, Send: deleteIDs(false)},
		}},
	{Name: "falcon_sensor", Group: "hosts", Title: "Sensor builds and installers",
		Description: "Falcon sensor versions: builds sensor update policies can pin, Linux kernel support, and the installers to download.",
		Actions: []Action{
			{Name: "list_builds", Help: "sensor builds a sensor update policy can use, with their stage and LTS flag; params platform (windows|mac|linux) and stage (prod|early_adopter).", Kind: Aggregate,
				Op: "queryCombinedSensorUpdateBuilds", NoFilter: true, Params: []string{"platform", "stage"}},
			{Name: "search_kernels", Help: "Linux kernels and the sensor versions that support them, matching filter, e.g. vendor:'ubuntu'+release:'5.15*'.", Kind: Search,
				Op: "queryCombinedSensorUpdateKernels", MaxLimit: 500,
				Brief: []string{"vendor", "distro", "distro_version", "release", "architecture", "base_package_supported_sensor_versions"}},
			{Name: "search_installers", Help: "sensor installers matching filter, e.g. platform:'windows'+version:>'7.20'; sort release_date|desc. Returns name, version, sha256 and release date; download them from the console.", Kind: Search,
				Op: "GetCombinedSensorInstallersByQueryV3", MaxLimit: 500,
				Brief: []string{"name", "platform", "os", "version", "release_date", "file_type", "sha256"}},
		}},
	{Name: "falcon_sensor_usage", Group: "hosts", Title: "Sensor usage",
		Description: "Weekly average sensor counts, as billed.",
		Actions: []Action{
			{Name: "search_weekly", Help: "weekly averages; filter e.g. event_date:'2026-09-01' or period:'28'.", Kind: Aggregate,
				Op: "GetSensorUsageWeekly", Guide: "falcon://sensor-usage/weekly/fql-guide"},
		}},
}

// ztaAudit returns the tenant-wide ZTA summary. Each platform's audit
// holds ~70 signal ratios, mostly 1, so by default only those below 1 are
// kept, as gaps.
func ztaAudit(ctx context.Context, d Deps, in Input) (map[string]any, error) {
	detail := false
	for k, v := range in.Params {
		if k != "detail" {
			return nil, fmt.Errorf("params: %q is not a parameter of this action (takes detail)", k)
		}
		detail = v == true || v == "true"
	}
	env, err := d.call(ctx, "getAuditV1", falcon.Params{Query: url.Values{}})
	if err != nil {
		return nil, err
	}
	items := list(env.Resources)
	if !detail {
		for _, r := range items {
			r, _ := r.(map[string]any)
			for _, p := range list(r["platforms"]) {
				p, _ := p.(map[string]any)
				audit, ok := p["audit"].(map[string]any)
				if !ok {
					continue
				}
				gaps := map[string]any{}
				for k, v := range audit {
					if f, ok := v.(float64); ok && f < 1 {
						gaps[k] = f
					}
				}
				delete(p, "audit")
				p["gaps"] = gaps
			}
		}
	}
	return shape(items, in.Fields, "", noteGet, env), nil
}

// uninstallToken reveals one host's token. TargetHost resolves the id to a
// real host first, so the bulk token's device id ("MAINTENANCE") never
// reaches Falcon.
func uninstallToken(w WriteCall) (falcon.Params, error) {
	return falcon.Params{Body: map[string]any{"device_id": w.Targets[0], "audit_message": w.Reason}}, nil
}

// maxTags is UpdateDeviceTags' limit; it fails the whole call above it.
const maxTags = 50

func hostTags(action string) sender {
	return func(w WriteCall) (falcon.Params, error) {
		tags, err := groupingTags(w.Tags)
		if err != nil {
			return falcon.Params{}, err
		}
		return falcon.Params{Body: map[string]any{"action": action, "device_ids": w.Targets, "tags": tags}}, nil
	}
}

// groupingTags puts tags in the FalconGroupingTags namespace, the one
// UpdateDeviceTags edits; Falcon compares the prefix case-sensitively.
// SensorGroupingTags are set by the sensor installer and cannot be changed.
func groupingTags(tags []string) ([]string, error) {
	const prefix = "FalconGroupingTags/"
	if len(tags) == 0 {
		return nil, errNeedsTags
	}
	if len(tags) > maxTags {
		return nil, fmt.Errorf("at most %d tags per call", maxTags)
	}
	out := make([]string, len(tags))
	for i, t := range tags {
		t = strings.TrimSpace(t)
		if hasPrefixFold(t, "SensorGroupingTags/") {
			return nil, fmt.Errorf("tag %q is a sensor grouping tag, set by the installer; only Falcon grouping tags can change", t)
		}
		if hasPrefixFold(t, prefix) {
			t = t[len(prefix):]
		}
		if t == "" {
			return nil, errors.New("tags must not be empty")
		}
		out[i] = prefix + t
	}
	return out, nil
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// hostAction is a PerformActionV2 action on one host, with the reason as
// its note.
func hostAction(name string) sender {
	return func(w WriteCall) (falcon.Params, error) {
		return falcon.Params{Query: url.Values{"action_name": {name}}, Body: map[string]any{
			"ids": w.Targets, "action_parameters": []map[string]string{{"name": "note", "value": w.Reason}}}}, nil
	}
}

// groupMembers adds or removes hosts by device id. The API takes them as a
// host filter, so ids are checked to keep them from widening it.
func groupMembers(action string) sender {
	return func(w WriteCall) (falcon.Params, error) {
		if w.ID == "" {
			return falcon.Params{}, errors.New("this action needs id, the host group id")
		}
		quoted := make([]string, len(w.Targets))
		for i, id := range w.Targets {
			if !plainID(id) {
				return falcon.Params{}, fmt.Errorf("%q is not a device id", id)
			}
			quoted[i] = "'" + id + "'"
		}
		return falcon.Params{Query: url.Values{"action_name": {action}}, Body: map[string]any{
			"ids":               []string{w.ID},
			"action_parameters": []map[string]string{{"name": "filter", "value": "device_id:[" + strings.Join(quoted, ",") + "]"}},
		}}, nil
	}
}

// plainID reports whether id has only the characters Falcon ids use.
func plainID(id string) bool {
	return id != "" && strings.IndexFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) < 0
}

// allowlistRule sends the body as one containment allowlist rule, in the
// only context the API accepts.
func allowlistRule(withID bool) sender {
	send := entity("rules", withID, false)
	return func(w WriteCall) (falcon.Params, error) {
		p, err := send(w)
		if err == nil {
			p.Body.(map[string]any)["rules"].([]any)[0].(map[string]any)["context"] = "containment"
		}
		return p, err
	}
}

// cancelTaskExecution sends the execution id as the body's
// task_execution_id.
func cancelTaskExecution(w WriteCall) (falcon.Params, error) {
	if w.ID == "" {
		return falcon.Params{}, errors.New("this action needs id, the task execution to cancel")
	}
	return falcon.Params{Body: map[string]any{"task_execution_id": w.ID}}, nil
}
