package tools

var permissionBrief = []string{"id", "display_name", "description", "permission_group_id", "type"}

var idpRuleBrief = []string{"_id", "name", "enabled", "simulationMode", "ruleAction.action", "templateId"}

const idpMutationHelp = "; params mutation (the name), body its input object, e.g. {entityQuery: {samAccountNames: [\"jdoe\"], domains: [\"CORP.TLD\"]}}. " +
	"Query __schema or __type(name: \"<Input type>\") with investigate_entity for the input's fields. Entity queries must match at most 1000 entities."

var identityTools = []Tool{
	{Name: "falcon_identity", Group: "identity", Title: "Identity Protection",
		Description: "Falcon Identity Protection: users, endpoints and service accounts, their risk, and authentication activity, through its GraphQL API; and its policy rules.",
		Actions: []Action{
			{Name: "investigate_entity", Help: "run a GraphQL query document (query, optional variables), e.g. " +
				"{entities(types: [USER], first: 5) {nodes {primaryDisplayName riskScore}}}. Mutations are refused: use triage or tune.",
				Kind: Custom, Op: graphqlOp, Run: identityQuery, Inputs: []string{"query", "variables"}},
			{Name: "triage", Help: "run an Identity GraphQL mutation: addCommentToIncident, setIncidentState, addEntitiesToWatchList, removeEntitiesFromWatchList, markEntities or unmarkEntities" + idpMutationHelp,
				Kind: Write, Capability: "triage", Op: graphqlOp, Inputs: []string{"body"}, Params: []string{"mutation"}, Send: identityMutation("triage")},
			{Name: "tune", Help: "run an Identity GraphQL mutation that changes what is flagged: classifyUserEntities, classifyEndpointEntities, add/remove/clearUserEntityAuthorizers, add/removeManualAssociations, setEntityLinkedAccounts, add/removeFromTrafficInspectionExclusionList" + idpMutationHelp,
				Kind: Write, Capability: "detection-remove", Op: graphqlOp, Inputs: []string{"body"}, Params: []string{"mutation"}, Send: identityMutation("detection-remove")},

			{Name: "search_rules", Help: "Identity policy rules; params enabled, simulation_mode (true|false), name. Not paged: every match comes back.", Kind: Search, NoFilter: true,
				Op: "get_policy_rules_query", Hydrate: "get_policy_rules", Params: []string{"enabled", "simulation_mode", "name"}, Brief: idpRuleBrief},
			{Name: "get_rules", Help: "full Identity policy rules by id (ids): conditions, action, notifications.", Kind: Get, Op: "get_policy_rules"},
			// Rules gate access (block, MFA, allow), like firewall rule groups.
			{Name: "create_rule", Help: "create an Identity policy rule; body is the creation format, which is not what get_rules returns: " + idpRuleFormat + ". " +
				"Falcon has no rule update: to change a rule (e.g. simulationMode false to enforce), get it, create the changed copy in the creation format, then delete_rules the old one.",
				Kind: Write, Capability: "fleet-config", Op: "post_policy_rules", Inputs: []string{"body"}, Brief: idpRuleBrief, Send: idpRuleCreate},
			{Name: "delete_rules", Help: "delete Identity policy rules by id (ids).",
				Kind: Write, Capability: "fleet-config", Op: "delete_policy_rules", Target: TargetIDs, MaxIDs: maxQueryIDs, Send: deleteIDs(false)},
		}},
	{Name: "falcon_permission", Group: "identity", Title: "Console permissions",
		Description: "The Falcon console's permissions, the roles that grant them and their permission groups. Read-only: user and role administration is not available.",
		Actions: []Action{
			{Name: "search_permissions", Help: "every console permission.", Kind: Search, NoFilter: true,
				Op: "queriesPermissionsV1", Hydrate: "entitiesPermissionsGETV1", IDs: "body:ids", Brief: permissionBrief},
			{Name: "get_permissions", Help: "permissions by id (ids).", Kind: Get, Op: "entitiesPermissionsGETV1", IDs: "body:ids"},
			{Name: "search_role_permissions", Help: "the permissions role id grants.", Kind: Search, NoFilter: true,
				Op: "entitiesRolePermissionsV1", Param: "id", Hydrate: "entitiesPermissionsGETV1", IDs: "body:ids", Brief: permissionBrief},
			{Name: "get_permission_groups", Help: "permission groups by id (ids: the permission_group_id of permissions).", Kind: Get, Op: "entitiesPermissionGroupsGETV1", IDs: "body:ids"},
		}},
}
