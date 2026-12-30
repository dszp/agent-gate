package ghscope

import "strings"

// Class says which kind of request may hold a permission.
type Class int

const (
	Never      Class = iota // no token holds it
	ChangeOnly              // a per-change request only
	Project                 // a project scope or a per-change request
	Unknown                 // named in no list, so refused
)

// The lists are allow-lists: a permission GitHub adds later is Unknown until
// it is named here. Names follow the app-permissions schema in GitHub's REST
// API description.
var classes = func() map[string]Class {
	m := map[string]Class{}
	add := func(c Class, names ...string) {
		for _, n := range names {
			m[n] = c
		}
	}
	// Repository permissions that change who can do what, delete
	// repositories or replace credentials.
	add(Never, "administration", "secrets")
	// Every organization-level (and enterprise-level) permission. A compiled
	// set, since not all of them carry an organization_ prefix.
	add(Never,
		"custom_properties_for_organizations",
		"enterprise_custom_properties_for_organizations",
		"members",
		"organization_administration",
		"organization_announcement_banners",
		"organization_copilot_agent_settings",
		"organization_copilot_requests",
		"organization_copilot_seat_management",
		"organization_custom_org_roles",
		"organization_custom_properties",
		"organization_custom_roles",
		"organization_events",
		"organization_external_properties_for_repos",
		"organization_hooks",
		"organization_packages",
		"organization_personal_access_token_requests",
		"organization_personal_access_tokens",
		"organization_plan",
		"organization_projects",
		"organization_secrets",
		"organization_self_hosted_runners",
		"organization_user_blocking",
		"team_discussions",
	)
	// Each runs code with repository secrets or changes where it runs.
	add(ChangeOnly, "actions", "environments", "workflows")
	add(Project, "checks", "contents", "deployments", "issues", "metadata", "pull_requests", "statuses")
	return m
}()

// ClassOf returns the class of a permission name. "actions" is ChangeOnly by
// name; ForProject still lets a project scope hold it at read.
func ClassOf(perm string) Class {
	if c, ok := classes[strings.ToLower(perm)]; ok {
		return c
	}
	return Unknown
}

func perChange(perm, level string) bool {
	return ClassOf(perm) == ChangeOnly && !(strings.ToLower(perm) == "actions" && level == levelRead)
}
