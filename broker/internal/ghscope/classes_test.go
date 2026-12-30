package ghscope_test

import (
	"testing"

	"github.com/dszp/agent-gate/broker/internal/ghscope"
)

func TestClasses(t *testing.T) {
	want := map[ghscope.Class][]string{
		ghscope.Never: {
			"administration", "secrets", "members", "team_discussions",
			"custom_properties_for_organizations",
			"enterprise_custom_properties_for_organizations",
			"organization_administration", "organization_announcement_banners",
			"organization_copilot_agent_settings", "organization_copilot_requests",
			"organization_copilot_seat_management", "organization_custom_org_roles",
			"organization_custom_properties", "organization_custom_roles",
			"organization_events", "organization_external_properties_for_repos",
			"organization_hooks", "organization_packages",
			"organization_personal_access_token_requests",
			"organization_personal_access_tokens", "organization_plan",
			"organization_projects", "organization_secrets",
			"organization_self_hosted_runners", "organization_user_blocking",
		},
		ghscope.ChangeOnly: {"workflows", "environments", "actions"},
		ghscope.Project: {
			"contents", "pull_requests", "issues", "checks", "statuses",
			"deployments", "metadata",
		},
		ghscope.Unknown: {
			"repository_hooks", "pages", "dependabot_secrets", "codespaces_secrets",
			// membership is a compiled set, not a prefix test
			"organization_something_new", "something_new", "",
		},
	}
	for class, names := range want {
		for _, n := range names {
			if got := ghscope.ClassOf(n); got != class {
				t.Errorf("ClassOf(%q) = %d, want %d", n, got, class)
			}
		}
	}
}
