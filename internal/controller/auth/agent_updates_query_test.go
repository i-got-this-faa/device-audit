package auth

import "testing"

func TestAgentUpdateQuery(t *testing.T) {
	for _, raw := range []string{"limit=0", "limit=201", "offset=-1", "offset=999999999999", "sort=reason", "state=current", "state=failed&state=manual", "unexpected=yes", "state=%zz", "offset="} {
		if _, ok := parseAgentUpdateQuery(raw); ok {
			t.Errorf("accepted %q", raw)
		}
	}
	if q, ok := parseAgentUpdateQuery(""); !ok || q != (AgentUpdateQuery{Limit: 200}) {
		t.Fatal(q)
	}
	if q, ok := parseAgentUpdateQuery("limit=10&offset=20&state=failed&sort=-version"); !ok || q != (AgentUpdateQuery{Limit: 10, Offset: 20, State: "failed", Sort: "-version"}) {
		t.Fatal(q)
	}
}
