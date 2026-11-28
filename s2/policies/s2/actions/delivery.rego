# S.1apo's fleet-delivery actions (s2/ontologies/fleet-delivery/pack.yaml).
#
# Installed into S2's policies by `make s2-install` in S.1apo, beside common.rego,
# which it builds on: an operator requests, a different approver approves.
#
#   requestRollout  people (and agents, propose only). Never the hub: the hub
#                   carries out approved requests and must not be able to make one.
#   the rest        the hub only: the caller must hold delivery-hub, a role only
#                   the hub's service account has.
package s2.actions.delivery

import rego.v1

import data.s2.actions.common

hub_actions := {"enrolNode", "reportNodeState", "registerRelease", "openAuditAnchor", "anchorAudit"}

known_action if input.action.api_name in hub_actions

known_action if input.action.api_name == "requestRollout"

is_hub if common.has_role("delivery-hub")

deny contains reason if some reason in common.deny

deny contains sprintf("%s is not a fleet-delivery action", [input.action.api_name]) if not known_action

deny contains sprintf("only the delivery hub may run %s", [input.action.api_name]) if {
	input.action.api_name in hub_actions
	not is_hub
}

deny contains "the delivery hub carries out rollout requests; it may not make one" if {
	input.action.api_name == "requestRollout"
	is_hub
}

deny contains "the delivery hub may not approve anything" if {
	input.stage == "approval"
	is_hub
}

default allow := false

allow if {
	common.well_formed
	count(deny) == 0
}
