package s2.actions.delivery_test

import rego.v1

import data.s2.actions.delivery

actor(id, roles) := {"id": id, "type": "user", "roles": roles, "tenant_id": "00000000-0000-0000-0000-000000000001"}

hub := object.union(actor("hub-sa", ["operator", "viewer", "delivery-hub"]), {"type": "service"})

alice := actor("alice", ["operator", "viewer"])

bob := actor("bob", ["approver", "viewer"])

req(name, who, stage, by, approval) := {
	"stage": stage,
	"actor": who,
	"requested_by": by,
	"action": {"api_name": name, "version": 1, "requires_approval": approval, "agent_access": "propose"},
	"parameters": {},
	"target": null,
}

allowed(i) if delivery.allow with input as i

test_operator_requests_a_rollout if allowed(req("requestRollout", alice, "request", "alice", true))

test_a_different_approver_approves if allowed(req("requestRollout", bob, "approval", "alice", true))

test_requester_cannot_approve if not allowed(req("requestRollout", object.union(alice, {"roles": ["operator", "approver"]}), "approval", "alice", true))

test_hub_cannot_request_a_rollout if not allowed(req("requestRollout", hub, "request", "hub-sa", true))

test_hub_cannot_approve if {
	h := object.union(hub, {"roles": ["operator", "approver", "delivery-hub"]})
	not allowed(req("requestRollout", h, "approval", "alice", true))
}

test_hub_reports_state if allowed(req("reportNodeState", hub, "request", "hub-sa", false))

test_hub_anchors_audit if allowed(req("anchorAudit", hub, "request", "hub-sa", false))

test_operator_cannot_report_state if not allowed(req("reportNodeState", alice, "request", "alice", false))

test_operator_cannot_register_a_release if not allowed(req("registerRelease", alice, "request", "alice", false))

test_operator_cannot_move_the_anchor if not allowed(req("anchorAudit", alice, "request", "alice", false))

test_unknown_action_denied if not allowed(req("groundDrone", alice, "request", "alice", false))

test_viewer_cannot_request if not allowed(req("requestRollout", actor("v", ["viewer"]), "request", "v", true))
