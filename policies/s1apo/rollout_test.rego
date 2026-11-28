package s1apo.rollout_test

import rego.v1

import data.s1apo.rollout

now := "2026-11-30T10:00:00Z" # a Monday

base := {
	"node": {"id": "node-1", "os": "linux", "arch": "amd64"},
	"release": {"name": "mavlink-gateway", "version": "0.2.0", "digest": "sha256:x", "commit": "c", "dirty": false, "build_record": "", "contracts": ["telemetry/v1"]},
	"current": {"name": "mavlink-gateway", "version": "0.1.0", "digest": "sha256:y"},
	"facts": {"read_at": "2026-11-30T09:59:58Z", "error": "", "vehicles": [{"object_key": "DRN-0001", "armed": false, "system_state": "STANDBY", "last_heartbeat": "2026-11-30T09:59:58Z"}]},
	"site": {"environment": "development", "contracts": ["telemetry/v1"], "require_build_record": false, "max_fact_age_s": 10, "maintenance_windows": []},
	"override": null,
	"now": now,
}

codes(kind, d) := {x.code | some x in d[kind]}

decide(inp) := d if {
	d := rollout.decision with input as inp
}

armed := json.patch(base, [{"op": "replace", "path": "/facts/vehicles/0/armed", "value": true}])

test_landed_vehicle_goes_ahead if {
	d := decide(base)
	count(d.deny) == 0
	count(d.hold) == 0
}

test_armed_vehicle_holds if {
	codes("hold", decide(armed)) == {"vehicle_armed"}
}

test_armed_hold_cannot_be_overridden if {
	inp := json.patch(armed, [{"op": "replace", "path": "/override", "value": {"by": "operator:a", "reason": "urgent", "lift": ["vehicle_armed", "vehicle_state_unknown"]}}])
	codes("hold", decide(inp)) == {"vehicle_armed"}
}

test_first_install_has_nothing_to_stop if {
	inp := json.patch(armed, [{"op": "replace", "path": "/current", "value": null}, {"op": "replace", "path": "/facts", "value": null}])
	count(decide(inp).hold) == 0
}

test_no_facts_holds if {
	codes("hold", decide(json.patch(base, [{"op": "replace", "path": "/facts", "value": null}]))) == {"vehicle_state_unknown"}
}

test_unreadable_gateway_holds if {
	inp := json.patch(base, [{"op": "replace", "path": "/facts/error", "value": "connection refused"}])
	codes("hold", decide(inp)) == {"vehicle_state_unknown"}
}

test_old_facts_hold if {
	inp := json.patch(base, [{"op": "replace", "path": "/facts/read_at", "value": "2026-11-30T09:59:00Z"}])
	codes("hold", decide(inp)) == {"vehicle_state_unknown"}
}

test_unknown_state_lifted_with_a_reason if {
	inp := json.patch(base, [
		{"op": "replace", "path": "/facts/error", "value": "connection refused"},
		{"op": "replace", "path": "/override", "value": {"by": "operator:a", "reason": "the gateway is crash-looping; this release fixes it", "lift": ["vehicle_state_unknown"]}},
	])
	count(decide(inp).hold) == 0
}

test_override_without_a_reason_lifts_nothing if {
	inp := json.patch(base, [
		{"op": "replace", "path": "/facts/error", "value": "connection refused"},
		{"op": "replace", "path": "/override", "value": {"by": "operator:a", "reason": "  ", "lift": ["vehicle_state_unknown"]}},
	])
	codes("hold", decide(inp)) == {"vehicle_state_unknown"}
}

test_silent_drone_last_seen_armed_holds if {
	inp := json.patch(armed, [{"op": "replace", "path": "/facts/vehicles/0/last_heartbeat", "value": "2026-11-30T09:58:00Z"}])
	codes("hold", decide(inp)) == {"vehicle_contact_lost_armed"}
}

test_silent_drone_last_seen_disarmed_is_fine if {
	inp := json.patch(base, [{"op": "replace", "path": "/facts/vehicles/0/last_heartbeat", "value": "2026-11-30T08:00:00Z"}])
	count(decide(inp).hold) == 0
}

# Window tests move the clock, so they run with nothing to replace: only the
# window rules apply.
window(days, start, end) := json.patch(base, [
	{"op": "replace", "path": "/site/maintenance_windows", "value": [{"days": days, "start": start, "end": end}]},
	{"op": "replace", "path": "/current", "value": null},
])

test_inside_window if count(decide(window(["Mon"], "09:00", "11:00")).hold) == 0

test_window_applies_to_a_first_install if {
	# Nothing to stop, but the window still holds: it is about the site's people, not the gateway.
	codes("hold", decide(window(["Mon"], "11:00", "12:00"))) == {"outside_maintenance_window"}
}

test_outside_window_holds if codes("hold", decide(window(["Mon"], "11:00", "12:00"))) == {"outside_maintenance_window"}

test_other_day_holds if codes("hold", decide(window(["Tue"], "09:00", "11:00"))) == {"outside_maintenance_window"}

test_window_end_is_exclusive if codes("hold", decide(window(["Mon"], "08:00", "10:00"))) == {"outside_maintenance_window"}

test_window_across_midnight_early_part if {
	# Sunday 22:00 to Monday 02:00; it is Monday 01:30.
	inp := json.patch(window(["Sun"], "22:00", "02:00"), [{"op": "replace", "path": "/now", "value": "2026-11-30T01:30:00Z"}])
	count(decide(inp).hold) == 0
}

test_window_across_midnight_late_part if {
	inp := json.patch(window(["Mon"], "22:00", "02:00"), [{"op": "replace", "path": "/now", "value": "2026-11-30T23:00:00Z"}])
	count(decide(inp).hold) == 0
}

test_missing_contract_denies if {
	inp := json.patch(base, [{"op": "replace", "path": "/site/contracts", "value": []}])
	codes("deny", decide(inp)) == {"contract_unsupported"}
}

test_dirty_build_denied_in_production if {
	inp := json.patch(base, [{"op": "replace", "path": "/release/dirty", "value": true}, {"op": "replace", "path": "/site/environment", "value": "production"}])
	codes("deny", decide(inp)) == {"dirty_build"}
}

test_dirty_build_allowed_in_development if {
	count(decide(json.patch(base, [{"op": "replace", "path": "/release/dirty", "value": true}])).deny) == 0
}

test_build_record_required if {
	inp := json.patch(base, [{"op": "replace", "path": "/site/require_build_record", "value": true}])
	codes("deny", decide(inp)) == {"no_build_record"}
	inp2 := json.patch(inp, [{"op": "replace", "path": "/release/build_record", "value": "BLD-GW-e4eee545ac21"}])
	count(decide(inp2).deny) == 0
}
