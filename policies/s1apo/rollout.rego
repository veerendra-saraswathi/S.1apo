# Whether a node may be handed a release now.
#
# The hub asks data.s1apo.rollout.decision twice: when an operator sets a
# node's desired release (a deny refuses it outright), and on every check-in
# until the node runs it (a hold keeps the release back, and the node keeps
# what it runs). The hub hands the release over only when both lists are empty.
#
#   deny  never, for this release on this node: fix the release or the site
#   hold  not yet: wait, or (for some holds) override with a recorded reason
#
# Input, built by the hub:
#   node      {id, os, arch}
#   release   {name, version, digest, commit, dirty, build_record, contracts}
#   current   what the node runs now, {name, version, digest}, or null
#   facts     what the node's gateway last heard, {read_at, error, vehicles:
#             [{object_key, armed, system_state, last_heartbeat}]}, or null
#   site      {environment, contracts, require_build_record, max_fact_age_s,
#             maintenance_windows: [{days: ["Mon", ...], start: "HH:MM", end: "HH:MM"}]} (UTC)
#   override  {by, reason, lift: [hold codes]}, or null
#   now       RFC 3339
package s1apo.rollout

import rego.v1

# Holds an operator may lift with a reason. An armed vehicle is not among
# them: nothing overrides stopping the gateway of a drone that is flying.
overridable := {"vehicle_state_unknown", "vehicle_contact_lost_armed", "outside_maintenance_window"}

decision := {"deny": deny, "hold": [h | some h in raw_hold; not lifted(h.code)]}

lifted(code) if {
	code in overridable
	code in input.override.lift
	trim_space(input.override.reason) != ""
}

now_ns := time.parse_rfc3339_ns(input.now)

max_age_ns := object.get(input.site, "max_fact_age_s", 10) * 1000000000

# ---------------------------------------------------------------- deny

deny contains {"code": "contract_unsupported", "msg": sprintf("%s %s speaks %s, which this site does not serve", [input.release.name, input.release.version, c])} if {
	some c in object.get(input.release, "contracts", [])
	not c in object.get(input.site, "contracts", [])
}

deny contains {"code": "dirty_build", "msg": sprintf("%s %s was built from uncommitted changes; production takes only clean builds", [input.release.name, input.release.version])} if {
	input.site.environment == "production"
	input.release.dirty
}

deny contains {"code": "no_build_record", "msg": sprintf("%s %s has no build record, and this site requires one", [input.release.name, input.release.version])} if {
	input.site.require_build_record
	object.get(input.release, "build_record", "") == ""
}

# ---------------------------------------------------------------- hold

# Vehicle rules apply only when something runs that the change would stop.
replacing if input.current != null

raw_hold contains {"code": "vehicle_armed", "msg": sprintf("%s is armed: the gateway is not stopped while a vehicle it serves may be flying", [v.object_key])} if {
	replacing
	some v in input.facts.vehicles
	v.armed
	fresh(v)
}

raw_hold contains {"code": "vehicle_contact_lost_armed", "msg": sprintf("%s was armed when last heard, %ds ago", [v.object_key, age_s(v)])} if {
	replacing
	some v in input.facts.vehicles
	v.armed
	not fresh(v)
}

raw_hold contains {"code": "vehicle_state_unknown", "msg": "no vehicle state from the node's gateway"} if {
	replacing
	input.facts == null
}

raw_hold contains {"code": "vehicle_state_unknown", "msg": sprintf("the node could not read its gateway's vehicle state: %s", [facts_error])} if {
	replacing
	facts_error != ""
}

raw_hold contains {"code": "vehicle_state_unknown", "msg": sprintf("the node's vehicle state is %ds old", [round((now_ns - time.parse_rfc3339_ns(input.facts.read_at)) / 1000000000)])} if {
	replacing
	facts_error == ""
	now_ns - time.parse_rfc3339_ns(input.facts.read_at) > max_age_ns
}

# Facts without an error field count as read cleanly; null facts have none.
facts_error := object.get(input.facts, "error", "") if input.facts != null

raw_hold contains {"code": "outside_maintenance_window", "msg": sprintf("%s is outside every maintenance window", [input.now])} if {
	count(object.get(input.site, "maintenance_windows", [])) > 0
	not in_window
}

fresh(v) if now_ns - time.parse_rfc3339_ns(v.last_heartbeat) <= max_age_ns

age_s(v) := round((now_ns - time.parse_rfc3339_ns(v.last_heartbeat)) / 1000000000)

days := ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

# time.weekday gives "Monday" etc.; windows use the first three letters.
today := substring(time.weekday(now_ns), 0, 3)

minute_of_day := (time.clock(now_ns)[0] * 60) + time.clock(now_ns)[1]

minutes(hhmm) := (to_number(split(hhmm, ":")[0]) * 60) + to_number(split(hhmm, ":")[1])

in_window if {
	some w in input.site.maintenance_windows
	today in w.days
	minutes(w.start) <= minute_of_day
	minute_of_day < minutes(w.end)
}

# A window that crosses midnight, e.g. 22:00-02:00: the late part counts for
# the day listed, the early part for the day after it.
in_window if {
	some w in input.site.maintenance_windows
	minutes(w.start) > minutes(w.end)
	today in w.days
	minute_of_day >= minutes(w.start)
}

in_window if {
	some w in input.site.maintenance_windows
	minutes(w.start) > minutes(w.end)
	some i, d in days
	d in w.days
	today == days[(i + 1) % 7]
	minute_of_day < minutes(w.end)
}
