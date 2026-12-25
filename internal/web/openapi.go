package web

import "net/http"

// apiRoute is one route of the external API. The OpenAPI document is generated from this table, and tests check it entry by entry:
// routes in the table must really exist and answer wrong methods with 405 JSON, and the document must contain no route outside the table.
type apiRoute struct {
	Method  string
	Path    string
	Summary string
	Role    string // minimum role: "" = no login / viewer / operator / admin
}

var apiRoutes = []apiRoute{
	{"GET", "/healthz", "Health check (no login)", ""},
	{"GET", "/readyz", "Readiness probe (no login)", ""},
	{"GET", "/api/v1/version", "Product and API version (no login)", ""},
	{"GET", "/api/v1/openapi.json", "This OpenAPI document", "viewer"},
	{"POST", "/api/v1/login", "Log in (session cookie)", ""},
	{"POST", "/api/v1/logout", "Log out", "viewer"},
	{"GET", "/api/v1/me", "Current login identity", "viewer"},
	{"POST", "/api/v1/password", "Change your own password", "viewer"},
	{"GET", "/api/v1/archive", "Log archive overview: directory, days covered, usage, free disk, database retention days", "viewer"},
	{"GET", "/api/v1/stats", "Last-60-minutes statistics and ingestion counters", "viewer"},
	{"GET", "/api/v1/alerts", "Recent alerts (in memory)", "viewer"},
	{"GET", "/api/v1/alerts/history", "Query historical alerts: from,to,q,host,before,limit", "viewer"},
	{"GET", "/api/v1/handling", "Alert handling state: active acks and maintenance windows", "viewer"},
	{"POST", "/api/v1/alerts/ack", "Acknowledge an alert event (rule+key, optional since = latest card time to cover, omitted = most recent alert): by default all current cards of the same rule+key at or before since are acknowledged and later firings still notify; silence_minutes>0 explicitly holds repeat notifications; permanent:true holds every firing until manually unacked (recovery does not clear it)", "operator"},
	{"POST", "/api/v1/alerts/ack/batch", "Acknowledge many alert events at once (items of rule+key+since, at most 500, duplicates merged keeping the latest since): same defaults as the single ack, each item clears all current cards of its rule+key, no silence unless silence_minutes>0, permanent:true holds every firing", "operator"},
	{"DELETE", "/api/v1/alerts/ack", "Cancel an ack: rule,key", "operator"},
	{"GET", "/api/v1/incidents", "List stateful incidents (state=active|firing|acked|resolved, since=RFC 3339 time, limit) with MTTA/MTTR stats and digest telemetry", "viewer"},
	{"POST", "/api/v1/incidents/{id}/ack", "Acknowledge an active incident by ID (comment, silence_minutes/hours/until, permanent)", "operator"},
	{"POST", "/api/v1/incidents/{id}/resolve", "Manually resolve an active incident by ID", "operator"},
	{"GET", "/api/v1/notify/digest", "Get alert storm digest toggle, windows, and flood-reduction stats", "admin"},
	{"PUT", "/api/v1/notify/digest", "Update and hot-apply alert storm digest toggle and windows", "admin"},
	{"GET", "/api/v1/notify/log", "Delivery log: the notifications sent, newest first, with the outcome for each channel, and those still being collected: from,to,q,host,rule,channel,state=ok|failed|sending,before,limit; names=1 adds the devices, rules and channels to choose from", "admin"},
	{"GET", "/api/v1/notify/log/{id}", "One notification with its messages as they were sent", "admin"},
	{"GET", "/api/v1/notify/log/alerts", "The alerts folded into one notification: push=id, or waiting=group for one still being collected; q,before,limit", "admin"},
	{"POST", "/api/v1/notify/resend", "Send a notification again to one of its channels that did not get it: id, channel (its n there)", "admin"},
	{"POST", "/api/v1/mutes", "Create a maintenance window / mute: give at least one of rule, host; to mute everything write all:true (empty is never taken as everything). During the window alerts are recorded and marked but not notified", "operator"},
	{"DELETE", "/api/v1/mutes", "End a maintenance window early: id", "operator"},
	{"GET", "/api/v1/logs", "Query historical logs: from,to,q,host,max_severity,event,rule,before,limit", "viewer"},
	{"GET", "/api/v1/stream", "Live log SSE stream", "viewer"},
	{"GET", "/api/v1/catalog", "Event catalogue and rule operators", "viewer"},
	{"GET", "/api/v1/kb", "Vendor knowledge base search: vendor,q,limit", "viewer"},
	{"GET", "/api/v1/kb/explain", "Explain one raw log line against the vendor knowledge base: line", "viewer"},
	{"GET", "/api/v1/health", "Health check details", "viewer"},
	{"GET", "/api/v1/inputs", "Ingestion method status", "viewer"},
	{"GET", "/api/v1/syslog-tls", "Syslog over TLS settings", "viewer"},
	{"PUT", "/api/v1/syslog-tls", "Change Syslog over TLS settings (takes effect after restart)", "admin"},
	{"GET", "/api/v1/file-watch", "Local rsyslog file-watch configuration and status", "viewer"},
	{"PUT", "/api/v1/file-watch", "Change local rsyslog file-watch configuration (takes effect immediately)", "admin"},
	{"GET", "/api/v1/unrecognized", "Unrecognized log statistics", "viewer"},
	{"DELETE", "/api/v1/unrecognized", "Clear unrecognized log statistics", "operator"},
	{"GET", "/api/v1/rules", "Log rule list, with its revision in ETag", "viewer"},
	{"PUT", "/api/v1/rules", "Replace all log rules (takes effect on save). Send the ETag of the list you read as If-Match: 412 stale_revision then protects changes made by someone else since", "operator"},
	{"POST", "/api/v1/rules/test", "Test-fire rules against a sample log line", "operator"},
	{"POST", "/api/v1/rules/preview", "What a rule would do before it is saved: alerts over the last 24 hours, saved rules that do the same", "operator"},
	{"POST", "/api/v1/rules/summary", "Put one rule logic into plain words (editor explanation)", "operator"},
	{"GET", "/api/v1/sources", "Log source list and silence state", "viewer"},
	{"PUT", "/api/v1/sources", "Set source silence thresholds (off by default; 0 or -1 = off, minutes = opt in to an info-only record, never pushed)", "operator"},
	{"GET", "/api/v1/rules/templates", "Common rule templates (with descriptions and sample logs)", "viewer"},
	{"GET", "/api/v1/rules/health", "Rule health: last match/fire, 7-day counts, status flags", "viewer"},
	{"POST", "/api/v1/rules/suggest", "Split one log line (line) into tickable candidate conditions: device, module, event, fields, keywords", "operator"},
	{"POST", "/api/v1/rules/backtest", "Backtest rules against historical logs (hours 1/24/168, scanning at most 100,000 entries)", "operator"},
	{"GET", "/api/v1/notify/types", "Notification channel type catalogue (62 types with fields)", "admin"},
	{"GET", "/api/v1/notify", "Notification channel list (credentials masked, with delivery status and its revision in ETag)", "admin"},
	{"PUT", "/api/v1/notify", "Replace all notification channels; masked credentials keep the saved ones. If-Match as for rules", "admin"},
	{"POST", "/api/v1/notify/test", "Send a test notification", "admin"},
	{"GET", "/api/v1/notify/status", "Notification channel delivery status", "admin"},
	{"GET", "/api/v1/users", "Account list", "admin"},
	{"POST", "/api/v1/users", "Create an account", "admin"},
	{"PUT", "/api/v1/users", "Change account role / disable / reset password", "admin"},
	{"DELETE", "/api/v1/users", "Delete an account: name", "admin"},
	{"GET", "/api/v1/audit", "Recent audit records", "admin"},
	{"GET", "/api/v1/audit/verify", "Verify the audit hash chain", "admin"},
	{"GET", "/api/v1/syslog-addr", "Saved syslog listen address", "viewer"},
	{"PUT", "/api/v1/syslog-addr", "Change the syslog listen address (takes effect after restart)", "admin"},
	{"GET", "/api/v1/web-tls", "Web HTTPS settings and current certificate summary (mode: off/self/upload/acme, including locked)", "admin"},
	{"PUT", "/api/v1/web-tls", "Change Web HTTPS settings (same-port hot switch, immediate; upload may carry cert_pem/key_pem)", "admin"},
	{"GET", "/api/v1/web-tls/cert", "Download the current web certificate PEM (to import as trusted)", "admin"},
	{"GET", "/api/v1/portmon", "SNMP probe devices (community and v3 passwords masked), live rates, how often each port is read at the moment (every_sec) and when the device is polled next", "admin"},
	{"PUT", "/api/v1/portmon", "Replace SNMP probe configuration (masked secrets keep the saved ones); a port with paused:true keeps its settings but is not polled and does not alert until resumed; interval_sec of a port (10 to 3600, 0 = that of the device) is how often it is read; quick_confirm rechecks trouble every 10 seconds; alert_unreachable raises an alert when the device does not answer. If-Match as for rules", "admin"},
	{"POST", "/api/v1/portmon/discover", "Discover switch interfaces via SNMPv2c/v3 (addr, port default 161, community, or v3 user/auth/priv when a username is given, optional id)", "admin"},
	{"GET", "/api/v1/backup", "Download a settings backup (including accounts and SNMP devices)", "admin"},
	{"POST", "/api/v1/restore", "Restore from a backup", "admin"},
}

// openapi returns the machine-readable API description (OpenAPI 3.0.3).
// Auth: session cookie (account login); writes also need the X-CSRF-Token header.
// Unified error format: {"error":{"code":"stable error code","message":"explanation"}}; wrong method gets 405.
func (s *Server) openapi(w http.ResponseWriter, r *http.Request) {
	paths := map[string]any{}
	for _, rt := range apiRoutes {
		ops, _ := paths[rt.Path].(map[string]any)
		if ops == nil {
			ops = map[string]any{}
			paths[rt.Path] = ops
		}
		ops[lower(rt.Method)] = map[string]any{
			"summary":    rt.Summary,
			"x-min-role": rt.Role,
			"responses": map[string]any{
				"200": map[string]any{"description": "Success, JSON (except /api/v1/stream)"},
				"400": errResp("Invalid request (validation_failed / invalid_json)"),
				"401": errResp("Not logged in or session expired (not_logged_in)"),
				"403": errResp("Insufficient permission (permission_denied)"),
				"404": errResp("Endpoint does not exist (not_found)"),
				"405": errResp("Method not supported (method_not_allowed)"),
				"412": errResp("The list changed since it was read; only when If-Match was sent (stale_revision)"),
				"500": errResp("Internal error (internal_error)"),
			},
		}
	}
	writeJSON(w, map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{"title": "Logbell API", "version": APIVersion,
			"description": "Versioned API under /api/v1/*. Fields are snake_case. Errors are uniformly {\"error\":{\"code\":stable error code,\"message\":explanation}}."},
		"paths": paths,
		"components": map[string]any{"securitySchemes": map[string]any{
			"cookieAuth": map[string]any{"type": "apiKey", "in": "cookie", "name": cookieName,
				"description": "Web session; writes also need the X-CSRF-Token header"},
		}},
	})
}

func errResp(desc string) map[string]any {
	return map[string]any{"description": desc, "content": map[string]any{
		"application/json": map[string]any{"schema": map[string]any{
			"type": "object",
			"properties": map[string]any{"error": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"code":    map[string]any{"type": "string"},
					"message": map[string]any{"type": "string"},
				},
				"required": []string{"code", "message"},
			}},
			"required": []string{"error"},
		}},
	}}
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
