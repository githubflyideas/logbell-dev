// Package health aggregates Logbell's own health checks for /healthz, probed by external monitoring such as Zabbix and Prometheus.
// The most dangerous monitoring failure is stopping unnoticed, so outsiders must be able to check it.
package health

import (
	"net/http"
	"time"
)

// Check is one health check.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Fatal  bool   `json:"-"`                // failure means unavailable overall (503), otherwise degraded
	Detail string `json:"detail,omitempty"` // no sensitive information
}

// Report summarises check results: ok / degraded / fail.
type Report struct {
	Status string    `json:"status"`
	Time   time.Time `json:"time"`
	Checks []Check   `json:"checks"`
}

// Evaluate derives the overall status from the checks.
func Evaluate(checks []Check, now time.Time) Report {
	st := "ok"
	for _, c := range checks {
		if !c.OK {
			if c.Fatal {
				st = "fail"
				break
			}
			st = "degraded"
		}
	}
	return Report{Status: st, Time: now, Checks: checks}
}

// HTTPStatus returns 503 when unavailable, so external monitoring can rely on the status code alone.
func (r Report) HTTPStatus() int {
	if r.Status == "fail" {
		return http.StatusServiceUnavailable
	}
	return http.StatusOK
}
