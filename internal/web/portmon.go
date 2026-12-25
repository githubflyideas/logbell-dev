package web

import (
	"context"
	"net/http"
	"time"

	"github.com/githubflyideas/logbell/internal/portmon"
)

func (s *Server) getPortMon(w http.ResponseWriter, r *http.Request) {
	if s.PortMon == nil {
		writeJSON(w, []portmon.DeviceStatus{})
		return
	}
	list := s.PortMon.Snapshot()
	w.Header().Set("ETag", s.portsTag(list))
	writeJSON(w, list)
}

// portsTag identifies the saved configuration, without the live figures around it.
func (s *Server) portsTag(list []portmon.DeviceStatus) string {
	return s.revisions.tag(portConfigs(list))
}

func portConfigs(list []portmon.DeviceStatus) []portmon.DeviceConfig {
	out := make([]portmon.DeviceConfig, len(list))
	for i := range list {
		out[i] = list[i].DeviceConfig
	}
	return out
}

func (s *Server) putPortMon(w http.ResponseWriter, r *http.Request) {
	if s.PortMon == nil {
		httpErr(w, "port traffic monitoring is not initialized")
		return
	}
	var devs []portmon.DeviceConfig
	if !decode(w, r, &devs) {
		return
	}
	s.portsMu.Lock()
	defer s.portsMu.Unlock()
	if !s.revisions.current(w, r, portConfigs(s.PortMon.Snapshot())) {
		return
	}
	if err := s.PortMon.Save(devs); err != nil {
		httpErr(w, err.Error())
		return
	}
	list := s.PortMon.Snapshot()
	w.Header().Set("ETag", s.portsTag(list))
	writeJSON(w, list)
}

func (s *Server) discoverPortMon(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string `json:"id"`
		Addr string `json:"addr"`
		Port int    `json:"port,omitempty"` // SNMP UDP port, 0 = 161
		portmon.Credentials
	}
	if !decode(w, r, &req) {
		return
	}
	cred := req.Credentials
	if s.PortMon != nil {
		cred = s.PortMon.ResolveCredentials(req.ID, req.Addr, req.Port, req.Credentials)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second) // a 300-interface chassis walks ~90 bulk requests; slow agents need the room
	defer cancel()
	endpoint, err := portmon.Endpoint(req.Addr, req.Port)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	ports, err := portmon.DiscoverPortsAuth(ctx, endpoint, cred, 3*time.Second)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ports": ports})
}
