package server

import (
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/SameerEmVi/emvi/db"
)

// =====================================================================
// GET /api/companies/{id}/map
//
// Returns the full "target map" for one company: a connected tree that
// walks root domain -> subdomains -> resolved IPs -> services (URLs) ->
// endpoints -> parameters, plus summary counts. It reads every asset for
// the company once (QueryByCompany with no limit) and assembles the tree
// in memory; it adds no new database query.
// =====================================================================

// MapParam is one request parameter on an endpoint.
type MapParam struct {
	Location string `json:"location,omitempty"`
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
}

// MapEndpoint is one URL + method + its parameters.
type MapEndpoint struct {
	ID         int64      `json:"id"`
	URL        string     `json:"url"`
	Method     string     `json:"method,omitempty"`
	StatusCode *int       `json:"status_code,omitempty"`
	Params     []MapParam `json:"params,omitempty"`
}

// MapService is an HTTP(S) service / origin, with the endpoints under it.
type MapService struct {
	ID           int64          `json:"id"`
	URL          string         `json:"url"`
	Port         *int           `json:"port,omitempty"`
	StatusCode   *int           `json:"status_code,omitempty"`
	ServiceType  string         `json:"service_type,omitempty"`
	ServiceName  string         `json:"service_name,omitempty"`
	PageTitle    string         `json:"page_title,omitempty"`
	Technologies []string       `json:"technologies,omitempty"`
	Endpoints    []*MapEndpoint `json:"endpoints,omitempty"`
}

// MapHost is a single hostname (an apex root or a subdomain) with its
// resolved IPs, services and any endpoints not matched to a service.
type MapHost struct {
	ID         int64          `json:"id,omitempty"`
	Host       string         `json:"host"`
	IsApex     bool           `json:"is_apex,omitempty"`
	RecordType string         `json:"record_type,omitempty"`
	IPs        []string       `json:"ips,omitempty"`
	Services   []*MapService  `json:"services,omitempty"`
	Endpoints  []*MapEndpoint `json:"endpoints,omitempty"`
}

// MapRoot is a root domain and every host that belongs to it.
type MapRoot struct {
	Domain string     `json:"domain"`
	Hosts  []*MapHost `json:"hosts"`
}

// MapStats are the headline totals for the target.
type MapStats struct {
	RootDomains int `json:"root_domains"`
	Subdomains  int `json:"subdomains"`
	Hosts       int `json:"hosts"`
	IPs         int `json:"ips"`
	Services    int `json:"services"`
	Endpoints   int `json:"endpoints"`
	URLs        int `json:"urls"`
	Params      int `json:"params"`
	Apps        int `json:"apps"`
}

// TargetMap is the full response.
type TargetMap struct {
	CompanyID int64       `json:"company_id"`
	Stats     MapStats    `json:"stats"`
	Roots     []*MapRoot  `json:"roots"`
	Apps      []*db.Asset `json:"apps,omitempty"`
}

func (s *Server) companyMap(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	as := s.assetStore()
	if cs == nil || as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	c, err := cs.GetCompany(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "company not found")
		return
	}
	// limit <= 0 => every asset for the company, all types.
	assets, err := as.QueryByCompany(id, "", 0, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, buildTargetMap(id, assets))
}

// buildTargetMap assembles the connected tree from a flat asset list.
func buildTargetMap(companyID int64, assets []*db.Asset) *TargetMap {
	b := &mapBuilder{
		roots:    map[string]*MapRoot{},
		hosts:    map[string]*MapHost{},
		ipSet:    map[string]struct{}{},
		paramSet: map[string]struct{}{},
	}
	// Pass 1: establish root domains and subdomain hosts first, so services
	// and endpoints in later passes can be attached to a known host.
	for _, a := range assets {
		switch a.Type {
		case "root_domain":
			b.stats.RootDomains++
			root := b.ensureRoot(a.Domain)
			h := b.ensureHost(a.Domain, root.Domain)
			h.IsApex = true
			if h.ID == 0 {
				h.ID = a.ID
			}
		case "subdomain":
			b.stats.Subdomains++
			rootName := a.RootDomain
			if rootName == "" {
				rootName = registrableGuess(a.Domain)
			}
			b.ensureRoot(rootName)
			h := b.ensureHost(a.Domain, rootName)
			if h.ID == 0 {
				h.ID = a.ID
			}
			if a.RecordType != "" {
				h.RecordType = a.RecordType
			}
			for _, rv := range a.RecordValue {
				if isIPish(rv) {
					b.addIP(h, rv)
				}
			}
		}
	}
	// Pass 2: IP assets (ip + bound domains) and apps.
	for _, a := range assets {
		switch a.Type {
		case "ip":
			if a.IP == "" {
				continue
			}
			attached := false
			for _, bd := range a.BoundDomains {
				if h := b.hosts[strings.ToLower(bd)]; h != nil {
					b.addIP(h, a.IP)
					attached = true
				}
			}
			if !attached {
				// Record the IP in the global count even when it binds to no
				// known host, so the headline total is not understated.
				b.ipSet[a.IP] = struct{}{}
			}
		case "app":
			b.stats.Apps++
			b.apps = append(b.apps, a)
		}
	}
	// Pass 3: services, then endpoints, keyed by URL host.
	for _, a := range assets {
		if a.Type != "service" || a.URL == "" {
			continue
		}
		b.stats.Services++
		b.stats.URLs++
		host := hostOf(a.URL)
		h := b.hostForURLHost(host)
		svc := &MapService{
			ID:           a.ID,
			URL:          a.URL,
			Port:         a.Port,
			StatusCode:   a.StatusCode,
			ServiceType:  a.ServiceType,
			ServiceName:  a.ServiceName,
			PageTitle:    a.PageTitle,
			Technologies: a.Technologies,
		}
		h.Services = append(h.Services, svc)
		b.services = append(b.services, svcRef{origin: originOf(a.URL), svc: svc})
	}
	for _, a := range assets {
		if a.Type != "endpoint" || a.URL == "" {
			continue
		}
		b.stats.Endpoints++
		b.stats.URLs++
		ep := &MapEndpoint{
			ID:         a.ID,
			URL:        a.URL,
			Method:     a.Method,
			StatusCode: a.StatusCode,
		}
		for _, p := range a.Params {
			mp := MapParam{
				Location: strVal(p["location"]),
				Name:     strVal(p["name"]),
				Type:     strVal(p["type"]),
			}
			if mp.Name == "" {
				continue
			}
			ep.Params = append(ep.Params, mp)
			b.paramSet[mp.Name] = struct{}{}
		}
		// Prefer attaching under the service that shares this endpoint's origin.
		if svc := b.serviceForOrigin(originOf(a.URL)); svc != nil {
			svc.Endpoints = append(svc.Endpoints, ep)
		} else {
			h := b.hostForURLHost(hostOf(a.URL))
			h.Endpoints = append(h.Endpoints, ep)
		}
	}

	b.stats.IPs = len(b.ipSet)
	b.stats.Params = len(b.paramSet)
	b.stats.Hosts = len(b.hosts)

	// Deterministic ordering for a stable UI.
	roots := make([]*MapRoot, 0, len(b.roots))
	for _, root := range b.roots {
		sort.Slice(root.Hosts, func(i, j int) bool {
			// Apex first, then alphabetical.
			if root.Hosts[i].IsApex != root.Hosts[j].IsApex {
				return root.Hosts[i].IsApex
			}
			return root.Hosts[i].Host < root.Hosts[j].Host
		})
		for _, h := range root.Hosts {
			sort.Strings(h.IPs)
			sort.Slice(h.Services, func(i, j int) bool { return h.Services[i].URL < h.Services[j].URL })
			sort.Slice(h.Endpoints, func(i, j int) bool { return h.Endpoints[i].URL < h.Endpoints[j].URL })
			for _, svc := range h.Services {
				sort.Slice(svc.Endpoints, func(i, j int) bool { return svc.Endpoints[i].URL < svc.Endpoints[j].URL })
			}
		}
		roots = append(roots, root)
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].Domain < roots[j].Domain })

	return &TargetMap{
		CompanyID: companyID,
		Stats:     b.stats,
		Roots:     roots,
		Apps:      b.apps,
	}
}

// --- builder internals -------------------------------------------------

type svcRef struct {
	origin string
	svc    *MapService
}

type mapBuilder struct {
	roots    map[string]*MapRoot
	hosts    map[string]*MapHost // keyed by lowercase hostname
	services []svcRef
	apps     []*db.Asset
	ipSet    map[string]struct{}
	paramSet map[string]struct{}
	stats    MapStats
}

func (b *mapBuilder) ensureRoot(domain string) *MapRoot {
	key := strings.ToLower(strings.TrimSuffix(domain, "."))
	if key == "" {
		key = "(unknown)"
	}
	if r := b.roots[key]; r != nil {
		return r
	}
	r := &MapRoot{Domain: key}
	b.roots[key] = r
	return r
}

func (b *mapBuilder) ensureHost(host, rootName string) *MapHost {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if key == "" {
		key = "(unknown)"
	}
	if h := b.hosts[key]; h != nil {
		return h
	}
	root := b.ensureRoot(rootName)
	h := &MapHost{Host: key}
	b.hosts[key] = h
	root.Hosts = append(root.Hosts, h)
	return h
}

func (b *mapBuilder) addIP(h *MapHost, ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	b.ipSet[ip] = struct{}{}
	for _, existing := range h.IPs {
		if existing == ip {
			return
		}
	}
	h.IPs = append(h.IPs, ip)
}

// hostForURLHost returns the MapHost a URL host belongs to, creating a host
// (under its best-matching or guessed root) when the host is not already a
// known subdomain.
func (b *mapBuilder) hostForURLHost(host string) *MapHost {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if key == "" {
		key = "(unknown)"
	}
	if h := b.hosts[key]; h != nil {
		return h
	}
	// Attach under the longest known root that is a label-aligned suffix.
	rootName := ""
	for name := range b.roots {
		if key == name || strings.HasSuffix(key, "."+name) {
			if len(name) > len(rootName) {
				rootName = name
			}
		}
	}
	if rootName == "" {
		rootName = registrableGuess(key)
	}
	return b.ensureHost(key, rootName)
}

func (b *mapBuilder) serviceForOrigin(origin string) *MapService {
	if origin == "" {
		return nil
	}
	for _, ref := range b.services {
		if ref.origin == origin {
			return ref.svc
		}
	}
	return nil
}

// --- small helpers -----------------------------------------------------

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// Fall back to a scheme-less parse (e.g. "host:port/path").
		if i := strings.IndexAny(raw, "/?#"); i >= 0 {
			raw = raw[:i]
		}
		return strings.ToLower(hostnameOnly(raw))
	}
	return strings.ToLower(u.Hostname())
}

// originOf returns scheme://host:port, the key used to match endpoints to a
// service that fronts the same origin.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

func hostnameOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// registrableGuess is a cheap eTLD+1 fallback (last two labels) used only when
// an asset carries no root_domain and no known root matches. It is not a full
// public-suffix lookup; it keeps otherwise-orphaned hosts grouped sensibly.
func registrableGuess(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return "(unknown)"
	}
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

func isIPish(s string) bool {
	return net.ParseIP(strings.TrimSpace(s)) != nil
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
