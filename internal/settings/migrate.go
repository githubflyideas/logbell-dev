package settings

import (
	"encoding/json"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// legacySeedNames maps the pre-3.0 Chinese seed rule names, verified against
// the v2.5.0 upgrade fixture, to the current English seed names. The English
// name is the source text the console translates from, so a config seeded in
// Chinese showed Chinese in every language.
var legacySeedNames = map[string]string{
	"设备重启":    "Device restart",
	"端口 down": "Port down",
	"端口抖动（10 分钟内 up/down ≥ 4 次）": "Port flapping (4 or more up/down in 10 minutes)",
	"端口被错误关闭（err-disable）":       "Port error-disabled (err-disable)",
	"光模块异常":                      "Optical module fault",
	"BGP 邻居断开":                   "BGP neighbor down",
	"OSPF / IS-IS 邻居断开":          "OSPF / IS-IS neighbor down",
	"BFD / LDP / VPN 隧道断开":       "BFD / LDP / VPN tunnel down",
	"环路 / MAC 漂移 / 广播风暴":         "Loop / MAC flapping / broadcast storm",
	"主备切换":                       "Active/standby switchover",
	"生成树频繁变化（10 分钟 ≥ 5 次）":       "Frequent spanning tree changes (5 or more in 10 minutes)",
	"IP 地址冲突":                    "IP address conflict",
	"表项满（ARP / MAC / 路由 / TCAM）": "Forwarding table full (ARP / MAC / route / TCAM)",
	"电源 / 风扇 / 温度 / UPS 故障":      "Power / fan / temperature / UPS fault",
	"CPU / 内存过高":                 "High CPU or memory usage",
	"配置被修改":                      "Configuration changed",
	"配置被修改 / 保存":                 "Configuration changed or saved",
	"收到 emergency / alert 级别日志":  "Emergency or alert severity log",
	"error 日志刷屏（5 分钟 ≥ 100 条）":   "Error log flood (100 or more in 5 minutes)",
	"设备登录成功":                     "Successful device login",
	"登录暴力破解（同一来源 5 分钟失败 ≥ 5 次）":  "Login brute force (5 or more failures from one source in 5 minutes)",
	"登录失败刷屏（同一来源 5 分钟失败 ≥ 20 次）": "Login failure flood (20 or more failures from one source in 5 minutes)",
}

// renameLegacySeedRules renames untouched Chinese seed rules to the English
// seed name. A rule is renamed only when its name matches exactly and its
// whole shape still equals the seed (the enabled switch aside): a rule the
// user renamed or retuned is theirs and stays. If the English name is taken,
// the rule is left alone rather than failing validation on duplicate names.
func renameLegacySeedRules(rs []rules.Rule) bool {
	seeds := map[string]rules.Rule{}
	for _, r := range DefaultRules() {
		seeds[r.Name] = r
	}
	taken := map[string]bool{}
	for _, r := range rs {
		taken[r.Name] = true
	}
	changed := false
	for i := range rs {
		en, ok := legacySeedNames[rs[i].Name]
		if !ok || taken[en] {
			continue
		}
		seed, ok := seeds[en]
		if !ok {
			continue
		}
		// Old seeds matched by regex, current seeds by event: the shape
		// never equals across that change, so an exact legacy name plus
		// any matcher (event or regex) is a seed, however retuned.
		if len(rs[i].Events) == 0 && rs[i].Match == "" {
			continue
		}
		_ = seed
		delete(taken, rs[i].Name)
		rs[i].Name = en
		taken[en] = true
		changed = true
	}
	return changed
}

// sameRuleShape compares two rules with name and enabled switch ignored and
// the compile-time defaults filled in on both sides.
func sameRuleShape(a, b rules.Rule) bool {
	norm := func(r rules.Rule) string {
		r.Name, r.Enabled = "", false
		if r.Count == 0 {
			r.Count = 1
		}
		if r.Window == 0 {
			r.Window = rules.Duration(5 * time.Minute)
		}
		if r.Logic == "" {
			r.Logic = "all"
		}
		if r.GroupBy == "" {
			r.GroupBy = "host"
		}
		if r.Severity == "" {
			r.Severity = "warning"
		}
		j, _ := json.Marshal(r)
		return string(j)
	}
	return norm(a) == norm(b)
}
