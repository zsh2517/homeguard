package l4

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func ValidName(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, b := range []byte(label) {
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-') {
				return false
			}
		}
	}
	return true
}

func portValue(s string) int {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil {
		return 0
	}
	return int(n)
}

func portOf(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(port) != port {
		return 0
	}
	return portValue(port)
}

type Ports [65536]bool

func ParsePorts(raw string) (*Ports, error) {
	var ports Ports
	if strings.TrimSpace(raw) == "" {
		return &ports, nil
	}
	for _, term := range strings.Split(raw, ",") {
		left, right, hasEnd := strings.Cut(term, "-")
		lo := portValue(left)
		hi := lo
		if hasEnd {
			hi = portValue(right)
		}
		if lo == 0 || hi < lo {
			return nil, fmt.Errorf("allowed_ports 中的端口或区间无效 %q", term)
		}
		for i := lo; i <= hi; i++ {
			ports[i] = true
		}
	}
	return &ports, nil
}

func (p Policy) Ports() (*Ports, error) {
	if len(p.AllowedPorts) > 4096 {
		return nil, errors.New("allowed_ports 过长")
	}
	ports, err := ParsePorts(p.AllowedPorts)
	if err != nil {
		return nil, err
	}
	if p.HTTP == "" || (p.MoreHTTPS && p.HTTPS == "") {
		return nil, errors.New("本机未配置相应的监听地址")
	}
	for _, addr := range []string{p.HTTP, p.HTTPS, p.Control} {
		if addr == "" {
			continue
		}
		h, _, _ := net.SplitHostPort(addr)
		n := portOf(addr)
		if n == 0 || len(addr) > 300 || h != "" && !ValidName(h) && !validIP(h) {
			return nil, fmt.Errorf("无效的本地监听地址 %q", addr)
		}
		ports[n] = false
	}
	return ports, nil
}

func validIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

func (p Policy) Defaults() Config {
	var cfg Config
	if p.HTTP != "" {
		cfg.Listeners = append(cfg.Listeners, Listener{Kind: "http", Address: p.HTTP, Rules: []Rule{{Action: "homeguard-http"}}})
	}
	if p.HTTPS != "" {
		cfg.Listeners = append(cfg.Listeners, Listener{Kind: "https", Address: p.HTTPS, TLS: []Rule{{Action: "homeguard-https"}}})
	}
	return cfg
}

func (p Policy) Extended(kind string) bool {
	return kind == "extra" || kind == "http" && p.MoreHTTP || kind == "https" && p.MoreHTTPS
}

// Reconcile always takes the primary socket addresses from disk. Keep saved
// rules in the database when operators temporarily turn off a local switch.
// A removed permission must never leave a live listener or a usable key.
func (p Policy) Reconcile(saved Config) (Config, string) {
	cfg := p.Defaults()
	ports, err := p.Ports()
	if err != nil {
		return cfg, err.Error()
	}
	issue := ""
	for _, l := range saved.Listeners {
		if l.Kind == "extra" {
			if ports[portOf(l.Address)] {
				cfg.Listeners = append(cfg.Listeners, l)
			} else {
				issue = "节点已收窄端口授权，越权监听器已停止"
			}
			continue
		}
		if !p.Extended(l.Kind) {
			if l.HasExtensions() {
				issue = "节点已收窄端口授权，相关扩展规则已暂停"
			}
			continue
		}
		for i, base := range cfg.Listeners {
			if base.Kind == l.Kind {
				l.Address = base.Address
				cfg.Listeners[i] = l
			}
		}
	}
	return cfg, issue
}

// The required handler itself is checked in rules, including its action and stage.
func (l Listener) HasExtensions() bool {
	return l.Direct != nil || l.Proxy != "" || len(l.Trusted) > 0 || l.WaitMS != 0 ||
		l.Unknown != nil || l.Empty != nil || l.TLSFallback != nil || l.NoSNI != nil ||
		len(l.Rules)+len(l.TLS) != 1
}

var featureID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func FeatureMap(features []Feature) (map[string]Feature, error) {
	m := make(map[string]Feature, len(features))
	for _, f := range features {
		if !featureID.MatchString(f.ID) || m[f.ID].ID != "" || strings.TrimSpace(f.Name) == "" || len(f.Name) > 360 {
			return nil, errors.New("请检查首包特征名称和唯一标识")
		}
		switch f.Kind {
		case "http", "socks5":
			if f.ID != f.Kind || f.Value != "" {
				return nil, errors.New("内置协议标识或内容无效")
			}
		case "text", "hex":
			if f.ID == "http" || f.ID == "socks5" {
				return nil, errors.New("不能修改内置协议类型")
			}
			size := len(f.Value)
			if f.Kind == "hex" {
				v, e := hex.DecodeString(f.Value)
				if e != nil {
					return nil, errors.New("请输入完整、连续的十六进制字节")
				}
				size = len(v)
			}
			if size == 0 || size > 4096 {
				return nil, errors.New("特征长度应为 1 至 4096 字节")
			}
		default:
			return nil, errors.New("未知的首包特征类型")
		}
		m[f.ID] = f
	}
	return m, nil
}

type Reference struct {
	ID      int64
	Purpose string
}
type References struct {
	Certificates map[Reference]bool // true if required by an enabled path
	Features     map[string]bool
	WebTLS       bool
}

func (ref *References) cert(value, kind string, active bool) error {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != value {
		return errors.New("请选择有效的证书")
	}
	key := Reference{n, kind}
	for _, other := range []string{"server", "client", "trust"} {
		if _, exists := ref.Certificates[Reference{n, other}]; exists && other != kind {
			return errors.New("同一证书不能兼作不同用途")
		}
	}
	ref.Certificates[key] = active || ref.Certificates[key]
	return nil
}

func validProtos(ids []string, match bool) bool {
	total := 0
	for i, id := range ids {
		if len(id) == 0 || len(id) > 255 || slices.Contains(ids[:i], id) || id == "-" && (!match || len(ids) != 1) {
			return false
		}
		for _, b := range []byte(id) {
			if b < 33 || b > 126 {
				return false
			}
		}
		total += len(id) + 1
		if total > 65535 {
			return false
		}
	}
	return true
}

func (ref *References) target(t *Target, raw, active bool) error {
	if t == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(t.Address)
	if err != nil || portOf(t.Address) == 0 || !ValidName(host) && !validIP(host) {
		return errors.New("上游请填写主机和端口，IPv6 使用 [地址]:端口")
	}
	if t.Proxy != "" && t.Proxy != "v1" && t.Proxy != "v2" {
		return errors.New("无效的出站 PROXY 协议")
	}
	if raw && t.TLS {
		return errors.New("原始 TLS 透传不能再启用回源 TLS")
	}
	if !t.TLS && (t.Insecure || t.ClientCert != "" || t.ServerName != "" || t.Trust != "" || len(t.ALPN) > 0) {
		return errors.New("明文或透传上游不能指定独立 TLS 参数")
	}
	if !validProtos(t.ALPN, false) || t.ServerName != "" && !ValidName(t.ServerName) && !validIP(t.ServerName) {
		return errors.New("请检查回源 TLS 服务名和 ALPN")
	}
	if t.Trust != "" {
		if err := ref.cert(t.Trust, "trust", active); err != nil {
			return err
		}
	}
	if t.ClientCert != "" {
		if err := ref.cert(t.ClientCert, "client", active); err != nil {
			return err
		}
	}
	return nil
}

func (ref *References) rules(rules []Rule, layer, required string, features map[string]Feature, enabled bool) error {
	builtin := false
	for i, r := range rules {
		active := enabled && !r.Disabled
		if len(r.Name) > 360 || !validProtos(r.ALPN, true) || !validProtos(r.Negotiate, false) {
			return fmt.Errorf("规则 %d 名称或 ALPN 无效", i+1)
		}
		if r.SNI != "" && (layer != "tls" || r.SNI != "-" && !ValidName(strings.TrimPrefix(r.SNI, "*."))) {
			return errors.New("SNI 只接受域名、单层通配域名或缺失标识")
		}
		if layer == "plain" && len(r.ALPN) > 0 {
			return errors.New("明文首包无法匹配 ALPN")
		}
		if r.Feature != "" {
			f, ok := features[r.Feature]
			if !ok || layer == "tls" {
				return errors.New("首包特征不存在、仍被使用或所在层不符")
			}
			ref.Features[r.Feature] = true
			active = active && !f.Disabled
		}
		nested := len(r.Inner) > 0 || r.Unknown != nil || r.Empty != nil
		if r.Action != "terminate" && (r.Certificate != "" || len(r.Negotiate) > 0 || nested) {
			return errors.New("仅 TLS 卸载可以配置证书、协商或子层")
		}
		switch r.Action {
		case "homeguard-http", "homeguard-https":
			if builtin || (layer == "tls") != (r.Action == "homeguard-https") || r.Feature != "" || r.SNI != "" || len(r.ALPN) > 0 || r.Target != nil {
				return errors.New("网站处理器重复、层级不符或附带了额外条件")
			}
			if r.Action == required && r.Disabled {
				return errors.New("原有入口的网站处理器不可停用")
			}
			if active && layer == "tls" {
				ref.WebTLS = true
			}
			builtin = true
		case "forward":
			if r.Target == nil || layer == "plain" && r.Feature == "" || layer == "inner" && r.Feature == "" && len(r.ALPN) == 0 {
				return errors.New("转发规则必须选择上游和对应层的匹配条件")
			}
		case "terminate":
			if layer != "tls" || r.Target != nil && nested {
				return errors.New("只允许卸载一层 TLS，并选择固定上游或应用分流")
			}
			if err := ref.cert(r.Certificate, "server", active); err != nil {
				return err
			}
			if err := ref.rules(r.Inner, "inner", "", features, active); err != nil {
				return err
			}
			for _, t := range []*Target{r.Unknown, r.Empty} {
				if err := ref.target(t, false, active); err != nil {
					return err
				}
			}
		default:
			return errors.New("未知的分流动作")
		}
		if err := ref.target(r.Target, layer == "tls" && r.Action == "forward", active); err != nil {
			return err
		}
	}
	if required != "" && !builtin {
		return errors.New("原有入口的网站处理器不可删除")
	}
	return nil
}

func (p Policy) Validate(c Config, features map[string]Feature) (References, error) {
	ref := References{Certificates: map[Reference]bool{}, Features: map[string]bool{}}
	ports, err := p.Ports()
	if err != nil {
		return ref, err
	}
	required := map[string]Listener{}
	for _, l := range p.Defaults().Listeners {
		required[l.Kind] = l
	}
	for _, l := range c.Listeners {
		plain, tlsNeeded := "", ""
		if l.Kind == "extra" {
			h, _, e := net.SplitHostPort(l.Address)
			port := portOf(l.Address)
			if e != nil || !ports[port] || h != "" && !validIP(h) {
				return ref, fmt.Errorf("监听地址 %q 不合法、端口未授权或已被占用", l.Address)
			}
			ports[port] = false
		} else {
			base, ok := required[l.Kind]
			if !ok || base.Address != l.Address || l.Disabled {
				return ref, errors.New("本机内置监听不可删除、重复、改址或停用")
			}
			delete(required, l.Kind)
			if l.Kind == "http" {
				plain = "homeguard-http"
			} else {
				tlsNeeded = "homeguard-https"
			}
			if !p.Extended(l.Kind) && l.HasExtensions() {
				return ref, errors.New("本机未开放该监听器的协议扩展")
			}
		}
		if l.WaitMS != 0 && (l.WaitMS < 50 || l.WaitMS > 60000) {
			return ref, errors.New("等待时间应为 50–60000 毫秒")
		}
		if l.Proxy != "" && l.Proxy != "auto" && l.Proxy != "v1" && l.Proxy != "v2" || (l.Proxy == "") != (len(l.Trusted) == 0) {
			return ref, errors.New("请检查入站 PROXY 协议与可信来源")
		}
		for _, s := range l.Trusted {
			if _, err := netip.ParsePrefix(s); err != nil && !validIP(s) {
				return ref, errors.New("可信来源应为 IP 或 CIDR")
			}
		}
		if l.Direct != nil && (l.Kind != "extra" || len(l.Rules)+len(l.TLS) > 0 || l.Unknown != nil || l.Empty != nil || l.TLSFallback != nil || l.NoSNI != nil) {
			return ref, errors.New("直转模式只能绑定独立监听和单个上游")
		}
		for _, t := range []*Target{l.Direct, l.Empty, l.Unknown} {
			if err := ref.target(t, false, !l.Disabled); err != nil {
				return ref, err
			}
		}
		for _, t := range []*Target{l.TLSFallback, l.NoSNI} {
			if err := ref.target(t, true, !l.Disabled); err != nil {
				return ref, err
			}
		}
		if err := ref.rules(l.Rules, "plain", plain, features, !l.Disabled); err != nil {
			return ref, err
		}
		if err := ref.rules(l.TLS, "tls", tlsNeeded, features, !l.Disabled); err != nil {
			return ref, err
		}
	}
	if len(required) > 0 {
		return ref, errors.New("缺少本地内置监听器")
	}
	if ref.WebTLS && p.HTTPS == "" && !p.Secure {
		return ref, errors.New("扩展端口启用网站 HTTPS 需要通过 HTTPS 或本机回环连接获取证书")
	}
	for key, required := range ref.Certificates {
		if required && key.Purpose != "trust" && !p.Secure {
			return ref, errors.New("节点需要通过 HTTPS 或本机回环连接才能获取私钥")
		}
	}
	return ref, nil
}
