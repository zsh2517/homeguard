// Package nodeinstall renders commands for provisioning a Linux gateway node.
package nodeinstall

import (
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const ScriptPath = "/node-install/script.sh"
const BinaryPath = "/node-install/binary"

// Script is the generic installer. The per-node credential is passed to it
// through the environment when the administrator runs a generated command.
//
//go:embed install.sh
var script string

// Normalize checkouts with CRLF so Bash receives the same script everywhere.
var Script = strings.ReplaceAll(script, "\r\n", "\n")

type Options struct {
	Mode         string
	Action       string
	Runner       string
	Init         string
	InstallDir   string
	Listen       string
	ControlURL   string
	Token        string
	AllowUpgrade bool
	AllowRestart bool
	Sudo         bool
	ServiceUser  string
}

var (
	safePath       = regexp.MustCompile(`^/[A-Za-z0-9_./+@-]+$`)
	safeAccount    = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$`)
	safeToken      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,512}$`)
	safeOriginHost = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
	safeListenHost = regexp.MustCompile(`^[a-zA-Z0-9.:%_-]*$`)
	numericPort    = regexp.MustCompile(`^[0-9]{1,5}$`)
)

func Generate(opts Options) (string, error) {
	if opts.Mode == "" {
		opts.Mode = "curl"
	}
	if opts.Action == "" {
		opts.Action = "service"
	}
	if opts.Runner == "" {
		opts.Runner = "foreground"
	}
	if opts.Init == "" {
		opts.Init = "systemd"
	}
	if opts.Init == "init.rc" {
		opts.Init = "openrc"
	}
	if opts.InstallDir == "" {
		opts.InstallDir = "/opt/homeguard"
	}
	if opts.Listen == "" {
		opts.Listen = "0.0.0.0:18448"
	}
	if opts.ServiceUser == "" {
		opts.ServiceUser = "homeguard"
	}
	if err := validate(opts); err != nil {
		return "", err
	}
	control := strings.TrimSuffix(opts.ControlURL, "/")
	var out strings.Builder
	out.WriteString("(\n  set +x\n  set -euo pipefail\n  export HOMEGUARD_NODE_TOKEN=" + quote(opts.Token) + "\n  ")
	if opts.Mode == "curl" {
		protocol := "https"
		extra := ""
		if strings.HasPrefix(control, "http://") {
			protocol = "http"
			extra = " --noproxy '*'"
		}
		fmt.Fprintf(&out, "curl -q --fail --silent --show-error --globoff --max-redirs 0 --location --connect-timeout 10 --max-time 60 --proto '=%s'%s -- %s |\n    ",
			protocol, extra, quote(control+ScriptPath))
	}
	if opts.Sudo {
		out.WriteString("sudo --preserve-env=HOMEGUARD_NODE_TOKEN ")
	}
	out.WriteString("bash -s --")
	for _, arg := range []string{opts.Action, opts.Runner, opts.Init, path.Clean(opts.InstallDir), opts.Listen,
		control, strconv.FormatBool(opts.AllowUpgrade), opts.ServiceUser, strconv.FormatBool(opts.AllowRestart)} {
		out.WriteString(" " + quote(arg))
	}
	if opts.Mode == "heredoc" {
		out.WriteString(" <<'HOMEGUARD_INSTALL'\n" + Script + "\nHOMEGUARD_INSTALL")
	}
	out.WriteString("\n)\n")
	return out.String(), nil
}

func validate(opts Options) error {
	if opts.Mode != "curl" && opts.Mode != "heredoc" {
		return errors.New("请选择 curl 或 heredoc 安装命令。")
	}
	switch opts.Action {
	case "download", "run", "service", "service-only":
	default:
		return errors.New("请选择安装阶段。")
	}
	switch opts.Runner {
	case "foreground", "tmux", "screen":
	default:
		return errors.New("请选择前台、tmux 或 screen。")
	}
	if opts.Init != "systemd" && opts.Init != "openrc" {
		return errors.New("请选择 systemd 或 OpenRC。")
	}
	if !safePath.MatchString(opts.InstallDir) {
		return errors.New("安装目录须为绝对路径，可用字母、数字、下划线、连字符、点、@ 和 +。")
	}
	cleanDir := path.Clean(opts.InstallDir)
	switch cleanDir {
	case "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root",
		"/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/usr/bin", "/usr/lib", "/usr/local", "/usr/local/bin",
		"/var", "/var/bin", "/var/lib", "/var/log", "/var/tmp":
		return errors.New("请选择 HomeGuard 专用目录，例如 /opt/homeguard。")
	}
	for _, protected := range []string{"/boot/", "/dev/", "/etc/", "/proc/", "/sys/"} {
		if strings.HasPrefix(cleanDir, protected) {
			return errors.New("请选择 HomeGuard 专用目录，例如 /opt/homeguard。")
		}
	}
	host, port, err := net.SplitHostPort(opts.Listen)
	n, numberErr := strconv.Atoi(port)
	if err != nil || numberErr != nil || n < 1 || n > 65535 || !numericPort.MatchString(port) || !safeListenHost.MatchString(host) {
		return errors.New("填写有效的数据面监听地址，例如 0.0.0.0:18448。")
	}
	if !safeAccount.MatchString(opts.ServiceUser) {
		return errors.New("填写有效的 Linux 服务账号。")
	}
	if !safeToken.MatchString(opts.Token) {
		return errors.New("节点 Token 无效，请重新生成安装命令。")
	}
	if !ValidControl(opts.ControlURL) {
		return errors.New("控制面地址须为 HTTPS 来源，HTTP 仅支持本机回环地址。")
	}
	return nil
}

// ValidControl reports whether the address is permitted for installer downloads.
func ValidControl(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || !strings.HasPrefix(raw, u.Scheme+"://") || (u.Path != "" && u.Path != "/") ||
		u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	switch u.Scheme {
	case "https":
		return (ip != nil && (strings.Contains(host, ":") == strings.HasPrefix(u.Host, "["))) ||
			(safeOriginHost.MatchString(host) && !strings.HasPrefix(u.Host, "["))
	case "http":
		return host == "localhost" || host == "127.0.0.1" || host == "::1" && strings.HasPrefix(u.Host, "[")
	default:
		return false
	}
}

func quote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
