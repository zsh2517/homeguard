package console

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/http"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/nodeinstall"
	"homelab-gateway/internal/store"
)

//go:embed static/node-install.js
var nodeInstallScript []byte

func defaultNodeInstallOptions(controlURL string) nodeinstall.Options {
	return nodeinstall.Options{
		Mode: "curl", Action: "service", Runner: "foreground", Init: "systemd",
		Listen: "0.0.0.0:18448", InstallDir: "/opt/homeguard", ControlURL: controlURL, Sudo: true,
	}
}

func nodeInstallOptions(r *http.Request, controlURL string) (opts nodeinstall.Options, account, customUser string, err error) {
	if r.Method == http.MethodGet {
		return defaultNodeInstallOptions(controlURL), "homeguard", "", nil
	}
	opts = nodeinstall.Options{
		Mode: r.PostForm.Get("mode"), Action: r.PostForm.Get("action"), Runner: r.PostForm.Get("runner"),
		Init: r.PostForm.Get("init"), Listen: r.PostForm.Get("listen"), InstallDir: r.PostForm.Get("install_dir"),
		ControlURL: controlURL, Sudo: r.PostForm.Has("sudo"),
		AllowUpgrade: r.PostForm.Has("allow_upgrade"), AllowRestart: r.PostForm.Has("allow_restart"),
	}
	account, customUser = r.PostForm.Get("account"), r.PostForm.Get("service_user")
	switch account {
	case "":
		account = "homeguard"
	case "homeguard", "root":
		opts.ServiceUser = account
	case "custom":
		if customUser == "" {
			return opts, account, customUser, errors.New("请填写运行 HomeGuard 的系统用户名。")
		}
		opts.ServiceUser = customUser
	default:
		return opts, account, customUser, errors.New("请选择运行 HomeGuard 的系统账号。")
	}
	return opts, account, customUser, nil
}

func defaultNodeInstallCommand(controlURL, token string) (string, error) {
	opts := defaultNodeInstallOptions(controlURL)
	opts.Token = token
	return nodeinstall.Generate(opts)
}

func (c console) nodeInstall(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	if id == store.SelfNodeID {
		http.NotFound(w, r)
		return
	}
	name, ok := c.activeNodeName(w, r, id)
	if !ok {
		return
	}

	opts, account, customUser, err := nodeInstallOptions(r, c.origin)
	// Preserve form selections only. The Token must never appear in a field
	// other than the generated installation command.
	data := map[string]any{
		"title": "节点安装脚本", "section": "nodes", "user": u, "node": store.GatewayNode{ID: id, Name: name},
		"options": opts, "account": account, "custom_user": customUser,
	}
	status := http.StatusOK
	if r.Method == http.MethodPost && err == nil {
		var tokenName string
		tokenName, opts.Token, err = c.store.RevealNodeToken(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			dbFailure(w, err)
			return
		}
		audit.ManagementTarget(r, id, 0, tokenName)
		var script string
		script, err = nodeinstall.Generate(opts)
		if err == nil {
			audit.ManagementSettings(r.Context(), fmt.Sprintf("mode=%s action=%s init=%s include_token=%t allow_upgrade=%t allow_restart=%t",
				opts.Mode, opts.Action, opts.Init, opts.Token != "", opts.AllowUpgrade, opts.AllowRestart))
			if r.PostForm.Get("output") == "download" {
				w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="homeguard-node-%d.sh"`, id))
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte(script))
				return
			}
			data["script"] = script
		}
	}
	if err != nil {
		status, data["error"] = http.StatusBadRequest, err.Error()
	}
	c.render(w, r, status, "node-install.html", data)
}
