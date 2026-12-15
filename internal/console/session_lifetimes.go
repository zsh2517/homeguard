package console

import (
	"net/http"
	"strconv"

	"homelab-gateway/internal/store"
)

type lifetimeField struct {
	Name, Label, Help string
	Value, Unit       string
}

func (f *lifetimeField) set(minutes int) {
	value, unit := minutes, "minutes"
	if minutes%1440 == 0 {
		value, unit = minutes/1440, "days"
	} else if minutes%60 == 0 {
		value, unit = minutes/60, "hours"
	}
	f.Value, f.Unit = strconv.Itoa(value), unit
}

func (f lifetimeField) minutes() (int, bool) {
	value, err := strconv.Atoi(f.Value)
	unit := map[string]int{"minutes": 1, "hours": 60, "days": 1440}[f.Unit]
	if err != nil || value < 1 || unit == 0 || value > store.MaxSessionMinutes/unit {
		return 0, false
	}
	return value * unit, true
}

func (c console) sessionLifetimes(w http.ResponseWriter, r *http.Request, u store.User) {
	fields := []lifetimeField{
		{Name: "control", Label: "系统登录有效期", Help: "控制面账户密码、通行密钥和第三方登录的会话时长。"},
		{Name: "site", Label: "站点签发有效期", Help: "每次通过站点验证后可访问的最长时间。账户登录受系统会话剩余时间限制，独立密码到期或停用后也会立即停止授权。"},
	}
	data := map[string]any{"user": u, "title": "登录有效期", "section": "system", "system_tab": "sessions", "fields": fields}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		for i := range fields {
			fields[i].Value = r.PostForm.Get(fields[i].Name + "_value")
			fields[i].Unit = r.PostForm.Get(fields[i].Name + "_unit")
		}
		control, validControl := fields[0].minutes()
		site, validSite := fields[1].minutes()
		if !validControl || !validSite {
			status = http.StatusBadRequest
			data["error"] = "请为每项有效期选择单位并输入正整数，范围为 1 分钟至 365 天。"
			data["invalid"] = "site"
			if !validControl {
				data["invalid"] = "control"
			}
		} else {
			if err := c.store.SaveSessionLifetimes(r.Context(), store.SessionLifetimes{ControlMinutes: control, SiteMinutes: site}); err != nil {
				dbFailure(w, err)
				return
			}
			http.Redirect(w, r, "/system/sessions?saved=1", http.StatusSeeOther)
			return
		}
	} else {
		settings, err := c.store.SessionLifetimes(r.Context())
		if err != nil {
			dbFailure(w, err)
			return
		}
		fields[0].set(settings.ControlMinutes)
		fields[1].set(settings.SiteMinutes)
		data["saved"] = r.URL.Query().Get("saved") == "1"
	}
	c.render(w, r, status, "system-sessions.html", data)
}
