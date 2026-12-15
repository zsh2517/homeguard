(() => {
  const categories = document.querySelector(".settings-switch");
  if (categories) {
    const wide = matchMedia("(min-width: 900px)");
    const sync = () => { categories.open = wide.matches; };
    sync();
    wide.addEventListener("change", sync);
  }

  for (const section of document.querySelectorAll("[data-modes]")) {
    const form = section.closest("form");
    const modes = section.dataset.modes.split(" ");
    const sync = () => {
      section.hidden = !modes.includes(form.elements.mode.value);
      for (const field of section.querySelectorAll("input, textarea, select")) {
        field.disabled = section.hidden;
      }
    };
    sync();
    form.addEventListener("change", sync);
    addEventListener("pageshow", sync);
  }

  for (const field of document.querySelectorAll("[data-session-duration]")) {
    const value = field.querySelector("input");
    const unit = field.querySelector("select");
    const sync = () => { value.max = {minutes: 525600, hours: 8760, days: 365}[unit.value]; };
    unit.addEventListener("change", sync);
    addEventListener("pageshow", sync);
    sync();
  }

  const mail = document.querySelector(".mail-settings");
  if (mail) {
    const fields = mail.elements;
    const help = mail.querySelector("[data-password-help]");
    const sync = () => {
      const username = fields.username.value.trim();
      const sameAccount = fields.host.value.trim() === mail.dataset.storedHost &&
        username === mail.dataset.storedUser;
      const canReuse = mail.hasAttribute("data-stored-password") && sameAccount;
      const clearing = fields.clear_password?.checked;
      fields.password.required = Boolean(username && !canReuse);
      if (fields.clear_password) {
        fields.clear_password.setCustomValidity(clearing && username && fields.mode.value === "smtp"
          ? "使用账户时需要密码。请取消清除并填写新密码，或清空用户名后使用匿名中继。" : "");
      }
      help.textContent = !username ? "匿名中继无需密码。保存匿名设置会移除已有密码。" :
        canReuse && !clearing ? "已保存密码，留空可继续使用。" : "请填写此 SMTP 主机及用户名对应的密码或授权码。";
    };
    for (const name of ["host", "port", "from"]) fields[name].required = true;
    sync();
    mail.addEventListener("input", sync);
    addEventListener("pageshow", sync);
  }

  const registration = document.querySelector(".register-card");
  if (registration) {
    const fields = registration.elements;
    const help = registration.querySelector("[data-password-length]");
    const encoder = new TextEncoder();
    const sync = () => {
      const size = encoder.encode(fields.password.value).length;
      help.textContent = size ? "已输入 " + size + " 字节，密码需为 8 至 72 字节。" :
        "8 至 72 字节，每个汉字通常占 3 字节。";
      fields.password.setCustomValidity(size && (size < 8 || size > 72) ? help.textContent : "");
    };
    fields.password.addEventListener("input", sync);
    registration.addEventListener("input", event => event.target.removeAttribute("aria-invalid"));
    sync();
  }

  const profile = document.getElementById("personal-info");
  if (profile) {
    const primary = profile.elements.primary_email;
    const others = profile.elements.emails;
    const choices = profile.querySelector("[data-primary-choices]");
    const warning = profile.querySelector("[data-email-warning]");
    const addresses = () => [...new Set(others.value.split("\n").map(s => s.trim()).filter(Boolean))];
    function sync() {
      const previous = primary.defaultValue.trim().toLowerCase();
      const current = primary.value.trim();
      const emails = addresses().filter(email => email.toLowerCase() !== current.toLowerCase());
      warning.textContent = previous && previous !== current.toLowerCase() &&
        !emails.some(email => email.toLowerCase() === previous)
        ? "保存后将移除原主邮箱 " + previous + "。如需保留，请将其加入其他邮箱。" : "";
      choices.replaceChildren();
      for (const email of emails) {
        const makePrimary = document.createElement("button");
        makePrimary.type = "button";
        makePrimary.className = "button";
        makePrimary.textContent = "将 " + email + " 设为主邮箱";
        makePrimary.addEventListener("click", () => {
          primary.value = email;
          others.value = [...emails.filter(other => other !== email), current].filter(Boolean).join("\n");
          primary.dispatchEvent(new Event("input", {bubbles: true}));
          primary.focus();
        });
        choices.append(makePrimary);
      }
    }
    primary.addEventListener("input", sync);
    others.addEventListener("input", sync);
    sync();
  }
})();
