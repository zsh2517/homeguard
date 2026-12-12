(() => {
  function bytes(value) {
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(binary, character => character.charCodeAt(0));
  }

  function base64url(buffer) {
    const binary = Array.from(new Uint8Array(buffer), byte => String.fromCharCode(byte)).join("");
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function publicKeyOptions(options, register) {
    const parse = register ? PublicKeyCredential.parseCreationOptionsFromJSON : PublicKeyCredential.parseRequestOptionsFromJSON;
    if (parse) return parse.call(PublicKeyCredential, options);
    options.challenge = bytes(options.challenge);
    if (register) options.user.id = bytes(options.user.id);
    for (const descriptor of options.allowCredentials || options.excludeCredentials || []) descriptor.id = bytes(descriptor.id);
    return options;
  }

  function credentialJSON(credential) {
    if (credential.toJSON) return credential.toJSON();
    const response = {};
    for (const field of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
      if (credential.response[field]) response[field] = base64url(credential.response[field]);
    }
    if (credential.response.getTransports) response.transports = credential.response.getTransports();
    return {
      id: credential.id, type: credential.type, rawId: base64url(credential.rawId),
      authenticatorAttachment: credential.authenticatorAttachment, clientExtensionResults: credential.getClientExtensionResults(), response
    };
  }

  async function post(url, body) {
    const result = await fetch(url, {method: "POST", body, credentials: "same-origin", headers: {Accept: "application/json"}});
    if (result.redirected) throw new Error("登录状态已失效，请刷新页面。");
    if (!result.ok) throw new Error((await result.text()).trim());
    return result.json();
  }

  function loginParameters(form, mode) {
    // Constructing FormData lets the login widget attach its Turnstile token.
    // Copy only the fields needed to start a Passkey login.
    const fields = new FormData(form);
    const params = new URLSearchParams({mode, csrf_token: fields.get("csrf_token"), continue: fields.get("continue")});
    if (mode === "named") params.set("username", fields.get("username").trim());
    if (fields.has("cf-turnstile-response")) params.set("cf-turnstile-response", fields.get("cf-turnstile-response"));
    return params;
  }

  for (const form of document.querySelectorAll("form[data-passkey]")) {
    const register = form.dataset.passkey === "register";
    const buttons = form.querySelectorAll("[data-passkey-submit], [data-passkey-mode]");
    const status = form.querySelector("[data-passkey-status]");
    if (form.dataset.origin && location.origin !== new URL(form.dataset.origin).origin) {
      status.textContent = "请从控制平面地址 " + form.dataset.origin + " 打开此页以使用 Passkey。";
      continue;
    }
    const hostIsIP = /^\d+\.\d+\.\d+\.\d+$/.test(location.hostname) || location.hostname.startsWith("[");
    if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials || hostIsIP) {
      status.textContent = "当前浏览器或地址无法使用 Passkey。请使用支持 Passkey 的浏览器，并通过 HTTPS 域名或本机 localhost 访问。";
      continue;
    }
    const beginURL = register ? form.action : form.dataset.passkeyBegin;
    let busy = false;
    async function authenticate(mode) {
      if (busy) return;
      if (mode === "named" && !form.elements.username.value.trim()) {
        status.textContent = "请输入用户名。";
        form.elements.username.focus();
        return;
      }
      busy = true;
      for (const button of buttons) button.disabled = true;
      status.textContent = "请按浏览器提示验证身份。";
      try {
        const body = register ? new URLSearchParams(new FormData(form)) : loginParameters(form, mode);
        const begin = await post(beginURL, body);
        const options = {publicKey: publicKeyOptions(begin.options.publicKey, register)};
        const credential = register ? await navigator.credentials.create(options) : await navigator.credentials.get(options);
        if (!credential) throw new Error("没有选择 Passkey。");
        const result = await post(beginURL.replace(/\/begin$/, "/finish"), new URLSearchParams({
          csrf_token: body.get("csrf_token"), ceremony: begin.ceremony, credential: JSON.stringify(credentialJSON(credential))
        }));
        if (register) {
          status.textContent = "已添加通行密钥。";
          form.reset();
          // A second registration can target the same URL, in which case
          // navigating to the fragment alone leaves the old list in place.
          const target = new URL(result.redirect, location.href);
          if (location.pathname === target.pathname && location.search === target.search) {
            location.reload();
            return;
          }
        }
        location.assign(result.redirect);
      } catch (error) {
        status.textContent = error.name === "NotAllowedError" ? "已取消或等待超时，您可以重试。" : error.message;
      } finally {
        busy = false;
        for (const button of buttons) button.disabled = false;
        if (!register && window.turnstile && document.querySelector(".cf-turnstile")) window.turnstile.reset();
      }
    }

    for (const button of buttons) {
      button.disabled = false;
      if (!register) button.addEventListener("click", () => authenticate(button.dataset.passkeyMode));
    }
    if (register) {
      form.addEventListener("submit", event => {
        event.preventDefault();
        authenticate();
      });
    }
  }
})();
