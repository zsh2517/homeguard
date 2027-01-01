// File inputs only fill the existing, CSRF-protected form. No client-side
// persistence or upload endpoints are involved.
for (const input of document.querySelectorAll("[data-pki-file]")) {
  const field = input.form.elements.namedItem(input.dataset.pkiFile);
  input.hidden = false;
  input.addEventListener("change", async () => {
    const file = input.files[0];
    input.setCustomValidity("");
    field.value = "";
    if (!file) return;
    input.setCustomValidity("正在读取文件");
    try {
      if (file.size > 160 * 1024) throw new Error();
      const text = await file.text();
      if (file !== input.files[0]) return;
      field.value = text;
      input.setCustomValidity("");
      field.dispatchEvent(new Event("input", { bubbles: true }));
    } catch {
      if (file !== input.files[0]) return;
      input.setCustomValidity("无法读取文件，请使用不超过 160 KiB 的 PEM 文件。");
      input.reportValidity();
    }
  });
}
