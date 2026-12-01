// This page has one widget for all interactive login methods.
const loginWidget = document.querySelector('.cf-turnstile');
let loginWidgetID;
if (loginWidget && window.turnstile) {
  window.turnstile.ready(() => {
    loginWidgetID = window.turnstile.render(loginWidget, {
      sitekey: loginWidget.dataset.sitekey, action: loginWidget.dataset.action, size: 'flexible'
    });
  });
}
// formdata also fires for the Passkey client's new FormData(form).
for (const form of document.querySelectorAll('form[method="post"]')) {
  form.addEventListener('formdata', event => {
    if (loginWidgetID !== undefined) {
      const response = window.turnstile.getResponse(loginWidgetID);
      if (response) event.formData.set('cf-turnstile-response', response);
    }
  });
}
