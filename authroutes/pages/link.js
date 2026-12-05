// Opens a link from an email. Loading the page changes nothing: the code
// stays in memory, leaves the address bar, and is posted only when the
// person presses the button, so a mail scanner that opens the link, even
// one that runs scripts, spends nothing.
(function () {
  'use strict'
  var page = document.getElementById('page')
  var form = document.getElementById('form')
  var codeRow = document.getElementById('code-row')
  var codeInput = document.getElementById('code')
  var passwordRow = document.getElementById('password-row')
  var passwordInput = document.getElementById('password')
  var status = document.getElementById('status')
  var kind = page.dataset.kind
  var code = new URLSearchParams(location.hash.slice(1)).get('code') || ''
  if (code) {
    history.replaceState(null, '', location.pathname + location.search)
  } else {
    codeRow.hidden = false
  }
  var messages = {
    confirmed: 'Your email address is confirmed. You can close this page.',
    signedUp: 'Your email address is confirmed. Sign in with your password.',
    reset: 'Your password is set. Sign in with it.',
    confirm_sign_in: 'Type your password to confirm on this device, or sign in first.',
    code_invalid: 'This link no longer works. Ask for another email.',
    throttled: 'Too many tries. Wait a few minutes, then try again.'
  }
  form.addEventListener('submit', function (event) {
    event.preventDefault()
    var body = { code: code || codeInput.value }
    if (passwordInput && passwordInput.value) body.password = passwordInput.value
    var button = form.querySelector('button')
    button.disabled = true
    status.textContent = ''
    fetch(page.dataset.endpoint, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (res) {
      return res.json().catch(function () { return {} }).then(function (out) {
        button.disabled = false
        if (res.ok) {
          form.hidden = true
          status.textContent = kind === 'reset' ? messages.reset
            : out.kind === 'password.sign_up' ? messages.signedUp : messages.confirmed
          return
        }
        if (out.code === 'confirm_sign_in' && passwordRow) passwordRow.hidden = false
        status.textContent = messages[out.code] || out.fix || out.title || 'Something went wrong. Try again.'
      })
    }, function () {
      button.disabled = false
      status.textContent = 'Check your connection, then try again.'
    })
  })
})()
