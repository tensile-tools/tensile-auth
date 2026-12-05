# pages

The pages that `authroutes` serves for links in email. Each page changes nothing when it loads: it posts the code from the URL fragment only when the person presses its button, so mail scanners that open links spend nothing. `pages.go` in the parent directory embeds the `.html` and `.js` files.

## Contents

| Name | What it holds |
|---|---|
| [`confirm.html`](confirm.html) | The page that confirms an email address |
| [`reset.html`](reset.html) | The page that sets a new password from a reset link |
| [`link.js`](link.js) | The script both pages run, which posts the code from the URL fragment |

## See also

- [Package authroutes](../../authroutes/README.md)
- [Design: email and password sign-in](../../docs/design/passwords.md)
