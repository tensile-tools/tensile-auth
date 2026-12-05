# templates

The server-rendered pages of the Errands app, as `html/template` files that [`../pages.go`](../pages.go) embeds. The app's own pages call the JSON API with `fetch`, using the person's cookie session; the sign-in, approval, and account pages use the library's elements.

## Contents

| Name | What it holds |
|---|---|
| [`layout.html`](layout.html) | The shared head, styles, and nav of every page, and the script that formats times |
| [`tabs.html`](tabs.html) | The Tasks, Ledger, and Members tabs of a household |
| [`card.html`](card.html) | The card style of the device, consent, and message pages |
| [`signin.html`](signin.html) | Sign-in, with the `<tensile-sign-in>` element |
| [`signup.html`](signup.html) | Sign-up, with the `<tensile-sign-up>` element |
| [`account.html`](account.html) | The person's account: requests from agents, sessions, activity, "That wasn't me", and two-step setup, all elements |
| [`elements.html`](elements.html) | A demo of the elements' options |
| [`home.html`](home.html) | The person's households, and a form to create one |
| [`household.html`](household.html) | A household's tasks, agents, and activity, with forms to add a task and create an agent |
| [`ledger.html`](ledger.html) | A household's balances and expenses |
| [`members.html`](members.html) | A household's members and their roles |
| [`approve.html`](approve.html) | The approval page, where the person approves an agent's request with a passkey, through `<tensile-approval>` |
| [`device.html`](device.html) | The device page, where the person enters the code the CLI shows |
| [`device-confirm.html`](device-confirm.html) | The question whether to connect the device |
| [`device-done.html`](device-done.html) | The result of a device approval |
| [`consent.html`](consent.html) | The consent page for an OAuth client, such as an MCP client |
| [`message.html`](message.html) | A page with one message, for a request that expired or failed |

## See also

- [The Errands example](../../../examples/agents/README.md)
