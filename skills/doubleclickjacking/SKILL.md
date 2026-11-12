---
name: doubleclickjacking
description: Clickjacking variant bypassing X-Frame-Options, CSP frame-ancestors, and SameSite cookies via double-click timing window. Use when sensitive one-click actions exist but framing is blocked.
---

# DoubleClickjacking

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

## Pattern
- Target has one-click sensitive actions (OAuth authorize, delete account, change email, grant permissions)
- X-Frame-Options or CSP frame-ancestors blocks traditional iframe clickjacking
- SameSite cookies prevent standard framing attacks
- No additional confirmation step (modal, re-auth, CAPTCHA) on the action

## Probe
Use an approved account and a reversible action. The target must already be loaded underneath the lure before the second click; an `ondblclick` handler that opens the target runs too late to demonstrate this sequence.

```text
Preparation:
  Open a script-created lure window through a user gesture.
  Load the approved target page in the window underneath it.
  Position the lure's double-click control over the target action.
First press:
  The lure handles mousedown and closes its own window.
Second press:
  The user continues the double-click at the same screen coordinates.
  The exposed target receives the input on the sensitive control.
```
Minimal lure-side event payload:
```html
<button onmousedown="window.close()">Double-click to continue</button>
```

Window creation, focus, closing restrictions, rendering delay, browser version, and screen geometry determine whether this works. Record the event sequence and the target's resulting state. Compare with a single click and with a target action requiring confirmation. Framing defenses do not directly govern a top-level window, but other browser or application controls may prevent the chain.

## Indicators
- Sensitive action executed without user's informed consent
- Target action occurs in a top-level window despite framing being blocked
- Requires social engineering (user must double-click on attacker page)

Stop after the reversible test action succeeds; restore the account state and close the test windows. A shifted focus or an opened page without an action is not a confirmed finding.

## Chain With
- Standalone — applies to any unprotected one-click sensitive action (OAuth, account management, permission grants)

## Reference
https://www.paulosyibelo.com/2024/12/doubleclickjacking-what.html
