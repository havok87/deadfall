---
name: phone-verification
description: Complete SMS verification during authorized signup, login, recovery, or MFA testing using an approved test number and its accessible inbox.
---

# Phone Verification

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Use a number and inbox approved for the test. The workflow depends on observing the SMS message, not on a particular provider API or credential store.

## Workflow

1. **Select a number.** Use an existing approved test number with the country and number type accepted by the target. A public inbox is suitable only for a disposable test account without sensitive information.
2. **Request verification.** Enter the number through the target's normal signup, login, recovery, or MFA flow. Note the request time and which account and action initiated it.
3. **Inspect the inbox.** Read the approved inbox through its available user interface. Match the sender, recipient, message time, and target context so an old or unrelated message is not mistaken for the current code.
4. **Handle delivery delay.** Wait for the expected delivery interval and make a small bounded number of checks. If delivery fails, distinguish a target rejection, unsupported number, rate limit, and delayed message before requesting a new code.
5. **Change number if needed.** If the target rejects the public number, use an approved private test number. Provisioning or purchasing a number requires the user's authorization.
6. **Complete verification.** Check the code's expected format and expiry, submit it to the initiating flow, and verify the intended account state actually changed.

## Rules

- Shared inboxes expose messages to other people; never associate them with sensitive real accounts.
- Keep provider credentials in the environment's approved secret handling mechanism, not in prompts, payloads, or reports.
- A received SMS proves delivery. Claim verification or bypass only after confirming the resulting application state.
- Remove temporary test accounts or release temporary numbers according to the engagement's cleanup requirements.
