---
name: salesforce-aura-testing
description: Assess Salesforce Experience Cloud Aura guest permissions across create, read, update, and delete independently, using controlled records and the community's actual Aura context.
---

# Salesforce Aura Guest CRUD Assessment

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

Read and write permissions are separate. A denied read does not establish denied creation, update, or deletion. Build a per-community, per-object CRUD matrix and compare observed access with the intended guest workflow.

Use disposable records for writes and restrict object coverage to the authorized scope. Public case creation can be intentional; successful access becomes a finding only when it violates the intended permission boundary.

## 1. Confirm guest Aura access

Record a valid community request to `/s/sfsites/aura` or its deployed equivalent and preserve required form fields such as `message`, `aura.context`, `aura.pageURI`, and any applicable token. Test it without authenticated cookies. Obtain context from the actual community page rather than inventing descriptors or reusing stale values.

An action in the decoded `message` has this general shape:

```json
{"actions":[{"id":"1;a","descriptor":"OBSERVED_CONTROLLER/ACTION$getConfigData","callingDescriptor":"UNKNOWN","params":{}}]}
```

The descriptor is a placeholder for an observed valid action, not a literal endpoint. Namespace prefixes such as `aura://` or `serviceComponent://` are implementation-dependent; derive them from valid traffic or source.

If `getConfigData` returns `apiNamesToKeyPrefixes`, use it as an object inventory. This map does not prove that every listed object is accessible.

## 2. Prioritize objects and operations

Candidates include Case (`500`), Contact (`003`), Lead (`00Q`), EmailMessage (`02s`), ContentDocument (`069`), Attachment (`00P`), User (`005`), NetworkMember (`0DO`), and custom objects ending in `__c`. Use the actual map and permission model as authority.

| Operation | Candidate action | Controlled test |
|---|---|---|
| Read by ID | `DetailController/ACTION$getRecord` | Known fixture record owned by another controlled role |
| Read list | `SelectableListDataProvider/ACTION$getItems` | Object-specific query using `entityNameOrId` |
| Create | `DetailController/ACTION$saveRecord` | Minimal required fields and a unique marker |
| Update | Observed `saveRecord` action | Change a marker on a disposable existing record |
| Delete | Observed `RecordUiController` delete action | Delete a record created for this test |

Action availability, namespaces, and parameter shapes vary. Start from a valid request and change one variable at a time. For example, a Case create input may contain:

```json
{"recordInput":{"apiName":"Case","fields":{"Subject":"audit-UNIQUE","Description":"Authorized guest-permission test"}}}
```

For update, include the fixture ID in the location required by the observed action. Do not guess real users' record IDs for destructive operations. A record ID leaked from a page is an inventory lead, not permission to modify it.

## 3. Interpret and verify

| Result | Interpretation |
|---|---|
| `SUCCESS` with data | Check whether the guest is intended to see those fields/records |
| `SUCCESS` with a created/updated ID | Verify the persisted change using the controlled record owner |
| `SUCCESS` plus `inaccessible:true` | Record-level read denial; other CRUD operations remain untested |
| `ERROR` and no access to Apex class | Controller access denied for this request context |
| Empty actions/unregistered controller | Request/action mismatch or unavailable controller |
| Internal error and Error ID | Failure requiring diagnosis; does not prove partial permission |

Keep denied controls and distinguish field-level, object-level, record-level, and controller-level decisions. An intended guest's own User record, object configuration map, API-version list, or exposed identifier is not automatically a privilege escalation.

## 4. Compare communities and clean up

Communities in the same organization can use different guest profiles. Repeat relevant matrix entries for each in-scope community path, with its own context and authentication baseline. Do not infer one community's permissions from another.

Remove created records and files, restore modified fixture fields, and verify deletion through the owner account. Record any triggered automation, email, or workflow side effects. Report the specific unauthorized CRUD operation and data sensitivity, with baseline request, guest request, persisted result, and denied control.
