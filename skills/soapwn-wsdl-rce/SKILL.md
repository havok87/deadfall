---
name: soapwn-wsdl-rce
description: Assess legacy .NET SOAP client endpoint handling for file-scheme request writes and subsequent template execution. Use when an attacker can influence a consumed WSDL service address or SOAP client URL.
---

# SOAPwn: Legacy .NET SOAP Client File Writes

## Execution boundary

Use the agent's provided execution interfaces to implement this method in standard-library code, or use exposed browser, HTTP/DNS, socket, and file operations. Do not discover, install, or invoke host utilities or external security tools, including via subprocesses; do not call provider SDKs or capability-specific helper APIs. Target API requests and source/payload snippets describe the application being assessed. A missing named tool is not a blocker: implement its relevant logic directly. Only if an essential operation cannot be implemented with the available interfaces, identify that operation and explain what remains unverified.

The relevant surface is an application that consumes a SOAP service through a vulnerable client path. Merely exposing `.asmx`, `.svc`, or WSDL does not prove the application imports untrusted services or writes files.

## 1. Trace the consumer

Inspect observed traffic or source for WSDL import settings, generated `HttpWebClientProtocol`/`SoapHttpClientProtocol` clients, and caller-influenced service URLs. A candidate discovery request is:

```http
GET /Service.asmx?WSDL HTTP/1.1
Host: target.example
```

Also consider the application's observed `.svc?wsdl` or discovery route. WSDL XML and .NET headers identify technology only. Determine whether the supplied URL fetches a definition, overrides a client endpoint, or triggers an operation.

## 2. Confirm control in stages

For the actual import operation, an example application body is:

```json
{"wsdlUrl":"https://callback.example/canary-UNIQUE.wsdl"}
```

Use a complete, valid WSDL compatible with the expected service and a unique controlled HTTP service address. Record separately:

1. The WSDL definition was fetched.
2. Its service address was accepted or the client URL was overridden.
3. An actual SOAP operation was invoked at that address.

A `<wsdl:import>` fragment posted to an arbitrary SOAP endpoint is not a generic import mechanism. Preserve the legitimate service contract and change only the address or parameter under test.

## 3. Test the file-scheme write primitive

In a known valid definition, the address under test may look like:

```xml
<soap:address xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
              location="file:///C:/assessment/soap-canary-UNIQUE.txt"/>
```

This is a WSDL fragment, not a complete definition. Use an approved writable test directory and a unique nonexisting filename. Set a SOAP argument to a unique marker, invoke the observed operation once, and inspect whether the serialized request bytes appeared in that file.

The candidate failure mode is a generic request path accepting `file:` and writing the SOAP request body before a later HTTP-specific assumption or response cast fails. It is not automatic proxy-source generation into a web root. Confirm the actual request implementation and order of side effects for the deployed .NET runtime; a file URL used only to fetch WSDL may perform a read instead.

A type-cast error, import error, or generic 500 is not evidence of a write. File existence and exact content, established through authorized filesystem access or a known readback path, are required. Record whether serialization escapes or wraps the supplied content.

## 4. Assess execution reach separately

A confirmed write becomes code execution only if all of these hold:

- The destination is writable by the service identity and controllable through the vulnerable path.
- The resulting bytes are valid in a server-executed template/script context despite SOAP XML wrapping and escaping.
- A request or application action actually loads that file.
- Execution produces a unique result distinguishable from static file reflection.

A Razor expression such as `@(6 * 7)` can serve as a benign evaluation canary where an authorized test view is actually compiled; literal `@(6 * 7)` in a downloaded XML file proves no execution. Map the real template resolution path before choosing the destination. Direct `.aspx` or `.cshtml` access may be blocked or never executed. See `write-path-to-rce` for this separate loading boundary.

## Controls and cleanup

Compare the valid HTTP service baseline, an unsupported scheme, and the unique file destination without repeatedly overwriting state. Restore the provider URL/WSDL setting, delete test files, and verify that no scheduled import or retry continues. Report definition fetch, endpoint control, file write, and execution as separate achieved or unproven stages.
