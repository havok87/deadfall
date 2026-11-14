# Interpreting the PHP host probe

The probe makes one GET request to an explicit HTTP(S) URL, inspects `Server`
and `X-Powered-By` headers, and closes without reading the response body.
It does not follow redirects, send credentials, search for diagnostic pages,
or exercise a vulnerability. Connection and TLS failures are inconclusive.

Version evidence is compared against the PHP Group CNA records stored in
`../advisories.json`. Both records list fix thresholds for the 8.2, 8.3,
8.4 and 8.5 branches. The probe uses only those recorded ranges and includes
the criteria's verification date in every result.

A matching banner is a lead for package verification. Establish which PHP
package/build serves the application and whether its distributor has backported
the fix. Different URLs or load-balanced backends may expose different versions.
A hidden banner, static frontend, authentication gateway, or unrelated proxy
response cannot establish that PHP is absent or unaffected.

`no_affected_version_detected` describes the disclosed versions for these
advisories only. It is not a host-wide vulnerability verdict. Unknown branches
and absent version evidence return `inconclusive`; all results say that
exploitability was not tested.

For remediation verification, inspect the installed package and applicable
vendor advisory, apply the supported update, and run the application's ordinary
regression checks. Retain the package and configuration evidence with the
assessment. No memory-corruption, upload-injection, file-inclusion or command
execution test is required by this detection workflow.
