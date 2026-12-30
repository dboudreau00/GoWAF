# Security policy

Report vulnerabilities privately through
[GitHub's reporting form](https://github.com/dboudreau00/GoWAF/security/advisories/new).
Please do not open a public issue first.

Fixes go into the `main` branch.

**In scope:** ways to get a request past inspection that the rules would have blocked, ways to
take the proxy down with little effort, anything that reaches the console without the
password, and secrets that end up in a log or a response.

**Out of scope:** attacks the OWASP Core Rule Set does not detect. Report those to the
[CRS project](https://github.com/coreruleset/coreruleset). If a request gets through GoWAF but
the CRS blocks it elsewhere, that is in scope.
