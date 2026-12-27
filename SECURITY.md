# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
"Report a vulnerability" button on the repository's Security tab rather than
in a public issue. Include the version, the command line and, if possible, a
minimal synthetic input that reproduces the problem.

You can expect an acknowledgement within a week.

## Scope notes

modsec-sum reads untrusted, attacker-influenced data (audit logs). Issues
such as crashes or unbounded memory use on crafted input, terminal escape
injection in text output, formula injection in CSV output, or generated
exclusion snippets that could be broken out of by crafted paths or parameter
names are in scope.

The false-positive report and the draft exclusions are heuristics; a
suggestion that turns out to be unwise is not a vulnerability, which is why
every snippet is marked as a draft to review.
