# Scope and threat model

Concern: known-vulnerable direct and transitive Python dependencies. Out of scope: malicious packages, dependency confusion, typosquatting, build-system compromise, and proving exploitability. "Affected version" is established by advisory ranges; "imported by the application" is a static import scan; neither proves reachability.
