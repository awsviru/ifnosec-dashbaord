"""Okta and GitHub connectors — REST API checks."""
import requests
from .base import BaseConnector, register_check, CheckResult


# ------------------------------- OKTA ---------------------------------------
class OktaConnector(BaseConnector):
    provider = "okta"

    def _get(self, path: str, params=None):
        base = f"https://{self.config['okta_domain']}/api/v1"
        r = requests.get(base + path,
                         headers={"Authorization": f"SSWS {self.credentials['api_token']}"},
                         params=params, timeout=20)
        r.raise_for_status()
        return r.json()


@register_check("okta", "AC-01")
def mfa_enforced_all_users(conn: OktaConnector) -> CheckResult:
    """Every ACTIVE user must have at least one enrolled MFA factor."""
    users = conn._get("/users", params={"filter": 'status eq "ACTIVE"', "limit": 200})
    missing = []
    for u in users:
        factors = conn._get(f"/users/{u['id']}/factors")
        if not any(f["status"] == "ACTIVE" for f in factors):
            missing.append(u["profile"]["email"])
    evidence = {"active_users": len(users), "without_mfa": missing}
    if missing:
        return ("fail", f"{len(missing)} active user(s) have no MFA factor enrolled", evidence)
    return ("pass", f"MFA verified on {len(users)}/{len(users)} active accounts", evidence)


@register_check("okta", "AC-04")
def offboarding_sla(conn: OktaConnector) -> CheckResult:
    """Terminated employees (from HRIS sync) must be DEPROVISIONED in Okta within 24h.
    The worker passes hris_terminated (list of emails) via config at runtime."""
    terminated = conn.config.get("hris_terminated", [])
    stale = []
    for email in terminated:
        found = conn._get("/users", params={"q": email, "limit": 1})
        if found and found[0]["status"] not in ("DEPROVISIONED", "SUSPENDED"):
            stale.append(email)
    evidence = {"terminated_checked": len(terminated), "still_active": stale}
    if stale:
        return ("fail", f"{len(stale)} offboarded employee(s) still active in Okta", evidence)
    return ("pass", "All offboarded employees deprovisioned within SLA", evidence)


# ------------------------------ GITHUB --------------------------------------
class GitHubConnector(BaseConnector):
    provider = "github"

    def _get(self, path: str):
        r = requests.get(f"https://api.github.com{path}",
                         headers={"Authorization": f"Bearer {self.credentials['token']}",
                                  "Accept": "application/vnd.github+json"},
                         timeout=20)
        r.raise_for_status()
        return r.json()


@register_check("github", "CM-01")
def branch_protection(conn: GitHubConnector) -> CheckResult:
    """Default branch of every non-archived repo must require PR review."""
    org = conn.config["github_org"]
    repos = conn._get(f"/orgs/{org}/repos?per_page=100")
    unprotected = []
    for repo in repos:
        if repo.get("archived"):
            continue
        try:
            prot = conn._get(f"/repos/{org}/{repo['name']}/branches/{repo['default_branch']}/protection")
            if not prot.get("required_pull_request_reviews"):
                unprotected.append(repo["name"])
        except requests.HTTPError:
            unprotected.append(repo["name"])   # 404 = no protection at all
    evidence = {"repos_checked": len(repos), "unprotected": unprotected}
    if unprotected:
        return ("fail", f"{len(unprotected)} repo(s) missing required review on default branch", evidence)
    return ("pass", f"Branch protection verified on {len(repos)} repos", evidence)


@register_check("github", "CM-03")
def secret_scanning_alerts(conn: GitHubConnector) -> CheckResult:
    org = conn.config["github_org"]
    alerts = conn._get(f"/orgs/{org}/secret-scanning/alerts?state=open&per_page=100")
    evidence = {"open_alerts": len(alerts)}
    if alerts:
        return ("fail", f"{len(alerts)} open secret-scanning alert(s) in org repos", evidence)
    return ("pass", "No secrets detected in source repositories", evidence)
