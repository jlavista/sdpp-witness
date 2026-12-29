"""Handle GitHub issue events. No signing key is available to these steps."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import httpx

import receipt
from witness import Request


REQUEST = "witness-request"
APPROVAL = "witness-approved"


def api(method, path, payload=None):
    args = ["gh", "api", "--method", method, f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"]
    if payload is not None:
        args.extend(["--input", "-"])
    result = subprocess.run(args, input=json.dumps(payload) if payload is not None else None,
                            capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"GitHub rejected {method} {path}")
    return json.loads(result.stdout) if result.stdout.strip() else None


def labels(issue):
    return {label["name"] for label in issue["labels"]}


def require_maintainers(*actors):
    for actor in dict.fromkeys(actors):
        if not actor or "/" in actor:
            raise ValueError("Invalid GitHub actor")
        permission = api("GET", f"collaborators/{actor}/permission")
        if permission["role_name"] not in {"admin", "maintain"}:
            raise ValueError("Only a repository maintainer can approve an observation")


def require_dispatch(event):
    if (os.environ["GITHUB_REPOSITORY"] != "jlavista/sdpp-witness"
            or os.environ["GITHUB_REF"] != "refs/heads/main"
            or os.environ["GITHUB_EVENT_NAME"] != "workflow_dispatch"
            or event["sender"]["login"] != os.environ["GITHUB_ACTOR"]):
        raise ValueError("Expected a maintainer dispatch on main")
    if event["sender"]["type"] == "Bot":
        actor_id = os.environ["GITHUB_ACTOR_ID"]
        if (not actor_id.isdecimal() or actor_id != os.environ.get("WITNESS_APP_BOT_ID")
                or actor_id != str(event["sender"]["id"]) or os.environ["GITHUB_RUN_ATTEMPT"] != "1"
                or os.environ["GITHUB_TRIGGERING_ACTOR"] != os.environ["GITHUB_ACTOR"]):
            raise ValueError("Unapproved Worker identity or re-run")
    else:
        require_maintainers(os.environ["GITHUB_ACTOR"], os.environ["GITHUB_TRIGGERING_ACTOR"])
    return receipt.event_subject(event)


def require_approval(event):
    issue = event["issue"]
    if (event["action"] != "labeled" or event["label"]["name"] != APPROVAL
            or "pull_request" in issue or not {REQUEST, APPROVAL} <= labels(issue)):
        raise ValueError("Expected a labeled witness issue")
    request = Request.from_issue(issue)
    sender = event["sender"]["login"]
    require_maintainers(sender, os.environ.get("GITHUB_TRIGGERING_ACTOR", sender))
    current = api("GET", f"issues/{request.number}")
    if (current["state"] != "open" or current["id"] != issue["id"] or "pull_request" in current
            or current["body"] != issue["body"] or current["updated_at"] != issue["updated_at"]
            or not {REQUEST, APPROVAL} <= labels(current)):
        raise ValueError("Request changed. Review the domain, selector and full ph and apply a fresh approval.")
    return request


def review(event):
    issue = event["issue"]
    path = f"issues/{issue['number']}"
    if issue["state"] != "open" or "pull_request" in issue or REQUEST not in labels(issue):
        return False
    if event["action"] == "labeled":
        require_approval(event)
        return True
    if event["action"] not in {"opened", "edited"}:
        return False
    if APPROVAL in labels(issue):
        api("DELETE", f"{path}/labels/{APPROVAL}")
    try:
        request = Request.from_issue(issue)
    except ValueError:
        message = ("Invalid request. Enter a lowercase ASCII public domain, a selector like `key1` and the "
                   "full expected Base64 SHA-512 digest (`ph`, including `==`). No URLs, files or private keys.")
    else:
        message = (f"Awaiting maintainer review of `{request.selector}._sdpp.{request.domain}` "
                   f"with `ph={request.ph}` at `{request.url}`. No record has been witnessed yet. "
                   "Publish the exact SDPP JSON matching DNS. For revocation this must be the original approved ph. "
                   "Changing the request requires fresh approval.")
    api("POST", f"{path}/comments", {"body": message})
    return False


def confirm_live(subject, base_url):
    if base_url.rstrip("/") != "https://jlavista.github.io/sdpp-witness":
        raise ValueError("Unexpected Pages URL")
    url = base_url.rstrip("/") + "/" + subject.path.as_posix()
    data = (Path("public") / subject.path).read_bytes()
    # Pages may briefly serve a cached 404 after a successful deployment.
    with httpx.Client(follow_redirects=False, timeout=10) as client:
        for attempt in range(6):
            response = client.get(url)
            if response.status_code == 200 and response.content == data:
                receipt.check_current(subject, receipt.verify(subject, response.content))
                return url
            if attempt == 5:
                raise RuntimeError("Published receipt did not match the committed bytes")
            time.sleep(5)


def complete(event, base_url):
    request = require_approval(event)
    url = confirm_live(receipt.Subject.from_issue(event["issue"]), base_url)
    require_approval(event)
    path = f"issues/{request.number}"
    api("POST", f"{path}/comments", {"body": (
        f"Published a [signed copy of the publisher JSON]({url}) for "
        f"`{request.selector}._sdpp.{request.domain}` (approved original `ph={request.ph}`). "
        "The witness checked the exact URL and three agreeing DNS answers. Only the publisher bytes and "
        "signature fields including the source URL and signing time are signed. Check current DNS separately.")})
    api("PATCH", path, {"state": "closed", "state_reason": "completed"})


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    command = sys.argv[1]
    if command == "review":
        if review(event):
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                output.write("approved=true\n")
    elif command == "check":
        if os.environ["GITHUB_EVENT_NAME"] == "issues":
            require_approval(event)
        else:
            require_dispatch(event)
    elif command == "confirm":
        subject = require_dispatch(event)
        url = confirm_live(subject, os.environ["PAGE_URL"])
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as out:
            out.write(f"[Verified signed observation]({url})\n")
    elif command == "complete":
        complete(event, os.environ["PAGE_URL"])
    elif command == "failed":
        run = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        api("POST", f"issues/{event['issue']['number']}/comments", {"body": (
            f"Could not confirm publication. [Review the workflow run]({run}). "
            "A maintainer can remove and reapply `witness-approved` after addressing the problem.")})
    else:
        raise SystemExit("Expected review, check, complete or failed")


if __name__ == "__main__":
    main()
