"""Handle GitHub issue events. No signing key is available to these steps."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import httpx

from witness import Request, check_observation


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


def require_approval(event):
    issue = event["issue"]
    if (event["action"] != "labeled" or event["label"]["name"] != APPROVAL
            or "pull_request" in issue or not {REQUEST, APPROVAL} <= labels(issue)):
        raise ValueError("Expected a labeled witness issue")
    request = Request.from_issue(issue)
    sender = event["sender"]["login"]
    permission = api("GET", f"collaborators/{sender}/permission")
    if permission["role_name"] not in {"admin", "maintain"}:
        raise ValueError("Only a repository maintainer can approve an observation")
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
                   "Changing the request requires fresh approval.")
    api("POST", f"{path}/comments", {"body": message})
    return False


def complete(event, base_url):
    request = require_approval(event)
    url = base_url.rstrip("/") + "/" + request.path.as_posix()
    file = Path("public") / request.path
    data = file.read_bytes()
    check_observation(request, data)
    expected = [(url, data), (url + ".sdpp", file.with_suffix(".json.sdpp").read_bytes())]
    # Pages may briefly serve a cached 404 after a successful deployment.
    with httpx.Client(follow_redirects=False, timeout=10) as client:
        for attempt in range(6):
            if all((response := client.get(link)).status_code == 200 and response.content == data
                   for link, data in expected):
                break
            if attempt == 5:
                raise RuntimeError("Published receipt or signature did not match the committed bytes")
            time.sleep(5)
    require_approval(event)
    path = f"issues/{request.number}"
    api("POST", f"{path}/comments", {"body": (
        f"Published the signed observation for `{request.selector}._sdpp.{request.domain}` (`ph={request.ph}`): "
        f"[receipt]({url}) and [detached SDPP signature]({url}.sdpp). "
        "The witness checked the labeled HTTPS file against the approved digest and three DNS answers. "
        "This does not give the publisher DNSSEC or override live revocation.")})
    api("PATCH", path, {"state": "closed", "state_reason": "completed"})


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    command = sys.argv[1]
    if command == "review":
        if review(event):
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                output.write("approved=true\n")
    elif command == "check":
        require_approval(event)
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
