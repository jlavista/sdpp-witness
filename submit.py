"""Submit a Worker-validated request using the maintainer's local GitHub CLI."""

import argparse
import json
import subprocess

import httpx

from witness import check_subject


ENDPOINT = "https://sdpp-witness-request.ialavista.workers.dev/prepare"
REPO = "jlavista/sdpp-witness"
WORKFLOW = "direct-witness.yml"


def submit(domain, selector):
    check_subject(domain, selector)
    inputs = {"domain": domain, "selector": selector}
    response = httpx.post(ENDPOINT, json=inputs, timeout=15, follow_redirects=False)
    response.raise_for_status()
    plan = response.json()
    if (plan["status"], plan["repo"], plan["workflow"], plan["ref"], plan["inputs"]) != (
            "prepared", REPO, WORKFLOW, "main", inputs):
        raise ValueError("Worker response did not match the requested dispatch")
    subprocess.run(["gh", "workflow", "run", WORKFLOW, "--repo", REPO, "--ref", "main", "--json"],
                   input=json.dumps(inputs), text=True, timeout=30, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain")
    parser.add_argument("selector", help="DNS selector, for example key1")
    args = parser.parse_args()
    submit(args.domain, args.selector)
