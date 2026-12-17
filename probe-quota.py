import dataclasses
import json
import os
import sys
import time
from pathlib import Path

REPO = "T4T3Z0R/package-publication-probe"
MAIN = "6aa7b6d9593b9535e603e454c1ea15338b97883d"

assert os.environ["GITHUB_REPOSITORY"].lower() == REPO.lower()
assert os.environ["GITHUB_REPOSITORY_ID"] == "1495553820"
assert os.environ["GITHUB_REF"] == "refs/heads/r06-c3-quota-diagnostic"
assert os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch"
assert os.environ["GITHUB_RUN_ATTEMPT"] == "1"
assert os.environ["GITHUB_SHA"] == os.environ["EXPECTED_REVISION"]

sys.path.insert(
    0, str(Path(__file__).resolve().parent /
           "frozen/scripts/package-pipeline")
)

import release_approval_policy

assert release_approval_policy.REPOSITORY == "T4T3Z0R/packages"
release_approval_policy.REPOSITORY = REPO

from publisher_github import GitHub, REPOSITORY
from publisher_metadata import metadata_head
from publication_admission import check_main

assert REPOSITORY == REPO

def emit(label, value):
    print(
        "QUOTA_TRACE " + label + " " +
        json.dumps(value, sort_keys=True),
        flush=True,
    )

class TraceGitHub(GitHub):
    def _request(self, operation, method, url, *args, **kwargs):
        assert operation == "rest" and method == "GET"
        assert url.startswith(
            f"https://api.github.com/repos/{REPO}/"
        ) or url == "https://api.github.com/rate_limit"

        response = super()._request(
            operation, method, url, *args, **kwargs
        )

        if url == "https://api.github.com/rate_limit":
            resources = response.json_object()["resources"]
            emit("quota_response", {
                "core": resources.get("core"),
                "graphql": resources.get("graphql"),
            })

        return response

def snapshot(api, label):
    emit(label, {
        "now": time.time(),
        "core": (
            dataclasses.asdict(api._core)
            if api._core is not None else None
        ),
        "graphql": (
            dataclasses.asdict(api._graphql)
            if api._graphql is not None else None
        ),
        "report": api.report(),
    })

def experiment(name, steps):
    api = TraceGitHub()

    for label, action in steps:
        try:
            action(api)
        except Exception as error:
            emit(name + "." + label + ".failure", {
                "type": type(error).__name__,
                "message": str(error),
            })
            snapshot(api, name + "." + label)
            return

        snapshot(api, name + "." + label)

    emit(name + ".completed", True)

experiment("original_harness", [
    ("admit", lambda a: a.admit_capacity()),
    ("main", lambda a: check_main(a.get, MAIN)),
    ("metadata", lambda a: metadata_head(a)),
])

experiment("production_order", [
    ("admission_main", lambda a: check_main(a.admission_get, MAIN)),
    ("admit", lambda a: a.admit_capacity()),
    ("metadata", lambda a: metadata_head(a)),
    ("recheck_main", lambda a: check_main(a.get, MAIN)),
    ("recheck_metadata", lambda a: metadata_head(a)),
])

emit("diagnostic_completed", True)
