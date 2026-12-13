import base64
import collections
import hashlib
import json
import os
import pwd
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = os.environ["GITHUB_REPOSITORY"]
assert REPO.lower() == "t4t3z0r/package-publication-probe"

SOURCE = os.environ["GITHUB_SHA"]
RUN = os.environ["GITHUB_RUN_ID"]
ATTEMPT = os.environ["GITHUB_RUN_ATTEMPT"]
SUFFIX = f"{RUN}-{ATTEMPT}"

BRANCH = f"repo-metadata-{SUFFIX}"
TAG = f"pool-{SUFFIX}"

TOKEN = os.environ.pop("GH_TOKEN")

API = f"https://api.github.com/repos/{REPO}"
RAW = f"https://raw.githubusercontent.com/{REPO}"
POOL = f"https://github.com/{REPO}/releases/download/{TAG}"
SERVER = f"{RAW}/{BRANCH}/x86_64"

FILES = ("probe.db", "probe.db.sig", "probe.files", "probe.files.sig")
COUNTS = collections.Counter()


def run(*args, **kwargs):
    return subprocess.run(
        [str(a) for a in args],
        check=True,
        **kwargs,
    )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect())


def request(method, url, body=None, binary=False, graphql=False):
    kind = "graphql" if graphql else "rest"
    COUNTS[kind] += 1

    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "native-publication-probe",
        "Content-Type": (
            "application/octet-stream" if binary
            else "application/json"
        ),
    }

    if not graphql:
        headers["X-GitHub-Api-Version"] = "2022-11-28"

    data = body if binary else (
        json.dumps(body).encode() if body is not None else None
    )

    req = urllib.request.Request(
        url, data=data, headers=headers, method=method
    )

    with OPENER.open(req, timeout=45) as response:
        print(
            f"API {kind} #{COUNTS[kind]}: "
            f"{method} {response.status}; "
            f"resource={response.headers.get('X-RateLimit-Resource')}; "
            f"remaining={response.headers.get('X-RateLimit-Remaining')}; "
            f"used={response.headers.get('X-RateLimit-Used')}"
        )
        return json.load(response)


def head():
    result = request("GET", f"{API}/git/ref/heads/{BRANCH}")
    return result["object"]["sha"]


def commit(expected, directory, message, broken=None, stale=False):
    additions = [
        {
            "path": f"x86_64/{name}",
            "contents": base64.b64encode(
                (directory / name).read_bytes()
            ).decode(),
        }
        for name in FILES
    ]

    if broken:
        additions.extend(
            {
                "path": f"broken/{name}",
                "contents": base64.b64encode(path.read_bytes()).decode(),
            }
            for name, path in broken.items()
        )

    payload = {
        "query": """
          mutation($input: CreateCommitOnBranchInput!) {
            createCommitOnBranch(input: $input) {
              commit { oid }
            }
          }
        """,
        "variables": {
            "input": {
                "branch": {
                    "repositoryNameWithOwner": REPO,
                    "branchName": BRANCH,
                },
                "expectedHeadOid": expected,
                "message": {"headline": message},
                "fileChanges": {"additions": additions},
            }
        },
    }

    result = request(
        "POST",
        "https://api.github.com/graphql",
        payload,
        graphql=True,
    )

    errors = result.get("errors", [])

    if stale:
        assert errors, "Stale mutation unexpectedly succeeded"
        assert all(
            e.get("type") == "STALE_DATA"
            or "expected branch to point" in e.get("message", "").lower()
            or "expected head oid" in e.get("message", "").lower()
            for e in errors
        ), errors
        print("PASS: Explicit stale-head rejection")
        return None

    assert not errors, errors
    oid = result["data"]["createCommitOnBranch"]["commit"]["oid"]
    assert head() == oid
    print(f"Committed metadata: {oid}")
    return oid


def public_matches(url, expected, scratch):
    COUNTS["public_curl"] += 1
    target = scratch / "download"

    result = subprocess.run(
        [
            "curl", "--silent", "--show-error", "--location",
            "--proto", "=https", "--proto-redir", "=https",
            "--max-redirs", "3",
            "--connect-timeout", "10", "--max-time", "30",
            "--output", str(target),
            "--write-out", "%{http_code} %{num_redirects}",
            url,
        ],
        capture_output=True,
        text=True,
    )

    fields = result.stdout.split()

    if len(fields) == 2:
        status, redirects = fields
        COUNTS["public_redirects"] += int(redirects)
    else:
        status = "000"

    return (
        result.returncode == 0
        and status == "200"
        and target.read_bytes() == expected.read_bytes()
    )


def wait_public(base, paths, scratch):
    start = time.monotonic()
    deadline = start + 330

    while True:
        if all(
            public_matches(f"{base}/{name}", path, scratch)
            for name, path in paths.items()
        ):
            elapsed = time.monotonic() - start
            print(f"PASS: Public bytes verified after {elapsed:.1f}s")
            return

        if time.monotonic() >= deadline:
            raise RuntimeError(f"Public delivery did not converge: {base}")

        time.sleep(10)


def metadata_paths(directory):
    return {name: directory / name for name in FILES}


def build(root, name, version):
    directory = root / f"{name}-{version}"
    directory.mkdir()

    (directory / "PKGBUILD").write_text(f"""
pkgname={name}
pkgver={version}
pkgrel=1
pkgdesc='Synthetic publication probe'
arch=('any')
license=('0BSD')
options=('!debug' '!strip')

package() {{
    install -d "$pkgdir/usr/share/package-publication-probe"
    printf '%s\\n' "$pkgver" > \
"$pkgdir/usr/share/package-publication-probe/$pkgname"
}}
""")

    builder = pwd.getpwnam("probe-builder")
    os.chown(directory, builder.pw_uid, builder.pw_gid)

    run(
        "runuser", "-u", "probe-builder", "--",
        "makepkg", "--noconfirm",
        cwd=directory,
    )

    package = directory / f"{name}-{version}-1-any.pkg.tar.zst"
    assert package.is_file(), package
    return package


def sign(path, fingerprint):
    run(
        "gpg", "--batch", "--yes",
        "--local-user", fingerprint,
        "--detach-sign",
        "--output", str(path) + ".sig",
        path,
    )


def make_metadata(root, name, packages, fingerprint, previous=None):
    directory = root / name
    directory.mkdir()

    database = directory / "probe.db.tar.gz"
    filelist = directory / "probe.files.tar.gz"

    if previous:
        shutil.copyfile(previous / "probe.db", database)
        shutil.copyfile(previous / "probe.files", filelist)

    run("repo-add", "--include-sigs", database, *packages)

    # Replace repo-add's convenience symlinks with regular files.
    for source, destination in (
        (database, directory / "probe.db"),
        (filelist, directory / "probe.files"),
    ):
        if destination.is_symlink():
            destination.unlink()
        shutil.copyfile(source, destination)
        sign(destination, fingerprint)

    return directory


def unchanged_package(first, second):
    def entries(path):
        with tarfile.open(path, "r:gz") as archive:
            return {
                item.name.removeprefix("./"):
                    archive.extractfile(item).read()
                for item in archive
                if item.isfile()
                and item.name.removeprefix("./").startswith("probe-b-1-1/")
            }

    for filename in ("probe.db", "probe.files"):
        before = entries(first / filename)
        after = entries(second / filename)
        assert before and before == after, filename

    print("PASS: Unrelated package metadata preserved byte for byte")


def upload(release_id, paths, scratch):
    for path in paths:
        url = (
            f"https://uploads.github.com/repos/{REPO}"
            f"/releases/{release_id}/assets?"
            + urllib.parse.urlencode({"name": path.name})
        )

        result = request(
            "POST", url, path.read_bytes(), binary=True
        )

        assert result["state"] == "uploaded"
        assert result["name"] == path.name
        assert result["size"] == path.stat().st_size

        digest = result.get("digest")
        if digest:
            assert digest == (
                "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            )

        print(f"Uploaded: {path.name}")

    wait_public(
        POOL,
        {path.name: path for path in paths},
        scratch,
    )


def client_config(root, label, server, keyring, dbpath=None):
    cache = root / f"cache-{label}"
    cache.mkdir()

    config = root / f"{label}.conf"

    config.write_text(
        "[options]\n"
        "Architecture = auto\n"
        "SigLevel = Required TrustedOnly\n"
        f"GPGDir = {keyring}\n"
        f"CacheDir = {cache}\n"
        + (f"DBPath = {dbpath}\n" if dbpath else "")
        + "\n[probe]\n"
        f"CacheServer = {POOL}\n"
        f"Server = {server}\n"
    )

    return config


def install_test(root, label, version, keyring):
    config = client_config(root, label, SERVER, keyring)

    run("pacman", "--config", config, "-Syy", "--noconfirm")
    run("pacman", "--config", config, "-Fyy", "--noconfirm")
    run(
        "pacman", "--config", config,
        "-S", "--noconfirm", "probe-a", "probe-b",
    )

    COUNTS["native_client_rounds"] += 1

    actual = run(
        "pacman", "-Q", "probe-a", "probe-b",
        capture_output=True, text=True,
    ).stdout.splitlines()

    assert actual == [
        f"probe-a {version}-1",
        "probe-b 1-1",
    ], actual

    installed = Path("/usr/share/package-publication-probe")
    assert (installed / "probe-a").read_text().strip() == str(version)
    assert (installed / "probe-b").read_text().strip() == "1"

    print(f"PASS: {label}: {actual}")


def main(root):
    root.chmod(0o755)

    run("useradd", "-m", "probe-builder")

    signer = root / "signer"
    signer.mkdir(mode=0o700)
    os.environ["GNUPGHOME"] = str(signer)

    run(
        "gpg", "--batch", "--pinentry-mode", "loopback",
        "--passphrase", "", "--quick-generate-key",
        "Synthetic Publication Probe <probe@example.invalid>",
        "ed25519", "sign", "1d",
    )

    listing = run(
        "gpg", "--with-colons", "--list-secret-keys",
        capture_output=True, text=True,
    ).stdout

    fingerprint = next(
        line.split(":")[9]
        for line in listing.splitlines()
        if line.startswith("fpr:")
    )

    public_key = root / "probe-public.gpg"

    run(
        "gpg", "--batch", "--output", public_key,
        "--export", fingerprint,
    )

    keyring = root / "client-keyring"
    keyring.mkdir(mode=0o700)

    run("pacman-key", "--gpgdir", keyring, "--init")
    run("pacman-key", "--gpgdir", keyring, "--add", public_key)
    run("pacman-key", "--gpgdir", keyring, "--lsign-key", fingerprint)

    print("\n=== BUILD SYNTHETIC PACKAGES ===")

    a1 = build(root, "probe-a", 1)
    b1 = build(root, "probe-b", 1)
    a2 = build(root, "probe-a", 2)

    for path in (a1, b1, a2):
        sign(path, fingerprint)

    v1 = make_metadata(root, "v1", [a1, b1], fingerprint)
    v2 = make_metadata(root, "v2", [a2], fingerprint, previous=v1)

    unchanged_package(v1, v2)

    print("\n=== INITIAL API BUDGET ===")

    initial = request("GET", "https://api.github.com/rate_limit")
    print(json.dumps(initial["resources"], sort_keys=True))

    request(
        "POST", f"{API}/git/refs",
        {"ref": f"refs/heads/{BRANCH}", "sha": SOURCE},
    )

    assert head() == SOURCE

    release = request(
        "POST", f"{API}/releases",
        {
            "tag_name": TAG,
            "target_commitish": SOURCE,
            "name": TAG,
            "draft": False,
            "prerelease": False,
        },
    )

    release_id = release["id"]

    def assets(*packages):
        return [
            path
            for package in packages
            for path in (package, Path(str(package) + ".sig"))
        ]

    print("\n=== TEST 1: INITIAL PUBLICATION ===")

    upload(release_id, assets(a1, b1), root)

    oid1 = commit(SOURCE, v1, "Publish initial signed metadata")
    wait_public(SERVER, metadata_paths(v1), root)
    install_test(root, "initial", 1, keyring)

    print("\n=== TEST 2: INTERRUPTED BEFORE METADATA COMMIT ===")

    upload(release_id, assets(a2), root)

    assert head() == oid1
    wait_public(SERVER, metadata_paths(v1), root)
    install_test(root, "staged-successor", 1, keyring)

    print("\n=== TEST 3: CONDITIONAL SUCCESSOR COMMIT ===")

    broken = {
        "probe.db": v2 / "probe.db",
        "probe.db.sig": v1 / "probe.db.sig",
    }

    oid2 = commit(
        oid1, v2, "Publish successor signed metadata",
        broken=broken,
    )

    wait_public(SERVER, metadata_paths(v2), root)
    install_test(root, "successor", 2, keyring)

    print("\n=== TEST 4: STALE EXPECTED HEAD ===")

    commit(oid1, v1, "Forbidden stale restoration", stale=True)
    assert head() == oid2

    print("\n=== TEST 5: MISMATCHED DATABASE SIGNATURE ===")

    broken_server = f"{RAW}/{oid2}/broken"
    wait_public(broken_server, broken, root)

    bad_db = root / "bad-db"
    bad_db.mkdir()
    (bad_db / "local").mkdir()
    (bad_db / "sync").mkdir()

    bad_config = client_config(
        root, "negative", broken_server, keyring, bad_db
    )

    result = subprocess.run(
        [
            "pacman", "--config", str(bad_config),
            "-Syy", "--noconfirm",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    print(result.stdout)

    assert result.returncode != 0
    assert re.search(
        r"PGP signature|signature.*invalid|invalid.*signature",
        result.stdout, re.I,
    ), "Failure was not identified as a signature rejection"

    print("PASS: Native pacman rejected mismatched metadata")

    print("\n=== TEST 6: RESTORE EXACT PREDECESSOR ===")

    oid3 = commit(oid2, v1, "Restore exact predecessor metadata")
    assert oid3 != oid1
    wait_public(SERVER, metadata_paths(v1), root)
    install_test(root, "restored-predecessor", 1, keyring)

    print("\n=== TEST 7: RETAINED PACKAGE INVENTORY ===")

    inventory = request(
        "GET", f"{API}/releases/{release_id}/assets?per_page=100"
    )

    assert len(inventory) == 6
    assert {item["name"] for item in inventory} == {
        path.name for path in assets(a1, b1, a2)
    }

    wait_public(
        POOL,
        {path.name: path for path in assets(a1, b1, a2)},
        root,
    )

    assert head() == oid3

    print("\n=== FINAL API BUDGET ===")

    final = request("GET", "https://api.github.com/rate_limit")
    print(json.dumps(final["resources"], sort_keys=True))

    print(f"Metadata branch: {BRANCH}")
    print(f"Package pool: {TAG}")
    print(f"Restored metadata commit: {oid3}")

    print("\n=== ALL PUBLICATION PROBE TESTS PASSED ===")


with tempfile.TemporaryDirectory(prefix="publication-probe-") as tmp:
    try:
        main(Path(tmp))
    finally:
        print("\n=== REQUEST ACCOUNTING ===")
        print(json.dumps(dict(COUNTS), sort_keys=True, indent=2))
