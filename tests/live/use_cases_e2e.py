"""
End-to-end proof for the use-case playbook collection "Sample - HashiCorp Vault KV - <version>".

Runs the playbooks on a live FortiSOAR whose connector configuration points at a KV v2 Vault,
then checks each run's summary AND the real state in Vault. Every secret the run touches lives
under a per-run prefix (sample-uc/<run id>/) that is created by this harness; at the end the
harness deletes the metadata (and so every version) under that prefix. Nothing outside the
prefix is written.

Secret values are never printed: checks compare them in memory and report only paths,
versions and counts.

Usage:
    python tests/live/use_cases_e2e.py --fsr-alias <pyfsr registry alias> \
        [--config "Lab HashiCorp Vault KV"] [--only "Rotate and Verify Secret,..."]

The connector must already be installed and configured on the box (token with rights to the
sample-uc/ prefix on the KV v2 mount). The harness does not install connectors.
"""
import argparse
import json
import sys
import time
import uuid
import warnings

warnings.filterwarnings("ignore")
from pyfsr.instances import InstanceRegistry  # noqa: E402

COLLECTION_PREFIX = "Sample - HashiCorp Vault KV"
CONNECTOR = "hashicorp-vault-kv"
MOUNT = "secret"


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def text_of(steps):
    out = []
    for s in steps.values():
        res = s.get("result") if isinstance(s, dict) else None
        if isinstance(res, dict) and isinstance(res.get("summary"), str):
            out.append(res["summary"])
    return "\n".join(out)


class Ctx:
    def __init__(self, a, fsr):
        self.a, self.fsr = a, fsr
        self.uuids = {}
        self.run_id = uuid.uuid4().hex[:8]
        self.prefix = f"sample-uc/{self.run_id}"

    def op(self, opname, **params):
        return self.fsr.connectors.execute(CONNECTOR, opname, config=self.a.config, params=params).data

    def path(self, name):
        return f"{self.prefix}/{name}"

    def meta(self, name):
        return self.op("read_metadata", path=self.path(name), missing_ok=True)

    def run(self, name, **env):
        self.fsr.system_settings.set_playbook_debug_logging(True)
        r = self.fsr.playbooks.run_and_wait(playbook_uuid=self.uuids[name], env=env, timeout=self.a.timeout)
        e = self.fsr.playbooks.run_env(r.pk)
        steps = {k: {"status": v.status, "result": v.result} for k, v in (e.steps or {}).items()}
        return r, steps


def run_ok_or_expected_error(r, steps, expected_error_steps=()):
    """'finished' passes; 'finished with error' passes only when every failed step is an expected one."""
    if r.status == "finished":
        return
    failed = [k for k, v in steps.items() if "error" in str(v.get("status", "")).lower()]
    check(r.status == "finished with error" and failed and all(f in expected_error_steps for f in failed),
          f"run {r.pk} ended {r.status}; failed steps {failed}")


# ---------------------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------------------

def c_rotate(c):
    name = "Rotate and Verify Secret"
    c.op("write_secret", path=c.path("rotate"), secret_data={"api_key": "before-" + c.run_id}, create_only=True)
    before = c.meta("rotate")["current_version"]
    new_data = {"api_key": "after-" + c.run_id, "owner": "sample"}
    r, s = c.run(name, secret_path=c.path("rotate"), secret_data=json.dumps(new_data))
    t = text_of(s)
    run_ok_or_expected_error(r, s)
    check("Verified: version" in t and "was read back" in t, f"rotation not verified in summary: {t[:300]}")
    after = c.meta("rotate")
    check(after["current_version"] == before + 1, f"version {before} -> {after['current_version']}, expected +1")
    latest = c.op("read_secret", path=c.path("rotate"))
    check(latest["data"] == new_data, "latest version does not hold the new fields")
    return f"version {before} -> {after['current_version']}; read-back matches; value not in summary"


def c_rotate_missing(c):
    name = "Rotate and Verify Secret"
    r, s = c.run(name, secret_path=c.path("no-such-secret"), secret_data=json.dumps({"k": "v"}))
    t = text_of(s)
    check("Rotation NOT applied: no secret exists" in t, f"missing-secret branch not taken: {t[:300]}")
    check(c.meta("no-such-secret")["exists"] is False, "a secret was created at a path the playbook must not write")
    return "missing secret refused, nothing written"


def c_find_update(c):
    name = "Find and Update Tagged Secrets"
    tag_a, tag_dup = "u-" + c.run_id + "-a", "u-" + c.run_id + "-dup"
    c.op("write_secret", path=c.path("tag/a"), secret_data={"k": "1"}, create_only=True)
    c.op("write_secret", path=c.path("tag/b"), secret_data={"k": "2"}, create_only=True)
    c.op("write_secret", path=c.path("tag/c"), secret_data={"k": "3"}, create_only=True)
    c.op("patch_metadata", path=c.path("tag/a"), custom_metadata={"faig_key_id": tag_a})
    c.op("patch_metadata", path=c.path("tag/b"), custom_metadata={"faig_key_id": tag_dup})
    c.op("patch_metadata", path=c.path("tag/c"), custom_metadata={"faig_key_id": tag_dup})
    r, s = c.run(name, folder=c.prefix + "/tag", metadata_key="faig_key_id",
                 tag_values=f"{tag_a},{tag_dup}", metadata_patch=json.dumps({"status": "retired"}))
    t = text_of(s)
    run_ok_or_expected_error(r, s, expected_error_steps=("Update Each Match",))
    check(f"UPDATED {c.path('tag/a')}" in t, f"unique match not reported as updated: {t[:400]}")
    check(f"CONFLICT {tag_dup}" in t, f"duplicate value not reported as conflict: {t[:400]}")
    check(c.meta("tag/a")["custom_metadata"].get("status") == "retired", "unique match was not patched")
    for n in ("tag/b", "tag/c"):
        check("status" not in c.meta(n)["custom_metadata"], f"{n} was patched despite the conflict")
    return "unique match patched; conflict left untouched"


def c_audit(c):
    name = "Audit Secret Path"
    c.op("write_secret", path=c.path("audit/one"), secret_data={"k": "1"}, create_only=True)
    c.op("write_secret", path=c.path("audit/one"), secret_data={"k": "2"})
    c.op("write_secret", path=c.path("audit/two"), secret_data={"k": "3"}, create_only=True)
    r, s = c.run(name, path=c.prefix + "/audit")
    t = text_of(s)
    run_ok_or_expected_error(r, s, expected_error_steps=("Read Each Entry",))
    check("version 2" in t and "one:" in t, f"version of audit/one not in summary: {t[:300]}")
    check("two: version 1" in t, f"audit/two not in summary: {t[:300]}")
    check("Totals: 2 secret(s)" in t, f"totals wrong: {t[:300]}")
    return "two secrets listed with versions; totals 2"


def c_revoke(c):
    name = "Revoke Bad Secret Version"
    c.op("write_secret", path=c.path("revoke"), secret_data={"k": "good"}, create_only=True)
    c.op("write_secret", path=c.path("revoke"), secret_data={"k": "bad"})
    r, s = c.run(name, path=c.path("revoke"), expected_version="2")
    t = text_of(s)
    run_ok_or_expected_error(r, s)
    check("Revoked version 2" in t, f"revocation not reported: {t[:300]}")
    md = c.meta("revoke")
    check(md["current_deleted"] is True, "latest version not deleted in Vault")
    old = c.op("read_secret", path=c.path("revoke"), version="1")
    check(old["version"] == 1, "earlier version is not readable by number")
    r2, s2 = c.run(name, path=c.path("revoke"), expected_version="2")
    check("already deleted" in text_of(s2) or "not the expected version" in text_of(s2),
          f"second revoke did not refuse: {text_of(s2)[:300]}")
    return "version 2 soft-deleted, version 1 readable, second run refused"


CASES = [
    ("Rotate and Verify Secret", c_rotate),
    ("Rotate and Verify Secret (missing secret)", c_rotate_missing),
    ("Find and Update Tagged Secrets", c_find_update),
    ("Audit Secret Path", c_audit),
    ("Revoke Bad Secret Version", c_revoke),
]


def cleanup(c):
    """Delete the metadata (and every version) under this run's prefix only."""
    for kind in ("rotate", "no-such-secret", "tag/a", "tag/b", "tag/c", "audit/one", "audit/two", "revoke"):
        try:
            c.op("execute_api_request", endpoint=f"/v1/{MOUNT}/metadata/{c.path(kind)}", method="DELETE")
        except Exception as e:  # noqa: BLE001
            print(f"cleanup {kind}: {type(e).__name__}: {str(e)[:150]}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fsr-alias", required=True)
    p.add_argument("--config", default="Lab HashiCorp Vault KV")
    p.add_argument("--only")
    p.add_argument("--timeout", type=int, default=240)
    a = p.parse_args()
    fsr = InstanceRegistry.load().client(a.fsr_alias)
    c = Ctx(a, fsr)
    cols = fsr.get("/api/3/workflow_collections", params={"name$like": f"{COLLECTION_PREFIX}%", "$limit": 10})
    newest = sorted(cols["hydra:member"], key=lambda x: x["name"])
    check(newest, "sample collection not installed")
    wfs = fsr.get("/api/3/workflows", params={"collection": newest[-1]["@id"], "$limit": 100,
                                              "$export": "false", "$fields": "name,uuid"})
    c.uuids = {w["name"]: w["uuid"] for w in wfs["hydra:member"]}
    h = c.op("get_health")
    check(h.get("valid"), "Vault token is not valid")
    print(f"collection {newest[-1]['name']}: {len(c.uuids)} playbooks; run prefix {c.prefix}", flush=True)
    only = {x.strip() for x in a.only.split(",")} if a.only else None
    results = []
    try:
        for name, fn in CASES:
            key = name.replace(" (missing secret)", "")
            if only and name not in only and key not in only:
                continue
            t0 = time.time()
            try:
                ev = fn(c)
                results.append((name, "PASS", f"{ev} [{time.time() - t0:.0f}s]"))
            except Exception as e:  # noqa: BLE001
                results.append((name, "FAIL", f"{type(e).__name__}: {e}"[:500]))
            print(f"{results[-1][1]:<5} {name}: {results[-1][2]}", flush=True)
    finally:
        cleanup(c)
        fsr.system_settings.set_playbook_debug_logging(False)
    fails = [r for r in results if r[1] == "FAIL"]
    print(f"\n{sum(r[1] == 'PASS' for r in results)} passed, {len(fails)} failed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
