"""PR1a's done-check: every vector names its kind and parties, the schemas validate every document in
it, and its expectations agree with the harness's own cross-checks (tests/reference.py)."""

from __future__ import annotations

import functools
import hashlib
import json
import subprocess
import sys

import pytest

import reference as ref
from support import REPO, VECTORS, b64u_decode, codes, errors, known_codes, strategies, strict_loads


def _load():
    paths = sorted(p for p in VECTORS.rglob("*.json") if p.parent != VECTORS)
    return [(p, json.loads(p.read_text("utf-8"))) for p in paths]


ALL = _load()
PURE = [v for _, v in ALL if v["kind"] == "pure"]
SCENARIOS = [v for _, v in ALL if v["kind"] == "scenario"]


def _ids(vectors):
    return [v["id"] for v in vectors]


def by_operation(op):
    vectors = [v for v in PURE if v["inputs"]["operation"] == op]
    return pytest.mark.parametrize("vector", vectors, ids=_ids(vectors))


scenarios = pytest.mark.parametrize("vector", SCENARIOS, ids=_ids(SCENARIOS))


@functools.cache
def transport_private_key() -> bytes:
    keys = json.loads((VECTORS / "test-keys.json").read_text("utf-8"))["keys"]
    return b64u_decode(keys["test-transport"]["private_key_pkcs8"])


def agrees(got: dict, expected: dict) -> bool:
    """ok and code must match exactly; any other key the vector lists must match too."""
    return (got["ok"] == expected["ok"] and got.get("code") == expected.get("code")
            and all(got.get(k) == v for k, v in expected.items()))


# --------------------------------------------------------------------------------------------
# Every vector


def test_there_are_vectors_of_both_kinds():
    assert len(PURE) >= 200 and len(SCENARIOS) >= 30


@pytest.mark.parametrize("path,vector", ALL, ids=[str(p.relative_to(VECTORS)) for p, _ in ALL])
def test_vector_file_shape(path, vector):
    problems = [f"{list(e.absolute_path)}: {e.message[:200]}" for e in errors("vector", vector)]
    assert not problems, problems
    assert path.name == f"{vector['id']}.json"
    assert path.parent.name == vector["group"] and path.parent.parent.name == vector["kind"]


def test_vector_ids_are_unique():
    ids = [v["id"] for _, v in ALL]
    assert len(ids) == len(set(ids))


def test_index_lists_every_vector_with_its_kind_and_parties():
    index = json.loads((VECTORS / "index.json").read_text("utf-8"))
    files = {str(p.relative_to(VECTORS)): v for p, v in ALL}
    assert index["count"] == len(files) == len(index["vectors"])
    for entry in index["vectors"]:
        v = files[entry["path"]]
        assert entry == {"id": v["id"], "kind": v["kind"], "group": v["group"], "parties": list(v["expect"]),
                         "path": entry["path"]}
        if v["kind"] == "pure":
            assert entry["parties"] == ["library"]
        else:
            assert set(entry["parties"]) <= {"personalid", "vault"} and entry["parties"]


def test_generator_reproduces_the_committed_vectors():
    run = subprocess.run([sys.executable, "-I", str(REPO / "tools" / "generate_vectors.py"), "--check"],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def _codes_in(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "code" and isinstance(value, str):
                yield value
            elif key == "flags":
                yield from value
            else:
                yield from _codes_in(value)
    elif isinstance(node, list):
        for value in node:
            yield from _codes_in(value)


def test_every_expected_code_is_a_known_code():
    unknown = {(v["id"], c) for _, v in ALL for c in _codes_in(v["expect"]) if c not in known_codes()}
    assert not unknown


def test_test_key_is_labelled_test_only():
    doc = json.loads((VECTORS / "test-keys.json").read_text("utf-8"))
    assert doc["warning"].startswith("TEST ONLY")
    assert list(doc["keys"]) == ["test-transport"]


# --------------------------------------------------------------------------------------------
# pure vectors, by operation


@by_operation("parse_id")
def test_parse_id(vector):
    i = vector["inputs"]
    assert ref.parse_id(i["id"], i["id_schemes"]) == vector["expect"]["library"]
    assert ref.step1_schema_agrees(i["id"]), "common.schema.json#/$defs/composite_id disagrees with step 1"


@by_operation("check_header")
def test_check_header(vector):
    expected = vector["expect"]["library"]
    assert ref.check_header(vector["inputs"]["envelope"]) == expected


@by_operation("open")
def test_open(vector):
    expected = vector["expect"]["library"]
    assert ref.open_envelope(vector["inputs"]["envelope"], transport_private_key()) == expected


@by_operation("seal")
def test_seal(vector):
    i = vector["inputs"]
    compact = ref.seal(i["protected"], i["plaintext"], b64u_decode(i["cek"]), b64u_decode(i["iv"]), i["encrypted_key"])
    assert compact == vector["expect"]["library"]["envelope"]
    opened = ref.open_envelope(compact, transport_private_key())
    assert opened["ok"] and opened["plaintext"] == i["plaintext"]


@by_operation("check_record")
def test_check_record(vector):
    i = vector["inputs"]
    assert agrees(ref.check_record(i["type"], i["record"], i["header_model_sha256"]), vector["expect"]["library"])


@by_operation("check_metadata")
def test_check_metadata(vector):
    i = vector["inputs"]
    assert agrees(ref.check_metadata(i["type"], i["metadata"], i["header"]), vector["expect"]["library"])


@by_operation("validate")
def test_validate(vector):
    i = vector["inputs"]
    problems = errors(i["schema"], i["document"])
    assert (not problems) == vector["expect"]["library"]["ok"], [e.message[:200] for e in problems]


@by_operation("model_sha256")
def test_model_sha256(vector):
    assert agrees(ref.model_sha256(vector["inputs"]["files"]), vector["expect"]["library"])


@by_operation("verify_bundle")
def test_verify_bundle(vector):
    i = vector["inputs"]
    got = ref.verify_bundle(i["config_resource"], i["manifest"], i["files"], i["installed"])
    assert agrees(got, vector["expect"]["library"])


def test_manifest_edits_change_bundle_sha256_but_not_model_sha256():
    found = {v["id"]: v["expect"]["library"] for v in PURE if v["group"] == "manifest"}
    base = found["manifest-bundle-valid"]
    for edited in ("manifest-requires-changed", "manifest-provenance-changed"):
        assert found[edited]["model_sha256"] == base["model_sha256"]
        assert found[edited]["bundle_sha256"] != base["bundle_sha256"]


# --------------------------------------------------------------------------------------------
# scenario vectors

FLAGGED_AT_VAULT = {c["code"] for s in ("processing", "vault_recheck") for c in codes()[s]["codes"] if c["flagged"]}
FLAGGED_AT_SUBMISSION = {c["code"] for c in codes()["submission"]["codes"] if c["flagged"]}
SAMPLES = {"number": 0, "integer": 0, "string": "", "boolean": False, "object": {}, "array": [], "null": None}


def substitute(node, path=()):
    """Replace {"$type": t} and {"$in": [...]} matchers with a sample value; return it and the matcher paths."""
    if isinstance(node, dict) and len(node) == 1 and next(iter(node)) in ("$type", "$in"):
        (key, value), = node.items()
        assert (value in SAMPLES) if key == "$type" else (isinstance(value, list) and value), node
        return (SAMPLES[value] if key == "$type" else value[0]), [path]
    if isinstance(node, dict):
        out, paths = {}, []
        for k, v in node.items():
            out[k], p = substitute(v, path + (k,))
            paths += p
        return out, paths
    if isinstance(node, list):
        out, paths = [], []
        for i, v in enumerate(node):
            item, p = substitute(v, path + (i,))
            out.append(item)
            paths += p
        return out, paths
    return node, []


def schema_problems(schema: str, expected: dict) -> list[str]:
    """Errors in an expected message, ignoring those at a matcher, whose sample value is arbitrary."""
    instance, matchers = substitute(expected)
    return [f"{list(e.absolute_path)}: {e.message[:160]}" for e in errors(schema, instance)
            if not any(tuple(e.absolute_path)[: len(m)] == m for m in matchers)]


def vault_results(vector) -> dict[str, tuple[int, dict]]:
    found = {}
    for s in vector["expect"].get("vault", {}).get("steps", []):
        for m in s["outbox"]:
            if m["type"] == "action_result":
                assert m["action_id"] not in found, f"two results for {m['action_id']}"
                found[m["action_id"]] = (s["step"], m["result"])
    return found


@scenarios
def test_scenario_steps_are_in_time_order(vector):
    times = [vector["clock"]] + [s["at"] for s in vector["steps"]]
    assert times == sorted(times)


@scenarios
def test_each_party_expects_exactly_its_own_steps(vector):
    steps = vector["steps"]
    for party, kinds in (("personalid", {"submit"}), ("vault", {"deliver", "tick"})):
        if party not in vector["expect"]:
            continue
        own = [i for i, s in enumerate(steps) if kinds & set(s)]
        assert own, f"{party} has no steps"
        assert [s["step"] for s in vector["expect"][party]["steps"]] == own


@scenarios
def test_expected_messages_match_their_schemas(vector):
    problems = []
    for s in vector["expect"].get("personalid", {}).get("steps", []):
        for m in s["sends"]:
            problems += schema_problems("inbox.v1", m)
    for s in vector["expect"].get("vault", {}).get("steps", []):
        for m in s["outbox"]:
            problems += schema_problems("outbox.v1", m)
    assert not problems


@scenarios
def test_submissions_are_sound(vector):
    """Every submitted envelope opens, and its record and metadata are valid; refusals come from state."""
    members = {m["user"]: m["uaid"] for a in vector["inputs"].get("applications", []) for m in a["members"]}
    for s in vector["steps"]:
        if "submit" not in s:
            continue
        assert s["submit"]["user"] in members
        request = s["submit"]["request"]
        opened = ref.open_envelope(request["envelope"], transport_private_key())
        assert opened["ok"], opened
        header = opened["header"]
        assert ref.check_record(header["type"], opened["plaintext"], header.get("model_sha256"))["ok"]
        metadata = b64u_decode(request["metadata"]).decode("utf-8") if "metadata" in request else None
        assert ref.check_metadata(header["type"], metadata, header)["ok"]


@scenarios
def test_personalid_expectations_are_consistent(vector):
    if "personalid" not in vector["expect"]:
        return
    expect = vector["expect"]["personalid"]
    members = {m["user"]: m["uaid"] for a in vector["inputs"]["applications"] for m in a["members"]}
    ledger = {row["action_id"]: row for row in expect["ledger"]}
    for s in expect["steps"]:
        step = vector["steps"][s["step"]]
        header = ref.check_header(step["submit"]["request"]["envelope"])["header"]
        flagged = s.get("flagged", False)
        assert flagged == (s["code"] in FLAGGED_AT_SUBMISSION)
        if s["http"] == 202:
            (sent,) = s["sends"]
            assert sent["type"] == "action" and sent["envelope"] == step["submit"]["request"]["envelope"]
            assert sent["envelope_sha256"] == hashlib.sha256(sent["envelope"].encode("ascii")).hexdigest()
            assert sent["action_id"] == header["action_id"] and sent["submitter_uaid"] == members[step["submit"]["user"]]
            assert header["action_id"] in ledger
        elif flagged:
            (notice,) = s["sends"]
            assert notice["type"] == "flag" and notice["code"] == s["code"]
            if "related_action_id" in notice:
                assert s["code"] in ledger[notice["related_action_id"]]["flags"]
        else:
            assert s["sends"] == []


@scenarios
def test_deliveries_agree_with_the_expected_results(vector):
    results = vault_results(vector)
    matchers = vector["inputs"].get("vault", {}).get("matchers", {})
    for s in vector["steps"]:
        message = s.get("deliver")
        if not message or message["type"] != "action":
            continue
        assert message["envelope_sha256"] == hashlib.sha256(message["envelope"].encode("ascii")).hexdigest()
        code = results.get(message["action_id"], (None, {}))[1].get("code")
        opened = ref.open_envelope(message["envelope"], transport_private_key())
        if code in ("DECRYPT_FAILED", "ENVELOPE_MALFORMED"):
            assert opened == {"ok": False, "code": code}
            continue
        assert opened["ok"], opened
        header = opened["header"]
        assert header["action_id"] == message["action_id"]
        checked = ref.check_record(header["type"], opened["plaintext"], header.get("model_sha256"))
        assert checked["ok"], "a delivered record must be sound unless the vector is about it"
        if header["type"] != "delete":
            record = json.loads(opened["plaintext"])
            accepted = matchers.get(record["modality"], {}).get(header["type"], [])
            assert (record["strategy"] in accepted) == (code != "RECORD_INVALID")


@scenarios
def test_vault_results_agree_with_their_actions(vector):
    if "vault" not in vector["expect"]:
        return
    inputs = vector["inputs"]["vault"]
    thresholds = {m["model_sha256"]: m["default_threshold"] for m in inputs["models"]}
    records, steps = {}, vector["steps"]
    for s in steps:
        message = s.get("deliver")
        if message and message["type"] == "action":
            opened = ref.open_envelope(message["envelope"], transport_private_key())
            if opened["ok"]:
                records[message["action_id"]] = (opened["header"], json.loads(opened["plaintext"]))
        if message and message["type"] == "command" and message["command"] == "register_model":
            args = message["args"]
            config_ok = hashlib.sha256(args["model_config"].encode()).hexdigest() == next(
                f["sha256"] for f in args["files"] if f["role"] == "model_config")
            if config_ok and ref.model_sha256(args["files"])["model_sha256"] == args["model_sha256"]:
                thresholds.setdefault(args["model_sha256"], json.loads(args["model_config"])["default_threshold"])
    for s in vector["expect"]["vault"]["steps"]:
        at = steps[s["step"]]["at"]
        for m in s["outbox"]:
            if m["type"] == "command_result":
                assert m["processed_at"] == at
                continue
            if m["type"] != "action_result":
                continue
            result = m["result"]
            assert result["action_id"] == m["action_id"] and result["processed_at"] == at
            header, record = records.get(m["action_id"], (None, None))
            if result["status"] != "ok":
                continue
            assert result["type"] == header["type"] and result["vault_key"] == header["vault_key"]
            if header["type"] == "enroll":
                assert result["enroll"] == {"hand": record["hand"], "templates_stored": len(record["templates"])}
                assert result["model_sha256"] == header["model_sha256"]
            if header["type"] == "verify":
                assert result["model_sha256"] == header["model_sha256"]
                assert result["verify"]["threshold"] == thresholds[header["model_sha256"]]


@scenarios
def test_vault_flags_and_pending_agree(vector):
    if "vault" not in vector["expect"]:
        return
    expect = vector["expect"]["vault"]
    results = vault_results(vector)
    flagged = {(a, r["code"]) for a, (_, r) in results.items() if r["code"] in FLAGGED_AT_VAULT}
    notices = {(s["deliver"]["action_id"], s["deliver"]["code"]) for s in vector["steps"]
               if s.get("deliver", {}).get("type") == "flag"}
    assert {(f["action_id"], f["code"]) for f in expect["flagged"]} == flagged | notices
    delivered = {s["deliver"]["action_id"] for s in vector["steps"] if s.get("deliver", {}).get("type") == "action"}
    assert sorted(expect["pending"]) == sorted(delivered - set(results))


def test_scenarios_use_the_builtin_strategies():
    builtin = strategies()["builtin"]["palm"]
    for v in SCENARIOS:
        matchers = v["inputs"].get("vault", {}).get("matchers")
        if matchers:
            assert matchers == {"palm": {"enroll": [builtin["enroll"]], "verify": [builtin["verify"]]}}


def test_metadata_text_round_trips_strictly():
    """Every scenario's metadata parses with duplicate keys refused (a sanity check on the generator)."""
    for v in SCENARIOS:
        for s in v["steps"]:
            if "metadata" in s.get("submit", {}).get("request", {}):
                strict_loads(b64u_decode(s["submit"]["request"]["metadata"]))
