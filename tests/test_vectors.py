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
from support import (
    REPO, VECTORS, b64u_decode, errors, flagged_codes, is_valid, known_codes, ref_validator, schemas, strategies,
    submission_codes,
)

sys.path.insert(0, str(VECTORS))
import matching  # noqa: E402  (vectors/matching.py, the reference matcher)


def _load():
    paths = sorted(p for p in VECTORS.rglob("*.json") if p.parent != VECTORS)
    return [(p, json.loads(p.read_text("utf-8"))) for p in paths]


ALL = _load()
PURE = [v for _, v in ALL if v["kind"] == "pure"]
SCENARIOS = [v for _, v in ALL if v["kind"] == "scenario"]
FORMAT_VERSION = 1
ACCEPTED_HTTP = 202
FLAGGED_AT_VAULT = flagged_codes("processing", "vault_recheck", "vault_inbox")
FLAGGED_AT_SUBMISSION = flagged_codes("submission")
KNOWN_COMMANDS = set(schemas()["inbox-command.v1"]["$defs"]["known_commands"]["enum"])


def _ids(vectors):
    return [v["id"] for v in vectors]


def by_operation(op):
    vectors = [v for v in PURE if v["inputs"]["operation"] == op]
    assert vectors, op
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
    assert len(PURE) >= 250 and len(SCENARIOS) >= 45


def test_every_operation_has_vectors():
    operations = set(schemas()["vector"]["$defs"]["operation"]["enum"])
    assert {v["inputs"]["operation"] for v in PURE} == operations


@pytest.mark.parametrize("path,vector", ALL, ids=[str(p.relative_to(VECTORS)) for p, _ in ALL])
def test_vector_file_shape(path, vector):
    problems = [f"{list(e.absolute_path)}: {e.message[:200]}" for e in errors("vector", vector)]
    assert not problems, problems
    assert path.name == f"{vector['id']}.json"
    assert path.parent.name == vector["group"] and path.parent.parent.name == vector["kind"]
    if vector["kind"] == "scenario":
        assert set(vector["requires"]) == set(vector["expect"]), "requires names exactly the parties in expect"


def test_vector_ids_are_unique():
    ids = [v["id"] for _, v in ALL]
    assert len(ids) == len(set(ids))


def test_index_lists_every_vector_with_its_kind_parties_and_units():
    index = json.loads((VECTORS / "index.json").read_text("utf-8"))
    assert index["format_version"] == FORMAT_VERSION
    files = {str(p.relative_to(VECTORS)): v for p, v in ALL}
    assert index["count"] == len(files) == len(index["vectors"])
    for entry in index["vectors"]:
        v = files[entry["path"]]
        expected = {"id": v["id"], "kind": v["kind"], "group": v["group"], "parties": list(v["expect"]),
                    "path": entry["path"]}
        if "requires" in v:
            expected["requires"] = v["requires"]
        assert entry == expected
        assert entry["parties"] == ["library"] if v["kind"] == "pure" else set(entry["parties"]) <= {"personalid", "vault"}


def test_generator_reproduces_the_committed_vectors():
    run = subprocess.run([sys.executable, "-I", str(REPO / "tools" / "generate_vectors.py"), "--check"],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_frozen_envelopes_are_pinned():
    """Every frozen label pins its envelope's digest; tools/frozen.json carries no unpinned entry."""
    frozen = json.loads((REPO / "tools" / "frozen.json").read_text("utf-8"))
    assert frozen["warning"].startswith("TEST ONLY")
    for label, entry in frozen["encrypted_keys"].items():
        assert set(entry) == {"alg", "cek_sha256", "encrypted_key", "envelope_sha256"}, label


def _codes_in(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "code" and isinstance(value, str):
                yield value
            elif key == "flags" and isinstance(value, list):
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


def test_no_vector_points_at_notes_outside_the_repo():
    for _, v in ALL:
        assert "the PR" not in v["description"] and "PR description" not in v["description"], v["id"]


# --------------------------------------------------------------------------------------------
# pure vectors, by operation


@by_operation("parse_id")
def test_parse_id(vector):
    i = vector["inputs"]
    assert ref.parse_id(i["id"], i["id_schemes"]) == vector["expect"]["library"]
    assert ref.step1_schema_agrees(i["id"]), "common.schema.json#/$defs/composite_id disagrees with step 1"


@by_operation("parse_header")
def test_parse_header(vector):
    assert ref.parse_header(vector["inputs"]["envelope"]) == vector["expect"]["library"]


@by_operation("check_context")
def test_check_context(vector):
    header = vector["inputs"]["header"]
    for name, _, step in ref.header_stages():
        if step == 6:
            assert ref_validator(f"envelope-header.v1.schema.json#/$defs/{name}").is_valid(header), \
                f"check_context's input must pass parse_header's stages; fails {name}"
    assert ref.check_context(header) == vector["expect"]["library"]


@by_operation("open")
def test_open(vector):
    assert ref.open_envelope(vector["inputs"]["envelope"], transport_private_key()) == vector["expect"]["library"]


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
    got = ref.check_record(i["type"], i["record"], i["header_model_sha256"], i["registered_embedding_dim"])
    assert agrees(got, vector["expect"]["library"])


@by_operation("check_metadata")
def test_check_metadata(vector):
    i = vector["inputs"]
    assert agrees(ref.check_metadata(i["type"], i["metadata"], i["header"]), vector["expect"]["library"])


@by_operation("validate")
def test_validate(vector):
    i = vector["inputs"]
    problems = errors(i["schema"], i["document"])
    assert (not problems) == vector["expect"]["library"]["ok"], [e.message[:200] for e in problems]


@by_operation("check_message")
def test_check_message(vector):
    i = vector["inputs"]
    assert agrees(ref.check_message(i["direction"], i["message"]), vector["expect"]["library"])


@by_operation("model_sha256")
def test_model_sha256(vector):
    assert agrees(ref.model_sha256(vector["inputs"]["files"]), vector["expect"]["library"])


@by_operation("check_model_config")
def test_check_model_config(vector):
    assert agrees(ref.check_model_config(vector["inputs"]["model_config"]), vector["expect"]["library"])


@by_operation("verify_bundle")
def test_verify_bundle(vector):
    i = vector["inputs"]
    got = ref.verify_bundle(i["config_resource"], i["manifest"], i["files"], i["installed"])
    assert agrees(got, vector["expect"]["library"])


def test_manifest_edits_change_bundle_sha256_but_not_model_sha256():
    found = {v["id"]: v["expect"]["library"] for v in PURE if v["group"] == "manifest"}
    base = found["manifest-bundle-valid"]
    for edited in ("manifest-requires-changed", "manifest-provenance-changed", "manifest-extra-role-file"):
        assert found[edited]["model_sha256"] == base["model_sha256"]
        assert found[edited]["bundle_sha256"] != base["bundle_sha256"]


def test_header_precedence_has_a_vector_for_each_adjacent_pair_of_stages():
    stages = [code for _, code, _ in ref.header_stages()]
    ids = {v["id"] for v in PURE}
    assert len(stages) == 7
    for vid in ("header-precedence-version-before-structure", "header-precedence-version-before-allow-list",
                "header-precedence-version-before-type",
                "header-precedence-type-before-attachments", "header-precedence-attachments-before-per-type",
                "header-precedence-per-type-before-context", "header-precedence-context-before-consent"):
        assert vid in ids, vid


# --------------------------------------------------------------------------------------------
# scenario vectors

SAMPLES = {"number": 0, "integer": 0, "string": "", "boolean": False, "object": {}, "array": [], "null": None}


def substitute(node, path=()):
    """Replace {"$type": t} and {"$in": [...]} matchers with a sample value; return it and the matcher paths."""
    if matching.is_matcher(node):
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


def vault_outbox(vector):
    """(step index, step time, message) for every expected outbox message."""
    steps = vector["steps"]
    return [(s["step"], steps[s["step"]]["at"], m)
            for s in vector["expect"].get("vault", {}).get("steps", []) for m in s["outbox"]]


def action_results(vector) -> dict[str, dict]:
    found = {}
    for _, _, m in vault_outbox(vector):
        if m["type"] == "action_result":
            assert m["action_id"] not in found, f"two results for {m['action_id']}"
            found[m["action_id"]] = m["result"]
    return found


def command_results(vector) -> dict[str, dict]:
    return {m["command_id"]: m for _, _, m in vault_outbox(vector) if m["type"] == "command_result"}


def deliveries(vector, kind):
    return [s["deliver"] for s in vector["steps"] if s.get("deliver", {}).get("type") == kind]


def members(vector) -> dict[str, str]:
    return {m["user"]: m["uaid"] for a in vector["inputs"].get("applications", []) for m in a["members"]}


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
    """The rule each runner applies to what its party emits, applied here to the expectations."""
    problems = []
    for s in vector["expect"].get("personalid", {}).get("steps", []):
        for m in s["sends"]:
            problems += schema_problems("inbox.v1", m)
    for _, _, m in vault_outbox(vector):
        problems += schema_problems("outbox.v1", m)
    assert not problems


@scenarios
def test_expected_messages_pass_the_cross_field_rules(vector):
    for _, _, m in vault_outbox(vector):
        if m["type"] == "action_result":
            assert m["result"]["action_id"] == m["action_id"]
        if m["type"] == "transport_key_published":
            assert m["kid"].split(":")[0] == m["vault_id"]


@scenarios
def test_expected_messages_match_themselves_through_the_reference_matcher(vector):
    for _, _, m in vault_outbox(vector):
        assert matching.matches(m, substitute(m)[0])


@scenarios
def test_submissions_are_sound(vector):
    """Every submitted envelope opens, and its record and metadata are valid. A refusal comes from state,
    except where the vector names an earlier step's code over a bad context (07 §3.3)."""
    users = members(vector)
    expected = {s["step"]: s for s in vector["expect"].get("personalid", {}).get("steps", [])}
    for i, s in enumerate(vector["steps"]):
        if "submit" not in s:
            continue
        assert s["submit"]["user"] in users
        request = s["submit"]["request"]
        opened = ref.open_envelope(request["envelope"], transport_private_key())
        assert opened["ok"], opened
        header = opened["header"]
        context = ref.check_context(header)
        if not context["ok"]:
            assert expected[i]["code"] in ("ID_NOT_OWNED", "ID_MALFORMED", "ID_SCHEME_UNKNOWN",
                                           "APPLICATION_UNAVAILABLE"), (i, context)
        assert ref.check_record(header["type"], opened["plaintext"], header.get("model_sha256"), None)["ok"]
        assert ref.check_metadata(header["type"], request.get("metadata"), header)["ok"]


@scenarios
def test_personalid_expectations_are_consistent(vector):
    if "personalid" not in vector["expect"]:
        return
    expect = vector["expect"]["personalid"]
    users = members(vector)
    ledger = expect["ledger"]
    for s in expect["steps"]:
        step = vector["steps"][s["step"]]
        header = ref.parse_header(step["submit"]["request"]["envelope"])["header"]
        if s["code"] is None:
            assert s["http"] == ACCEPTED_HTTP and s["flagged"] is False
        else:
            spec = submission_codes()[s["code"]]
            assert (s["http"], s["flagged"]) == (spec["http"], spec["flagged"]), "http and flagged are codes.json's"
        if s["http"] == ACCEPTED_HTTP:
            (sent,) = s["sends"]
            assert sent["type"] == "action" and sent["envelope"] == step["submit"]["request"]["envelope"]
            assert sent["envelope_sha256"] == hashlib.sha256(sent["envelope"].encode("ascii")).hexdigest()
            assert sent["action_id"] == header["action_id"] and sent["submitter_uaid"] == users[step["submit"]["user"]]
            assert header["action_id"] in ledger
        elif s["flagged"]:
            (notice,) = s["sends"]
            assert notice["type"] == "flag" and notice["code"] == s["code"]
            if "related_action_id" in notice:
                assert s["code"] in ledger[notice["related_action_id"]]["flags"]
        else:
            assert s["sends"] == []


@scenarios
def test_delivered_commands_agree_with_their_results(vector):
    """A command the vault doesn't know, or whose args or issuer fail inbox-command.v1, is rejected with
    ARGS_INVALID; register_model's result is the reference's verdict."""
    results = command_results(vector)
    for cmd in deliveries(vector, "command"):
        got = results[cmd["command_id"]]
        assert got["command"] == cmd["command"]
        if cmd["command"] not in KNOWN_COMMANDS or not is_valid("inbox-command.v1", cmd):
            assert (got["status"], got["code"]) == ("rejected", "ARGS_INVALID"), cmd["command_id"]
        elif cmd["command"] == "register_model":
            verdict = ref.register_model(cmd["args"])
            if verdict["ok"]:
                assert got["status"] == "ok"
                assert got["result"] == {"model_sha256": verdict["model_sha256"],
                                         "default_threshold": verdict["default_threshold"]}
            else:
                assert (got["status"], got["code"]) == ("rejected", verdict["code"])


@scenarios
def test_delivered_actions_agree_with_their_results(vector):
    results = action_results(vector)
    vault = vector["inputs"].get("vault", {})
    dims = {m["model_sha256"]: m["embedding_dim"] for m in vault.get("models", [])}
    for message in deliveries(vector, "action"):
        code = results.get(message["action_id"], {}).get("code")
        inbox = ref.check_message("inbox", message)
        if not inbox["ok"]:
            assert code == inbox["code"], message["action_id"]
            continue
        opened = ref.open_envelope(message["envelope"], transport_private_key())
        if code in ("DECRYPT_FAILED", "ENVELOPE_MALFORMED"):
            assert opened == {"ok": False, "code": code}
            continue
        assert opened["ok"], opened
        header, record = opened["header"], json.loads(opened["plaintext"])
        checked = ref.check_record(header["type"], opened["plaintext"], header.get("model_sha256"),
                                   dims.get(header.get("model_sha256")))
        if header["type"] == "delete":
            assert checked["ok"]
            continue
        accepted = vault["matchers"].get(record["modality"], {}).get(header["type"], [])
        sound = checked["ok"] and record["strategy"] in accepted
        assert sound == (code != "RECORD_INVALID"), message["action_id"]


@scenarios
def test_vault_results_agree_with_their_actions(vector):
    if "vault" not in vector["expect"]:
        return
    thresholds = {m["model_sha256"]: m["default_threshold"] for m in vector["inputs"]["vault"]["models"]}
    for cmd in deliveries(vector, "command"):
        if cmd["command"] == "register_model" and is_valid("inbox-command.v1", cmd):
            verdict = ref.register_model(cmd["args"])
            if verdict["ok"]:
                thresholds.setdefault(verdict["model_sha256"], verdict["default_threshold"])
    opened = {}
    for message in deliveries(vector, "action"):
        result = ref.open_envelope(message["envelope"], transport_private_key())
        if result["ok"]:
            opened[message["action_id"]] = (result["header"], json.loads(result["plaintext"]))
    for _, at, m in vault_outbox(vector):
        if m["type"] in ("command_result", "transport_key_published"):
            assert m.get("processed_at", m.get("published_at")) == at
            continue
        result = m["result"]
        assert result["processed_at"] == at
        if result["status"] != "ok":
            continue
        assert m["action_id"] in opened, m["action_id"]
        header, record = opened[m["action_id"]]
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
    results = action_results(vector)
    flagged = [{"action_id": a, "code": r["code"]} for a, r in results.items() if r["code"] in FLAGGED_AT_VAULT]
    notices = [{"action_id": n["action_id"], "code": n["code"]} for n in deliveries(vector, "flag")]
    assert matching.same_items(expect["flagged"], flagged + notices)
    delivered = list(dict.fromkeys(m["action_id"] for m in deliveries(vector, "action")))
    assert matching.same_items(expect["pending"], [a for a in delivered if a not in results])


@scenarios
def test_vault_entries_follow_from_the_results(vector):
    """An ok enrol leaves its key active (or tombstoned, if an ok delete followed); a key with only a
    delete is pre-tombstoned."""
    if "vault" not in vector["expect"]:
        return
    results = action_results(vector)
    states: dict[str, str] = {}
    for _, _, m in vault_outbox(vector):
        r = m.get("result")
        if m["type"] == "command_result" and m["command"] == "delete_entry" and m["status"] == "ok":
            key = next(c["args"]["vault_key"] for c in deliveries(vector, "command") if c["command_id"] == m["command_id"])
            states[key] = "tombstoned" if states.get(key) == "active" else "pre_tombstoned"
        if m["type"] != "action_result" or r["status"] != "ok":
            continue
        if r["type"] == "enroll":
            states[r["vault_key"]] = "active"
        elif r["type"] == "delete":
            states[r["vault_key"]] = "tombstoned" if states.get(r["vault_key"]) == "active" else "pre_tombstoned"
    assert vector["expect"]["vault"]["entries"] == states, results


def test_scenarios_use_the_builtin_strategies():
    builtin = strategies()["builtin"]["palm"]
    for v in SCENARIOS:
        matchers = v["inputs"].get("vault", {}).get("matchers")
        if matchers:
            assert matchers == {"palm": {"enroll": [builtin["enroll"]], "verify": [builtin["verify"]]}}
