"""Identifier and name validation (0.1.4; auditor review 2026-12-12-identifier-validation, criteria
I1, I4-I8). Machine identifiers are strict ASCII, checked to their end; human-readable names
(group names, principal labels) are Unicode, NFC, without invisible or control characters.

Each case goes through the code path that enforces the rule, not through a pattern. Tests named
`test_defect_*` reproduce a defect of 0.1.3 and fail there; `test_kept_*` hold on both versions."""
import ast
import os
import re
import threading
import unicodedata

import pytest

import legacy
from conftest import POLICY
import grundwerk
from grundwerk import Authority, Policy, RedisStore, Scope
from grundwerk.nodes import Registry, validate_descriptors

SRC = os.path.dirname(grundwerk.__file__)        # the package under test - a checkout or an installed wheel


def gpu(**kw):
    return {"kind": "gpu", "id": "gpu-0", "model": "H200", "memory_mb": 1000, "index": 0, **kw}


def policy(domain):
    return Policy(domain=domain, administers={f"{domain}.admin": {f"{domain}.admin"}},
                  bootstrap_role=f"{domain}.admin", version="v/1")


@pytest.fixture
def reg(auth):
    auth.grant(auth.admin, auth.admin_id, "grundwerk.node.enroll", Scope())
    return Registry(auth)


# ------------------------------------------------------------------ K1: node identifiers (I1)

def test_defect_descriptor_values_with_a_final_newline_are_refused():
    for field in ("id", "model"):
        with pytest.raises(ValueError):
            validate_descriptors([gpu(**{field: "gpu-a\n"})])


def test_defect_an_enrollment_label_with_a_final_newline_is_refused(reg, auth):
    with pytest.raises(ValueError):
        reg.create_enrollment(auth.admin, "gpu-a\n")


@pytest.mark.parametrize("tail", ["\r\n", "\r", "\x00", "\t", "é", "١", "１", " "])
def test_kept_descriptor_and_enrollment_values_refuse_other_characters(reg, auth, tail):
    with pytest.raises(ValueError):
        validate_descriptors([gpu(model="H200" + tail)])
    with pytest.raises(ValueError):
        reg.create_enrollment(auth.admin, "gpu-a" + tail)


def test_kept_valid_node_identifiers_and_their_length_boundaries(reg, auth):
    assert validate_descriptors([gpu(id="gpu-0", model="A" * 128)])[0]["model"] == "A" * 128
    with pytest.raises(ValueError):
        validate_descriptors([gpu(model="A" * 129)])
    assert reg.create_enrollment(auth.admin, "h200 rack-1/slot:2+b")[0]
    assert reg.create_enrollment(auth.admin, "a" * 128)[0]
    with pytest.raises(ValueError):
        reg.create_enrollment(auth.admin, "a" * 129)


# ------------------------------------------------------------------ K2: policy domains (I4)

BAD_DOMAINS = {"accented": "café", "cyrillic look-alike": "gleitzеit", "arabic-indic digit": "app١",
               "full-width digit": "app１"}


@pytest.mark.parametrize("name", sorted(BAD_DOMAINS))
def test_defect_a_policy_domain_is_ascii(name):
    with pytest.raises(ValueError):
        policy(BAD_DOMAINS[name])


@pytest.mark.parametrize("name", ["accented", "cyrillic look-alike", "arabic-indic digit"])
def test_defect_registering_a_non_ascii_domain_is_refused(auth, name):
    d = BAD_DOMAINS[name]
    raw = {"domain": d, "administers": {f"{d}.admin": [f"{d}.admin"]}, "bootstrap_role": f"{d}.admin",
           "version": "v/1"}
    with pytest.raises(ValueError):               # the server's path: Policy.from_dict, then register
        auth.register_domain(auth.admin, Policy.from_dict(raw), auth.admin_id)


def test_defect_bootstrap_refuses_to_register_a_non_ascii_domain(make_store):
    raw = {"domain": "café", "administers": {"café.admin": ["café.admin"]},
           "bootstrap_role": "café.admin", "version": "v/1"}
    with pytest.raises(ValueError):
        Authority(make_store(), Policy.from_dict(raw)).bootstrap("root")


@pytest.mark.parametrize("domain", ["", "-", "---", "Test", "a.b", "app\n", "ap\np", "app\x00", "app\t", "app\r\n"])
def test_kept_empty_hyphen_only_upper_case_dotted_and_control_character_domains_are_refused(domain):
    with pytest.raises(ValueError):
        policy(domain)


@pytest.mark.parametrize("domain", ["gleitzeit", "planspiel", "a", "x1", "a-b", "1", "-a-"])
def test_kept_ascii_domains_are_accepted(domain):
    assert policy(domain).domain == domain


# ------------------------------------------------------------------ K3: names (I5)

REFUSED = {"Cc newline": "\n", "Cc null": "\x00", "Cc tab": "\t", "Cc delete": "\x7f", "Cc C1": "\x85",
           "Cf zero-width space": "​", "Cf zero-width non-joiner": "‌",
           "Cf zero-width joiner": "‍", "Cf soft hyphen": "­", "Cf byte order mark": "﻿",
           "Cf right-to-left override": "‮", "Cf left-to-right embedding": "‪",
           "Cf first strong isolate": "⁨", "Cf pop directional isolate": "⁩",
           "Cs surrogate": "\ud800", "Co private use": "", "Cn unassigned": "͸",
           "Cn noncharacter": "﷐", "Zl line separator": " ", "Zp paragraph separator": " "}


def test_kept_the_refused_cases_are_in_their_categories():
    for name, ch in REFUSED.items():
        assert unicodedata.category(ch) == name.split()[0], name


@pytest.mark.parametrize("case", sorted(set(REFUSED) - {"Cs surrogate"}))
def test_defect_a_group_name_refuses_the_category(auth, case):
    with pytest.raises(ValueError):
        auth.create_group(auth.admin, "Leit" + REFUSED[case] + "stelle")


def test_kept_a_group_name_with_a_surrogate_is_refused(auth):
    # 0.1.3 refused it too, by accident: the Redis client cannot encode the name index key
    with pytest.raises(ValueError):
        auth.create_group(auth.admin, "Leit\ud800stelle")


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_defect_a_principal_label_refuses_the_category(auth, case):
    with pytest.raises(ValueError):
        auth.create_principal(auth.admin, "human", "Dr. M" + REFUSED[case] + "ller")
    pid = auth.create_principal(auth.admin, "human", "Dr. Muller")
    with pytest.raises(ValueError):
        auth.rename_principal(auth.admin, pid, "Dr. M" + REFUSED[case] + "ller")
    assert auth.get_principal(auth.admin, pid)["label"] == "Dr. Muller"


@pytest.mark.parametrize("value", [" Leitstelle", "Leitstelle ", " Leitstelle", "Leitstelle　", " "])
def test_defect_leading_and_trailing_whitespace_is_refused(auth, value):
    with pytest.raises(ValueError):
        auth.create_group(auth.admin, value)
    with pytest.raises(ValueError):
        auth.create_principal(auth.admin, "human", value)


def test_defect_bootstrap_provisioned_and_node_labels_follow_the_name_rules(make_store, reg, auth):
    with pytest.raises(ValueError):
        Authority(make_store(), POLICY).bootstrap("root‮")
    _, code = reg.create_enrollment(auth.admin, "gpu-a")
    with pytest.raises(ValueError):
        reg.enroll(code, "gpu-a\n")


def test_defect_nfd_input_is_stored_as_nfc(auth):
    nfd = unicodedata.normalize("NFD", "Ärztlicher Dienst")
    assert nfd != "Ärztlicher Dienst"
    gid = auth.create_group(auth.admin, nfd)
    assert [g["name"] for g in auth.list_groups(auth.admin) if g["id"] == gid] == ["Ärztlicher Dienst"]
    pid = auth.create_principal(auth.admin, "human", unicodedata.normalize("NFD", "Jürgen Müller"))
    assert auth.get_principal(auth.admin, pid)["label"] == "Jürgen Müller"


def test_defect_an_nfc_collision_is_refused_naming_the_existing_group(auth):
    first = auth.create_group(auth.admin, "Ärztlicher Dienst")
    with pytest.raises(ValueError) as e:
        auth.create_group(auth.admin, unicodedata.normalize("NFD", "Ärztlicher Dienst"))
    assert first in str(e.value) and "Ärztlicher Dienst" in str(e.value)
    assert auth.create_group(auth.admin, "Ärztlicher Dienst", namespace="other")   # another namespace


def test_defect_the_length_limit_holds_in_the_core_after_normalization(auth):
    assert auth.create_group(auth.admin, "g" * 100)
    with pytest.raises(ValueError):
        auth.create_group(auth.admin, "g" * 101)
    assert auth.create_principal(auth.admin, "human", "p" * 200)
    with pytest.raises(ValueError):
        auth.create_principal(auth.admin, "human", "p" * 201)
    # 100 characters in NFD (50 x A + combining diaeresis) are 50 in NFC: accepted
    assert auth.create_group(auth.admin, "Ä" * 50)


def test_defect_concurrent_creation_of_equivalent_names_makes_one_group(auth):
    names = ["Ärzte Nord", unicodedata.normalize("NFD", "Ärzte Nord")] * 3
    results, start = [], threading.Barrier(len(names))

    def create(name):
        start.wait()
        try:
            results.append(auth.create_group(auth.admin, name))
        except ValueError as e:
            results.append(e)
    threads = [threading.Thread(target=create, args=(n,)) for n in names]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len([r for r in results if isinstance(r, str)]) == 1, results
    assert [g["name"] for g in auth.list_groups(auth.admin)] == ["Ärzte Nord"]


@pytest.mark.parametrize("value", ["Ärztlicher Dienst", "Leitstelle Süd", "Αθήνα",
                                   "東京", "O'Brien-Smith (Nacht)", "a", "مرکز"])
def test_kept_international_names_are_accepted(auth, value):
    gid = auth.create_group(auth.admin, value)
    assert [g["name"] for g in auth.list_groups(auth.admin) if g["id"] == gid] == [value]
    pid = auth.create_principal(auth.admin, "human", value)
    auth.rename_principal(auth.admin, pid, value + " 2")
    assert auth.get_principal(auth.admin, pid)["label"] == value + " 2"


def test_kept_an_exact_duplicate_group_name_is_refused(auth):
    auth.create_group(auth.admin, "ops")
    with pytest.raises(ValueError):
        auth.create_group(auth.admin, "ops")


# ------------------------------------------------------------------ compatibility (I7, section 9)

@pytest.fixture
def legacy_store(client):
    fx = legacy.load(client)
    yield fx, RedisStore(client, fx["authority_id"])
    for k in client.scan_iter("{gw:" + fx["authority_id"] + "}*"):
        client.delete(k)


def test_kept_a_store_written_by_0_1_3_opens_and_its_legacy_domain_still_works(legacy_store):
    fx, store = legacy_store
    a = Authority(store, Policy.from_dict({"domain": "test", "administers": {"test.admin": ["test.admin", "test.runner"]},
                                           "bootstrap_role": "test.admin", "version": "test-roles/1"}))
    info = a.authority_info(fx["tokens"]["admin"])
    assert {d: p["digest"] for d, p in info["policies"].items() if d != "grundwerk"} == fx["policies"]
    d = a.check(fx["tokens"]["runner"], Scope(), ["café.runner"])
    assert d.outcome == "allowed" and d.domain == "café" and d.policy_digest == fx["policies"]["café"]
    from grundwerk import hashing
    assert hashing.verify_decision(fx["decision"]) and hashing.verify_decision(d.to_dict())
    assert d.decision_hash.startswith("grundwerk:decision:v4:sha256:")         # v4 since 0.1.5
    # legacy names are served as stored, and administration of other fields leaves them alone
    labels = {p["id"]: p["label"] for p in a.list_principals(fx["tokens"]["admin"])}
    assert labels[fx["ids"]["admin"]] == "root‮" and labels[fx["ids"]["runner"]] == "runner\n"
    a.set_status(fx["tokens"]["cafe_admin"], fx["ids"]["runner"], "disabled")
    assert a.get_principal(fx["tokens"]["admin"], fx["ids"]["runner"])["label"] == "runner\n"


def test_defect_a_new_name_colliding_with_a_legacy_one_is_refused(legacy_store):
    fx, store = legacy_store
    a = Authority(store)
    with pytest.raises(ValueError) as e:
        a.create_group(fx["tokens"]["admin"], "Ärzte")
    assert fx["ids"]["group_nfc"] in str(e.value) or fx["ids"]["group_nfd"] in str(e.value)


def test_defect_the_compatibility_scan_reports_and_changes_nothing(legacy_store, client):
    from grundwerk import compat
    fx, store = legacy_store
    before = legacy.dump(client, fx["authority_id"])
    findings = compat.scan(store)
    assert legacy.dump(client, fx["authority_id"]) == before
    text = "\n".join(f"{f['check']}: {f['detail']}" for f in findings)
    assert all(f["severity"] == "warn" for f in findings), findings
    assert "policy domain" in text and "U+00E9" in text                           # K2
    assert "enrollment label" in text and "gpu-a" in text                         # K1
    assert "descriptor" in text and "gpu-0" in text                               # K1
    assert fx["ids"]["admin"] in text and "U+202E" in text                        # K3, label
    assert fx["ids"]["runner"] in text and "U+000A" in text
    assert fx["ids"]["group_nfd"] in text and "not NFC" in text                   # K3, normalization
    assert "collision" in text and fx["ids"]["group_nfc"] in text                 # K3, collision
    assert "whitespace" in text                                                   # "admins "
    for secret in fx["tokens"].values():
        assert secret not in text and secret.split(".")[-1] not in text
    assert "verifier" not in text


def test_defect_doctor_reports_the_compatibility_findings(legacy_store, client):
    from grundwerk import doctor
    fx, _ = legacy_store
    before = legacy.dump(client, fx["authority_id"])
    findings = doctor.examine(client, fx["authority_id"])
    assert legacy.dump(client, fx["authority_id"]) == before
    assert any(f["check"].startswith("compatibility") for f in findings)
    assert doctor.severity(findings) >= 1


def test_kept_a_legacy_store_backs_up_verifies_and_restores_unchanged(tmp_path):
    """In Grundwerk's managed Redis (the local redis-server), so that the full verification's
    throwaway server has the same version as the source."""
    import shutil
    import tempfile
    from grundwerk import archive
    from grundwerk.managed import ManagedRedis
    d = tempfile.mkdtemp(prefix="gw-")
    try:
        with ManagedRedis(os.path.join(d, "src")) as m:
            _backup_round_trip(m.client(), str(tmp_path / "legacy.tar.gz"), archive)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _backup_round_trip(client, path, archive):
    fx = legacy.load(client)
    store = RedisStore(client, fx["authority_id"])
    archive.create(store, path)
    assert archive.verify(path)["level"] == "checksum"
    assert archive.verify(path, full=True)["level"] == "full"          # opens the legacy policy
    before = legacy.dump(client, fx["authority_id"])
    for k in client.scan_iter("{gw:" + fx["authority_id"] + "}*"):
        client.delete(k)
    archive.restore(client, path)
    after = legacy.dump(client, fx["authority_id"])
    meta_key = next(k for k in after if k.endswith(b":meta"))
    assert {k: v for k, v in after.items() if k != meta_key} == {k: v for k, v in before.items() if k != meta_key}
    assert {f: v for f, v in after[meta_key][1].items() if f != b"recovery_required"} == before[meta_key][1]


# ------------------------------------------------------------------ the guard (I6)

def _guard(tree):
    """`.match()` on a name bound to re.compile("...$"), or re.match with a literal ending in `$` -
    except on an argument that is a `.strip()` call. Also any `.isalnum()` (Unicode letters and
    digits pass it; machine identifiers are ASCII)."""
    anchored, found = set(), []

    def literal_ends_with_dollar(node):
        return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.endswith("$") \
            and not node.value.endswith("\\$")
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) \
                and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "compile" \
                and node.value.args and literal_ends_with_dollar(node.value.args[0]):
            anchored |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        stripped = node.args and isinstance(node.args[-1], ast.Call) \
            and isinstance(node.args[-1].func, ast.Attribute) and node.args[-1].func.attr == "strip"
        f = node.func
        if f.attr == "match" and isinstance(f.value, ast.Name) and f.value.id in anchored and not stripped:
            found.append((node.lineno, f"{f.value.id}.match"))
        elif f.attr == "match" and isinstance(f.value, ast.Name) and f.value.id == "re" and node.args \
                and literal_ends_with_dollar(node.args[0]) and not stripped:
            found.append((node.lineno, "re.match"))
        elif f.attr == "isalnum":
            found.append((node.lineno, "isalnum"))
    return found


def test_defect_no_dollar_anchored_match_and_no_isalnum_in_the_source():
    hits, scanned = [], 0
    for root, _, files in os.walk(SRC):
        for name in files:
            if name.endswith(".py"):
                path = os.path.join(root, name)
                scanned += 1
                with open(path) as f:
                    hits += [f"{os.path.relpath(path, SRC)}:{line} {what}" for line, what in _guard(ast.parse(f.read()))]
    assert scanned >= 15 and os.path.exists(os.path.join(SRC, "nodes.py")), (SRC, scanned)
    assert hits == []


def test_kept_the_guard_finds_what_it_is_meant_to_find():
    sample = ast.parse("import re\n_A = re.compile(r'^[a-z]+$')\n_B = re.compile(r'^[a-z]+')\n"
                       "_A.match(x)\n_A.match(x.strip())\n_A.fullmatch(x)\n_B.match(x)\n"
                       "re.match(r'^a$', x)\nre.match(r'^a', x)\nx.isalnum()\n")
    assert _guard(sample) == [(4, "_A.match"), (8, "re.match"), (10, "isalnum")]
    assert re.compile(r"^[a-z]+$").match("abc\n")        # the defect the guard exists for


# ------------------------------------------------------------------ after the auditor's validation of 1aadfdc

def test_defect_http_counts_a_name_after_normalization(auth):
    """F1: the HTTP API agrees with the core - 100 x "Ä" typed in NFD (200 code points) is a
    100-character group name; 101 characters in NFC are refused by the core."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grundwerk.server import create_app
    client = TestClient(create_app(auth))
    h = {"Authorization": f"Bearer {auth.admin}"}
    nfd = unicodedata.normalize("NFD", "Ä" * 100)
    assert len(nfd) == 200
    r = client.post("/v1/groups", headers=h, json={"name": nfd})
    assert r.status_code < 300, r.text
    assert [g["name"] for g in auth.list_groups(auth.admin) if g["id"] == r.json()["id"]] == ["Ä" * 100]
    assert client.post("/v1/groups", headers=h, json={"name": "g" * 101}).status_code in (400, 422)
    r = client.post("/v1/principals", headers=h,
                    json={"kind": "human", "label": unicodedata.normalize("NFD", "Ü" * 200)})
    assert r.status_code < 300, r.text
    pid = r.json()["id"]
    assert auth.get_principal(auth.admin, pid)["label"] == "Ü" * 200
    r = client.patch(f"/v1/principals/{pid}", headers=h, json={"label": unicodedata.normalize("NFD", "Ö" * 200)})
    assert r.status_code < 300, r.text
    assert client.post("/v1/principals", headers=h, json={"kind": "human", "label": "p" * 201}).status_code in (400, 422)


def test_defect_a_node_label_is_at_most_128_characters_in_the_core(reg, auth):
    _, code = reg.create_enrollment(auth.admin, "gpu-a")
    with pytest.raises(ValueError):
        reg.enroll(code, "n" * 129)
    node, _ = reg.enroll(code, unicodedata.normalize("NFD", "Ä" * 128))
    assert auth.get_principal(auth.admin, node)["label"] == "Ä" * 128


def test_defect_the_owner_of_a_legacy_domain_opens_its_store_with_policy_load(legacy_store):
    """O1: the application owning `café` cannot build its policy with Policy() or from_dict any
    more; Policy.load (the rule of 0.1.3, for registered policies) opens the store as before."""
    fx, store = legacy_store
    registered = store.run(lambda t: t.meta())["policies"]["café"]
    with pytest.raises(ValueError):
        Policy.from_dict(registered)
    owner = Policy.load(registered)
    assert owner.digest == fx["policies"]["café"]
    a = Authority(store, owner)
    assert a.check(fx["tokens"]["runner"], Scope(), ["café.runner"]).outcome == "allowed"
    with pytest.raises(ValueError):           # loading registers nothing
        a.register_domain(fx["tokens"]["admin"], Policy.load({**registered, "domain": "thé"}), fx["ids"]["admin"])
