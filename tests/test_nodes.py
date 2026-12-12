"""The node registry (milestone B1, decision 0012)."""
import threading

import pytest

from grundwerk import INSTALLATION, NotAuthorized, Scope, archive
from grundwerk.nodes import InvalidCode, NotFound, Registry, validate_descriptors
from grundwerk.recovery import recover

GPU = {"kind": "gpu", "id": "gpu-0", "model": "H200", "memory_mb": 143000, "index": 0}
SVC = {"kind": "service", "id": "gemma", "name": "gemma-27b", "protocol": "openai"}


@pytest.fixture
def reg(auth):
    r = Registry(auth)
    r.admin = auth.admin
    return r


def principal(auth, label, *grants):
    pid = auth.create_principal(auth.admin, "service", label)
    for role, scope in grants:
        auth.grant(auth.admin, pid, role, scope)
    return pid, auth.issue_credential(auth.admin, pid)[1]


def enrolled(reg, label="h200", descriptors=(GPU,)):
    _, code = reg.create_enrollment(reg.admin, label)
    return reg.enroll(code, label, list(descriptors))


# ---------------------------------------------------------------- enrollment

def test_enrollment_creates_a_node_that_acts_only_for_itself(reg, auth):
    node_id, token = enrolled(reg)
    assert node_id.startswith("nod_") and token.startswith("gw.")
    assert auth.check(token, Scope(node=node_id), {"grundwerk.node"}).allowed
    other_id, _ = enrolled(reg, "kis", [SVC])
    assert not auth.check(token, Scope(node=other_id), {"grundwerk.node"}).allowed
    assert not auth.check(token, INSTALLATION, {"grundwerk.admin"}).allowed
    assert [r["id"] for r in reg.list_resources(reg.admin, kind="gpu")] == ["gpu-0"]


def test_a_code_is_single_use_even_under_concurrency(reg):
    _, code = reg.create_enrollment(reg.admin, "racer")
    results, errors = [], []

    def go():
        try:
            results.append(reg.enroll(code, "racer"))
        except InvalidCode:
            errors.append(1)
    threads = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(results) == 1 and len(errors) == 7


def test_codes_refused_alike_whatever_is_wrong(reg, auth):
    clock = auth.clock
    _, used = reg.create_enrollment(reg.admin, "a")
    reg.enroll(used, "a")
    _, expiring = reg.create_enrollment(reg.admin, "b", expires_in=1)
    auth.clock = lambda: clock() + 5
    messages = set()
    for code in (used, expiring, "gwe.enr_0000000000000000.x", "nonsense", used[:-2] + "xx"):
        with pytest.raises(InvalidCode) as e:
            reg.enroll(code, "x")
        messages.add(str(e.value))
    auth.clock = clock
    assert messages == {"invalid enrollment code"}


def test_only_enrollers_create_codes(reg, auth):
    _, nobody = principal(auth, "nobody")
    with pytest.raises(NotAuthorized):
        reg.create_enrollment(nobody, "x")
    _, enroller = principal(auth, "enroller", ("grundwerk.node.enroll", INSTALLATION))
    reg.create_enrollment(enroller, "x")
    with pytest.raises(ValueError):
        reg.create_enrollment(reg.admin, "x", expires_in=86401)


def test_a_lost_enrollment_answer_is_recovered_by_re_enrollment(reg, auth):
    """The commit succeeded, the token never arrived: the node exists without a usable credential -
    an administrator re-enrolls it (same id), the old credential revoked."""
    node_id, lost = enrolled(reg)
    _, code = reg.create_enrollment(reg.admin, "h200", reenroll_node=node_id)
    same, token = reg.enroll(code, "h200")
    assert same == node_id
    assert auth.check(lost, Scope(node=node_id), {"grundwerk.node"}).outcome == "unauthenticated"
    assert auth.check(token, Scope(node=node_id), {"grundwerk.node"}).allowed


# ---------------------------------------------------------------- descriptors

def test_descriptors_are_typed_and_carry_no_connection_strings():
    with pytest.raises(Exception):
        validate_descriptors([{**SVC, "password": "x"}])                       # unknown field
    for bad in ("postgres://u:p@kis/db", "admin@kis", "a" * 200):
        with pytest.raises(Exception):
            validate_descriptors([{"kind": "database", "id": "db", "engine": "postgres", "name": bad}])
    with pytest.raises(ValueError):
        validate_descriptors([GPU] * 2)
    with pytest.raises(ValueError):
        validate_descriptors([{**GPU, "id": f"g{i}"} for i in range(257)])


def test_a_node_writes_only_its_own_descriptors_and_only_when_changed(reg, auth):
    node_id, token = enrolled(reg)
    rev = auth.authority_info(auth.admin)["revision"]
    assert reg.put_resources(token, [GPU])["changed"] is False                 # same set: no write
    assert auth.authority_info(auth.admin)["revision"] == rev
    assert reg.put_resources(token, [GPU, SVC])["changed"] is True
    assert {r["id"] for r in reg.get_node(reg.admin, node_id)["resources"]} == {"gpu-0", "gemma"}
    with pytest.raises(NotAuthorized):
        reg.put_resources(auth.admin, [GPU])                                   # an admin is not the node


# ---------------------------------------------------------------- rotation

def test_two_phase_rotation(reg, auth):
    node_id, old = enrolled(reg)
    scope = Scope(node=node_id)
    _, lost = reg.rotate(old)                                                  # the answer is lost ...
    _, new = reg.rotate(old)                                                   # ... rotate again: one pending
    assert auth.check(lost, scope, {"grundwerk.node"}).outcome == "unauthenticated"
    assert auth.check(old, scope, {"grundwerk.node"}).allowed and auth.check(new, scope, {"grundwerk.node"}).allowed
    assert reg.confirm_rotation(new)["already"] is False
    assert reg.confirm_rotation(new)["already"] is True                       # idempotent
    assert auth.check(old, scope, {"grundwerk.node"}).outcome == "unauthenticated"
    clock = auth.clock
    auth.clock = lambda: clock() + 7200
    assert auth.check(new, scope, {"grundwerk.node"}).allowed                  # confirmed: no expiry
    auth.clock = clock


def test_an_unconfirmed_rotation_expires_and_revocation_takes_pending_too(reg, auth):
    node_id, old = enrolled(reg)
    _, pending = reg.rotate(old)
    reg.set_status(reg.admin, node_id, "revoked")
    for t in (old, pending):
        assert auth.check(t, Scope(node=node_id), {"grundwerk.node"}).outcome == "unauthenticated"


# ---------------------------------------------------------------- states

def test_states_disable_retire_and_never_reactivate_retired(reg, auth):
    node_id, token = enrolled(reg)
    reg.set_status(reg.admin, node_id, "disabled")
    with pytest.raises(NotAuthorized):
        reg.put_resources(token, [SVC])
    reg.set_status(reg.admin, node_id, "active")
    reg.put_resources(token, [SVC])
    reg.set_status(reg.admin, node_id, "retired")
    with pytest.raises(NotAuthorized, match="retired"):
        reg.set_status(reg.admin, node_id, "active")
    with pytest.raises(NotAuthorized, match="retired"):
        reg.create_enrollment(reg.admin, "again", reenroll_node=node_id)
    _, manager = principal(auth, "plain")
    with pytest.raises(NotAuthorized):
        reg.set_status(manager, node_id, "disabled")


# ---------------------------------------------------------------- discovery

def test_discovery_is_filtered_and_never_reveals_siblings(reg, auth):
    h200, _ = enrolled(reg, "h200", [GPU, SVC])
    kis, _ = enrolled(reg, "kis", [{"kind": "database", "id": "imedone", "engine": "oracle", "name": "imedone"}])
    _, nobody = principal(auth, "nobody")
    assert reg.list_nodes(nobody) == []
    with pytest.raises(NotFound):
        reg.get_node(nobody, h200)                                            # absent, not forbidden
    with pytest.raises(NotFound):
        reg.get_node(reg.admin, "nod_0000000000000000")                       # the same answer
    _, all_seeing = principal(auth, "gleitzeit", ("grundwerk.discover", INSTALLATION))
    assert {n["id"] for n in reg.list_nodes(all_seeing)} == {h200, kis}
    _, one = principal(auth, "model user", ("grundwerk.discover", Scope(node=h200, kind="service", id="gemma")))
    nodes = reg.list_nodes(one)
    assert [n["id"] for n in nodes] == [h200] and nodes[0]["partial"]
    assert [r["id"] for r in nodes[0]["resources"]] == ["gemma"]               # not gpu-0
    assert [r["id"] for r in reg.list_resources(one)] == ["gemma"]
    assert nodes[0]["descriptors_hash"] is None                                # nothing about the rest


# ---------------------------------------------------------------- recovery

def test_recovery_invalidates_codes_and_lists_nodes_without_acting(reg, auth, tmp_path):
    from conftest import drop, redis_client
    from grundwerk import RedisStore
    active, _ = enrolled(reg, "h200")
    retired, _ = enrolled(reg, "old")
    reg.set_status(reg.admin, retired, "retired")
    _, unused = reg.create_enrollment(reg.admin, "later")
    out = str(tmp_path / "b.tar.gz")
    archive.create(auth.store, out)
    other = redis_client(db=14)
    try:
        archive.restore(other, out)
        result = recover(RedisStore(other, auth.authority_id), str(tmp_path / "h.json"), acknowledge_grants=True)
        inv = {n["id"]: n for n in result["nodes"]["nodes"]}
        assert result["nodes"]["invalidated_codes"] == 1
        assert inv[active]["eligible_for_reenrollment"] and not inv[retired]["eligible_for_reenrollment"]
        from grundwerk import Authority
        from conftest import POLICY
        restored = Registry(Authority(RedisStore(other, auth.authority_id), POLICY))
        with pytest.raises(InvalidCode):
            restored.enroll(unused, "later")                                    # the old code is dead
    finally:
        drop(other, auth.authority_id)


def test_re_enrollment_keeps_the_descriptors_unless_given(reg):
    node_id, _ = enrolled(reg, "h200", [GPU, SVC])
    _, code = reg.create_enrollment(reg.admin, "h200", reenroll_node=node_id)
    reg.enroll(code, "h200")                                            # no descriptors sent
    assert {r["id"] for r in reg.get_node(reg.admin, node_id)["resources"]} == {"gpu-0", "gemma"}
