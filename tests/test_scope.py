import pytest

from grundwerk import INSTALLATION, Scope, ScopeError


def test_containment_is_structural():
    ns = Scope(namespace="ns-a")
    assert INSTALLATION.contains(ns) and ns.contains(Scope(namespace="ns-a", kind="pool", id="gpu"))
    assert not ns.contains(Scope(namespace="ns-ab"))                 # no prefix confusion
    assert not ns.contains(INSTALLATION)
    res = Scope(namespace="ns-a", kind="pool", id="gpu")
    assert res.contains(res) and not res.contains(Scope(namespace="ns-a", kind="pool", id="gpu2"))


def test_namespaces_and_nodes_never_contain_each_other():
    node = Scope(node="h200")
    assert node.contains(Scope(node="h200", kind="gpu", id="gpu-0"))
    assert not node.contains(Scope(namespace="h200")) and not Scope(namespace="h200").contains(node)
    assert INSTALLATION.contains(node)


@pytest.mark.parametrize("bad", [dict(namespace="a", node="b"), dict(kind="pool", id="x"), dict(namespace="a", kind="pool"),
                                 dict(namespace="A"), dict(namespace="a/b"), dict(namespace="")])
def test_invalid_scopes_are_refused(bad):
    with pytest.raises(ScopeError):
        Scope(**bad)


def test_round_trip_and_text():
    s = Scope(namespace="research", kind="pool", id="gpu")
    assert Scope.from_dict(s.to_dict()) == s and str(s) == "namespace:research/pool:gpu"
    assert str(INSTALLATION) == "installation"
