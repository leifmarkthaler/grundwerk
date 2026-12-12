"""The compatibility scan (0.1.4; criterion I7) - what a store written by 0.1.3 or earlier holds
that would be refused as new input today. It reads, in one read transaction, and never changes
anything: nothing is renamed, normalized, merged or deleted.

- policy domains that are not ASCII (K2) - still loaded and in force;
- enrollment labels and node descriptor values that pass only because 0.1.3 did not check them to
  their end (K1);
- group names and principal labels with refused characters, surrounding whitespace or not in NFC
  (K3), and group names in one namespace that are equal after NFC normalization.

Findings carry ids and the offending code points; names are shown with ascii() escapes, so that
control and bidirectional characters cannot change how the report displays. The credentials table
is not read. Enrollment records are read whole - their verifier with them, in memory - and only
their id and label are used: nothing secret is in a finding. Reported by `grundwerk doctor`
(local administration, with access to the authority's Redis); docs/identifiers.md says how to
resolve each finding."""
from collections import defaultdict
from typing import Dict, List

from . import names
from .authority import legacy_domain_problem
from .nodes import _SAFE

_NOT_DESCRIPTOR_VALUES = ("kind", "node", "hash")


def _f(check: str, detail: str) -> Dict:
    return {"check": f"compatibility: {check}", "severity": "warn", "detail": detail}


def _node_value_ok(v: str) -> bool:
    return "://" not in v and "@" not in v and bool(_SAFE.fullmatch(v))


def scan(store) -> List[Dict]:
    def read(txn):
        out: List[Dict] = []
        for domain in sorted((txn.meta().get("policies") or {})):
            why = legacy_domain_problem(domain)
            if why:
                out.append(_f("policy domain", f"{ascii(domain)} - {why}; registered before 0.1.4, still in force "
                                               f"(roles {ascii(domain + '.')}...)"))
        for eid, rec in sorted(txn.all("enrollments").items()):
            if isinstance(rec.get("label"), str) and not _SAFE.fullmatch(rec["label"]):
                out.append(_f("enrollment label", f"{eid} {ascii(rec['label'])} - not a plain name to its end"))
        for key, rec in sorted(txn.all("resources").items()):
            bad = sorted(k for k, v in rec.items()
                         if k not in _NOT_DESCRIPTOR_VALUES and isinstance(v, str) and not _node_value_ok(v))
            if bad:
                out.append(_f("descriptor", f"{ascii(key)} of node {rec.get('node')}: "
                                            + ", ".join(f"{k}={ascii(rec[k])}" for k in bad)))
        for pid, p in sorted(txn.all("principals").items()):
            found = names.problems(p.get("label"), names.LABEL_MAX)
            if found:
                out.append(_f("principal label", f"{pid} {ascii(p.get('label'))} - {'; '.join(found)}"))
        same = defaultdict(list)
        for gid, g in sorted(txn.all("groups").items()):
            found = names.problems(g.get("name"), names.GROUP_NAME_MAX)
            if found:
                out.append(_f("group name", f"{gid} {ascii(g.get('name'))} - {'; '.join(found)}"))
            if isinstance(g.get("name"), str):
                same[(g.get("namespace"), names.key(g["name"]))].append(gid)
        for (namespace, name), gids in sorted(same.items(), key=lambda x: (str(x[0][0]), x[0][1])):
            if len(gids) > 1:
                out.append(_f("group name collision", f"{', '.join(gids)} in {ascii(namespace or 'installation')} "
                                                      f"are equal after NFC normalization ({ascii(name)})"))
        return out
    return store.run(read)
