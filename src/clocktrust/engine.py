"""Defensive time trust policy evaluation; no network or clock manipulation."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime

from .model import InputError, Policy, Snapshot

RULES = {
    "CT001": ("critical", "Snapshot is from the future"),
    "CT002": ("high", "Snapshot is stale"),
    "CT003": ("critical", "Required host missing"),
    "CT004": ("high", "Unmanaged host"),
    "CT005": ("critical", "Host not synchronized"),
    "CT006": ("high", "Host clock error bound exceeds policy"),
    "CT007": ("high", "Holdover exceeds policy"),
    "CT008": ("critical", "Unexpected or unknown selected source"),
    "CT009": ("high", "Unexpected configured/observed source"),
    "CT010": ("critical", "Selected source violates health/auth policy"),
    "CT011": ("high", "Source authentication does not satisfy policy"),
    "CT012": ("medium", "Source unhealthy or stale"),
    "CT013": ("critical", "Selected source count is not exactly one"),
    "CT014": ("critical", "Independent eligible source quorum unavailable"),
    "CT015": ("critical", "No common quorum interval"),
    "CT016": ("high", "Multiple disjoint quorum intervals"),
    "CT017": ("critical", "Selected source disagrees with unique quorum interval"),
    "CT018": ("critical", "Selected time dependency cycle"),
    "CT019": ("critical", "Selected upstream host missing or unhealthy"),
    "CT020": ("high", "Selected source leap status disagrees with host"),
    "CT021": ("high", "One failure domain has conflicting source intervals"),
    "CT022": ("critical", "Selected upstream host has unresolved trust risk"),
}
SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    host: str | None
    source: str | None
    message: str

    @property
    def key(self):
        return (self.rule, self.host or "", self.source or "")

    def json(self):
        return asdict(self)


def quorum_regions(group_intervals, k):
    """Closed interval coverage by distinct policy-defined failure domains.

    A group's union counts at most once; the midpoint test uses doubled
    integers, avoiding rounding or floating-point ambiguity. Isolated points
    are valid and touching closed regions merge.
    """
    endpoints = sorted({v for intervals in group_intervals.values() for interval in intervals for v in interval})
    def count(x2):
        return sum(any(2*a <= x2 <= 2*b for a, b in ranges) for ranges in group_intervals.values())
    pieces = []
    for i, p in enumerate(endpoints):
        if count(2*p) >= k:
            pieces.append((p, p))
        if i + 1 < len(endpoints):
            q = endpoints[i + 1]
            if count(p+q) >= k:
                pieces.append((p, q))
    merged = []
    for a, b in pieces:
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    return merged


def cycle_nodes(edges):
    """Find members of directed cycles in a functional graph."""
    done, cycles = set(), set()
    for start in sorted(edges):
        path, positions = [], {}
        node = start
        while node in edges and node not in done and node not in positions:
            positions[node] = len(path)
            path.append(node)
            node = edges[node]
        if node in positions:
            cycles.update(path[positions[node]:])
        done.update(path)
    return cycles


def audit(policy: Policy, snapshot: Snapshot, as_of: datetime):
    if as_of.tzinfo is None or as_of.utcoffset() is None:
        raise InputError("evaluation time must be timezone-aware")
    age = (as_of - snapshot.observed_at).total_seconds()
    findings, metrics, edges = {}, {}, {}
    def emit(rule, host=None, source=None, detail=None):
        severity, title = RULES[rule]
        f = Finding(rule, severity, host, source, title + (f": {detail}" if detail else ""))
        findings[f.key] = f
    if age < 0:
        emit("CT001")
    if age > policy.max_snapshot_age_s:
        emit("CT002")
    # Negative age is rejected as a finding; do not make old samples fresher.
    elapsed = max(0, age)
    for hid in sorted(policy.hosts.keys() - snapshot.hosts.keys()):
        emit("CT003", hid)
    for hid in sorted(snapshot.hosts.keys() - policy.hosts.keys()):
        emit("CT004", hid)
    for hid in sorted(snapshot.hosts.keys() & policy.hosts.keys()):
        host, hp = snapshot.hosts[hid], policy.hosts[hid]
        if not host.synchronized or host.leap in ("unsynchronized", "unknown"):
            emit("CT005", hid)
        if host.error_us > hp.max_error_us:
            emit("CT006", hid, detail=f"{host.error_us} us > {hp.max_error_us} us")
        if host.holdover_s + elapsed > hp.max_holdover_s:
            emit("CT007", hid)
        selected = [s for s in host.samples.values() if s.selected]
        if len(selected) != 1:
            emit("CT013", hid, detail=f"count={len(selected)}")
        eligible, groups = {}, {}
        for sid, sample in sorted(host.samples.items()):
            if sid not in hp.allowed:
                emit("CT008" if sample.selected else "CT009", hid, sid)
                continue
            sp = policy.sources[sid]
            auth_ok = sample.authentication == "nts" if hp.require_nts else sample.authentication in ("nts", "symmetric")
            healthy = (sample.reachable and 1 <= sample.stratum <= hp.max_stratum and
                       sample.leap not in ("unsynchronized", "unknown") and sample.age_s + elapsed <= hp.max_age_s and
                       sample.uncertainty_us <= hp.max_source_uncertainty_us)
            if not auth_ok:
                emit("CT011", hid, sid, "authentication evidence does not meet policy")
            if not healthy:
                emit("CT012", hid, sid)
            if sample.selected and not (auth_ok and healthy):
                emit("CT010", hid, sid)
            if sample.selected and sample.leap != host.leap:
                emit("CT020", hid, sid)
            if sample.selected and len(selected) == 1 and sp.upstream_host is not None:
                edges[hid] = sp.upstream_host
            if auth_ok and healthy and sample.leap == host.leap:
                eligible[sid] = sample.interval
                groups.setdefault(sp.group, []).append(sample.interval)
        # An internally inconsistent group is excluded rather than voting for
        # multiple incompatible regions or hiding a split within one domain.
        bad_groups = {g for g, ranges in groups.items() if max(a for a, _ in ranges) > min(b for _, b in ranges)}
        for group in sorted(bad_groups):
            emit("CT021", hid, group, "failure domain excluded from quorum")
            del groups[group]
        # Use each group's intersection, a conservative single vote.
        domains = {g: [(max(a for a, _ in rs), min(b for _, b in rs))] for g, rs in groups.items()}
        regions = quorum_regions(domains, hp.min_groups)
        if len(domains) < hp.min_groups:
            emit("CT014", hid, detail=f"{len(domains)}/{hp.min_groups} groups")
        elif not regions:
            emit("CT015", hid)
        elif len(regions) > 1:
            emit("CT016", hid)
        if len(selected) == 1 and len(regions) == 1:
            sid = selected[0].id
            if sid in eligible:
                lo, hi = eligible[sid]
                a, b = regions[0]
                if policy.sources[sid].group in bad_groups or max(lo, a) > min(hi, b):
                    emit("CT017", hid, sid)
        metrics[hid] = {"clock_error_us": host.error_us, "eligible_groups": sorted(domains),
                        "quorum_regions_us": [list(r) for r in regions], "selected": sorted(s.id for s in selected)}
    for host in sorted(cycle_nodes(edges)):
        emit("CT018", host, edges[host])
    for hid, upstream in sorted(edges.items()):
        u = snapshot.hosts.get(upstream)
        if u is None or not u.synchronized or u.leap in ("unsynchronized", "unknown"):
            emit("CT019", hid, upstream)
    # Propagate unresolved high/critical upstream findings transitively. Fixed
    # point iteration is bounded by the finite host inventory.
    bad = {f.host for f in findings.values() if f.host is not None and SEVERITY[f.severity] >= SEVERITY["high"]}
    for _ in range(len(edges) + 1):
        affected = {h for h, u in edges.items() if u in bad}
        for h in sorted(affected):
            emit("CT022", h, edges[h])
        if affected <= bad:
            break
        bad.update(affected)
    return {"schema_version": 1, "observed_at": snapshot.observed_at.isoformat(),
            "as_of": as_of.isoformat(), "metrics": metrics,
            "findings": [findings[k].json() for k in sorted(findings)]}


def regression(before, after):
    def indexed(report):
        return {(f["rule"], f["host"] or "", f["source"] or ""): f for f in report["findings"]}
    old, new = indexed(before), indexed(after)
    return {"new": [new[k] for k in sorted(new.keys()-old.keys())],
            "persistent": [new[k] for k in sorted(new.keys() & old.keys())],
            "resolved": [old[k] for k in sorted(old.keys()-new.keys())]}
