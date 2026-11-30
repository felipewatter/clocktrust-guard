"""Strict validation of untrusted snapshots and separately governed policy."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 4 * 1024 * 1024
MAX_HOSTS = 256
MAX_SOURCES = 64
MAX_US = 10**12
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z")
UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


class InputError(ValueError):
    """A malformed or unsupported input; no successful verdict is possible."""


def timestamp(value, label="timestamp"):
    if not isinstance(value, str) or not UTC.fullmatch(value):
        raise InputError(f"{label}: expected UTC YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise InputError(f"{label}: invalid date/time") from None


def _pairs(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            raise InputError("duplicate JSON key")
        result[key] = val
    return result


def _invalid_constant(_):
    raise InputError("nonfinite JSON number")


def load_json(path):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise InputError("input exceeds 4 MiB")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=_invalid_constant)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError("unreadable or invalid UTF-8 JSON input") from None


def obj(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise InputError("object has missing or unsupported fields")
    return value


def array(value, limit, label, minimum=0):
    if not isinstance(value, list) or not minimum <= len(value) <= limit:
        raise InputError(f"{label}: invalid array length")
    return value


def ident(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise InputError("invalid identifier")
    return value


def integer(value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise InputError("integer outside allowed range")
    return value


def flag(value):
    if type(value) is not bool:
        raise InputError("expected boolean")
    return value


def choice(value, values):
    if not isinstance(value, str) or value not in values:
        raise InputError("invalid enumeration value")
    return value


def unique(items, key):
    result = {}
    for item in items:
        name = key(item)
        if name in result:
            raise InputError("duplicate identifier")
        result[name] = item
    return result


@dataclass(frozen=True)
class SourcePolicy:
    id: str
    group: str
    upstream_host: str | None


@dataclass(frozen=True)
class HostPolicy:
    id: str
    allowed: tuple[str, ...]
    require_nts: bool
    min_groups: int
    max_error_us: int
    max_source_uncertainty_us: int
    max_age_s: int
    max_holdover_s: int
    max_stratum: int


@dataclass(frozen=True)
class Policy:
    max_snapshot_age_s: int
    sources: dict[str, SourcePolicy]
    hosts: dict[str, HostPolicy]


@dataclass(frozen=True)
class Sample:
    id: str
    selected: bool
    reachable: bool
    authentication: str
    leap: str
    stratum: int
    offset_us: int
    delay_us: int
    dispersion_us: int
    age_s: int

    @property
    def uncertainty_us(self):
        return (self.delay_us + 1) // 2 + self.dispersion_us

    @property
    def interval(self):
        u = self.uncertainty_us
        return self.offset_us - u, self.offset_us + u


@dataclass(frozen=True)
class Host:
    id: str
    synchronized: bool
    leap: str
    system_offset_us: int
    root_delay_us: int
    root_dispersion_us: int
    holdover_s: int
    samples: dict[str, Sample]

    @property
    def error_us(self):
        return abs(self.system_offset_us) + (self.root_delay_us + 1) // 2 + self.root_dispersion_us


@dataclass(frozen=True)
class Snapshot:
    observed_at: datetime
    hosts: dict[str, Host]


def parse_policy(data):
    obj(data, ("version", "max_snapshot_age_s", "sources", "hosts"))
    integer(data["version"], 1, 1)
    sources = []
    for s in array(data["sources"], MAX_HOSTS * MAX_SOURCES, "policy sources", 1):
        obj(s, ("id", "group"), ("upstream_host",))
        upstream = s.get("upstream_host")
        sources.append(SourcePolicy(ident(s["id"]), ident(s["group"]), None if upstream is None else ident(upstream)))
    sources = unique(sources, lambda s: s.id)
    hosts = []
    for h in array(data["hosts"], MAX_HOSTS, "policy hosts", 1):
        obj(h, ("id", "allowed", "require_nts", "min_groups", "max_error_us", "max_source_uncertainty_us", "max_age_s", "max_holdover_s", "max_stratum"))
        allowed = tuple(ident(s) for s in array(h["allowed"], MAX_SOURCES, "allowed sources", 1))
        if len(set(allowed)) != len(allowed) or not set(allowed) <= sources.keys():
            raise InputError("invalid or duplicate allowed source")
        groups = integer(h["min_groups"], 1, MAX_SOURCES)
        if len({sources[s].group for s in allowed}) < groups:
            raise InputError("policy quorum exceeds configured groups")
        hosts.append(HostPolicy(ident(h["id"]), allowed, flag(h["require_nts"]), groups,
                                integer(h["max_error_us"], 0, MAX_US), integer(h["max_source_uncertainty_us"], 0, MAX_US),
                                integer(h["max_age_s"], 0, 86400*365), integer(h["max_holdover_s"], 0, 86400*365), integer(h["max_stratum"], 1, 15)))
    hosts = unique(hosts, lambda h: h.id)
    if any(s.upstream_host is not None and s.upstream_host not in hosts for s in sources.values()):
        raise InputError("unknown upstream host in policy")
    return Policy(integer(data["max_snapshot_age_s"], 0, 86400*365), sources, hosts)


LEAP = ("normal", "insert", "delete", "unsynchronized", "unknown")
AUTH = ("nts", "symmetric", "none", "unknown")


def parse_snapshot(data):
    obj(data, ("version", "observed_at", "hosts"))
    integer(data["version"], 1, 1)
    hosts = []
    for h in array(data["hosts"], MAX_HOSTS, "snapshot hosts"):
        obj(h, ("id", "synchronized", "leap", "system_offset_us", "root_delay_us", "root_dispersion_us", "holdover_s", "sources"))
        samples = []
        for s in array(h["sources"], MAX_SOURCES, "samples"):
            obj(s, ("id", "selected", "reachable", "authentication", "leap", "stratum", "offset_us", "delay_us", "dispersion_us", "age_s"))
            samples.append(Sample(ident(s["id"]), flag(s["selected"]), flag(s["reachable"]), choice(s["authentication"], AUTH),
                                  choice(s["leap"], LEAP), integer(s["stratum"], 0, 16), integer(s["offset_us"], -MAX_US, MAX_US),
                                  integer(s["delay_us"], 0, MAX_US), integer(s["dispersion_us"], 0, MAX_US), integer(s["age_s"], 0, 86400*365)))
        hosts.append(Host(ident(h["id"]), flag(h["synchronized"]), choice(h["leap"], LEAP), integer(h["system_offset_us"], -MAX_US, MAX_US),
                          integer(h["root_delay_us"], 0, MAX_US), integer(h["root_dispersion_us"], 0, MAX_US), integer(h["holdover_s"], 0, 86400*365), unique(samples, lambda s: s.id)))
    return Snapshot(timestamp(data["observed_at"], "observed_at"), unique(hosts, lambda h: h.id))
