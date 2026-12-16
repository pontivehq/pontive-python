"""
Agents priced and capped by how many are installed (pontive-spec 57 §6.1 to
§6.7): the ``agents`` quantity mode, the installed-agent limits an
organization holds, and the filter both count by.

A subscription in mode ``agents`` bills the distinct agents installed in the
organization that its ``agents`` filter matches, raised to ``min`` and capped
at ``max``. Billing writes each capped filter to the organization as its
``billing`` installed-agent limits, ``agent_limits`` in the Customer's access;
an instance admin or the client's backend sets ``manual`` ones. An install
past a limit in force is refused with
:class:`~pontive.management.InstalledAgentLimitReachedError`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal, cast

if TYPE_CHECKING:
    from ._generated.types import EffectiveAgentLimit

#: A subscription's quantity mode: a quantity set by hand, the organization's members, or its installed agents.
QuantityMode = Literal["quantity_only", "members", "agents"]

#: Whose agents an agents filter counts: the instance's, the organization's own, or either.
AgentDefiner = Literal["instance", "organization", "any"]

#: Who set an organization's installed-agent limits: an instance admin or the client's backend, or Pontive billing.
AgentLimitSource = Literal["manual", "billing"]


def agent_filter_counts(agents: Mapping[str, Any], *, definer: str, key: str | None = None) -> bool:
    """
    Whether an agents filter counts an agent of ``definer``, ``instance`` or
    ``organization``, with ``key``, None for an organization agent, which has
    none: as identity and billing match it. A filter of ``definer`` ``any``
    counts both definers. ``keys`` narrow it to the instance agents with one
    of them; ``except_keys`` leave out those with one of them, and an agent
    with no key is counted. An installation names its agent's ``definer`` and
    ``agent_key``::

        agent_filter_counts(limit["agents"], definer=installation["definer"], key=installation["agent_key"])
    """
    wanted = agents.get("definer")
    if wanted != "any" and wanted != definer:
        return False
    keys = agents.get("keys")
    if keys:
        return bool(key) and key in keys
    except_keys = agents.get("except_keys") or ()
    return not key or key not in except_keys


def agent_limits_reached(
    limits: Mapping[str, Any] | Sequence[EffectiveAgentLimit], *, definer: str, key: str | None = None
) -> list[EffectiveAgentLimit]:
    """
    The installed-agent limits in force that installing one more agent of
    ``definer`` with ``key`` would pass: those whose filter counts it and
    whose ``count`` is at its ``limit`` already. Empty when the install is
    within every limit. ``limits`` is an organization, the answer of
    ``client.organizations.get_agent_limits``, or their
    ``agent_limit_effective``. An agent the organization counts already, on
    it or another of its resources, adds nothing to a count, so identity
    installs it again whatever this says::

        limits = client.organizations.get_agent_limits(org)
        if agent_limits_reached(limits, definer="instance", key="research"):
            ...  # disable Install: the organization is at its limit
    """
    effective: Any = limits.get("agent_limit_effective") if isinstance(limits, Mapping) else limits
    out: list[EffectiveAgentLimit] = []
    for entry in effective or ():
        if not isinstance(entry, Mapping):
            continue
        agents, count, limit = entry.get("agents"), entry.get("count"), entry.get("limit")
        if not isinstance(agents, Mapping) or not isinstance(count, int) or not isinstance(limit, int):
            continue
        if count >= limit and agent_filter_counts(agents, definer=definer, key=key):
            out.append(cast("EffectiveAgentLimit", entry))
    return out
