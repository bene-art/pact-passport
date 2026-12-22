"""Bug 12 (spec §21): delegated capabilities must be anchored to a root this issuer signed.

Through v0.8.2 the verifier walked a delegation chain checking links only against each
other and against the leaf. Nothing tied the first link to a root capability the issuer
had signed, and links did not sign the child's cap_id or holder. A peer with no grant
could forge a whole chain with its own key; with the default TOFU registration this
worked for a total stranger, end to end.
"""
from __future__ import annotations

import base64
import copy
import uuid

import pytest

from pact_passport import crypto
from pact_passport._canonical import canonical_json
from pact_passport.agent import PACTAgent
from pact_passport.capability import (
    CapabilityToken,
    Caveat,
    DelegationLink,
    attenuate,
    issue_capability,
    verify_capability,
)
from pact_passport.identity import Identity
from pact_passport.message import build_req
from pact_passport.store import PACTStore


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _agent():
    priv, pub = crypto.generate_keypair()
    aid = crypto.sha256_digest(f"{crypto.ALG}{_b64(pub)}".encode())
    return {"priv": priv, "pub": pub, "id": aid}


def _rogue_child(issuer_id, parent_cap_id, signer, holder_id, action, caveats, prior_chain=()):
    """A delegated cap built by hand with a well-formed v1.5 link signed by ``signer``."""
    child_id = str(uuid.uuid4())
    link = DelegationLink(
        from_agent=signer["id"], sig="", parent_cap_id=parent_cap_id,
        action_at_step=action, caveats_at_step=list(caveats),
        child_cap_id=child_id, holder_at_step=holder_id,
    )
    link.sig = _b64(crypto.sign(link.signed_payload(), signer["priv"]))
    tok = CapabilityToken(
        cap_id=child_id, issuer=issuer_id, holder=holder_id, action=action,
        caveats=list(caveats), parent=parent_cap_id,
        delegation_chain=list(prior_chain) + [link],
    )
    tok.signature = _b64(crypto.sign(canonical_json(tok.signable_dict()), signer["priv"]))
    return tok


@pytest.fixture
def abc():
    a, b, c = _agent(), _agent(), _agent()
    root = issue_capability(a["priv"], a["id"], b["id"], "read",
                            caveats=[Caveat("max_invocations", 5)])
    keys = {x["id"]: x["pub"] for x in (a, b, c)}
    return a, b, c, root, keys


# ---- verifier level ---------------------------------------------------------

def test_forged_chain_without_root_rejected(abc):
    a, _b, _c, root, keys = abc
    mallory = _agent()
    keys[mallory["id"]] = mallory["pub"]
    forged = _rogue_child(a["id"], str(uuid.uuid4()), mallory, mallory["id"], "admin", [])
    r = verify_capability(forged, mallory["id"], a["pub"], keys)          # no root supplied
    assert not r.valid and "not anchored" in r.reason
    r = verify_capability(forged, mallory["id"], a["pub"], keys, root=root)  # wrong root
    assert not r.valid


def test_first_link_not_signed_by_root_holder_rejected(abc):
    a, _b, _c, root, keys = abc
    eve = _agent()
    keys[eve["id"]] = eve["pub"]
    forged = _rogue_child(a["id"], root.cap_id, eve, eve["id"], "read",
                          [Caveat("max_invocations", 5)])
    r = verify_capability(forged, eve["id"], a["pub"], keys, root=root)
    assert not r.valid and "holder" in r.reason


def test_depth1_action_widening_rejected(abc):
    a, b, c, root, keys = abc
    forged = _rogue_child(a["id"], root.cap_id, b, c["id"], "admin",
                          [Caveat("max_invocations", 5)])
    r = verify_capability(forged, c["id"], a["pub"], keys, root=root)
    assert not r.valid and "Action mutated" in r.reason


def test_depth1_caveat_stripping_rejected(abc):
    a, b, c, root, keys = abc
    forged = _rogue_child(a["id"], root.cap_id, b, c["id"], "read", [])
    r = verify_capability(forged, c["id"], a["pub"], keys, root=root)
    assert not r.valid and "stripped" in r.reason


def test_depth2_reparenting_rejected(abc):
    a, b, c, root, keys = abc
    d = _agent()
    keys[d["id"]] = d["pub"]
    child = attenuate(root, b["priv"], b["id"], c["id"], [])
    # Carol re-points her link at the root instead of the cap she was given.
    forged = _rogue_child(a["id"], root.cap_id, c, d["id"], "read",
                          [Caveat("max_invocations", 5)], prior_chain=child.delegation_chain)
    r = verify_capability(forged, d["id"], a["pub"], keys, root=root)
    assert not r.valid and "parent" in r.reason


def test_spliced_link_from_another_delegation_rejected(abc):
    a, b, c, root, keys = abc
    d = _agent()
    keys[d["id"]] = d["pub"]
    child = attenuate(root, b["priv"], b["id"], c["id"], [])
    other = attenuate(root, b["priv"], b["id"], d["id"], [])   # Bob's second delegation, to Dave
    grand = attenuate(other, d["priv"], d["id"], c["id"], [])
    spliced = copy.deepcopy(grand)
    spliced.delegation_chain[0] = child.delegation_chain[0]     # first link from the Carol branch
    spliced.signature = _b64(crypto.sign(canonical_json(spliced.signable_dict()), d["priv"]))
    r = verify_capability(spliced, c["id"], a["pub"], keys, root=root)
    assert not r.valid


@pytest.mark.parametrize("depth", [1, 2, 3, 5])
def test_valid_chains_still_verify(depth):
    agents = [_agent() for _ in range(depth + 1)]
    keys = {x["id"]: x["pub"] for x in agents}
    root = issue_capability(agents[0]["priv"], agents[0]["id"], agents[1]["id"], "read",
                            caveats=[Caveat("max_invocations", 5)])
    cap = root
    holders = agents[1:] + [_agent()]
    keys[holders[-1]["id"]] = holders[-1]["pub"]
    for i in range(depth):
        cap = attenuate(cap, holders[i]["priv"], holders[i]["id"], holders[i + 1]["id"], [])
    r = verify_capability(cap, holders[depth]["id"], agents[0]["pub"], keys, root=root)
    assert r.valid, r.reason


def test_revoked_root_invalidates_delegations(abc):
    a, b, c, root, keys = abc
    child = attenuate(root, b["priv"], b["id"], c["id"], [])
    root.revoked = True
    r = verify_capability(child, c["id"], a["pub"], keys, root=root)
    assert not r.valid and "revoked" in r.reason


# ---- end to end, through the agent's dispatch --------------------------------

@pytest.fixture
def server(tmp_path):
    ag = PACTAgent("server", capabilities=["read", "admin"], store_dir=tmp_path / "s")
    ag._ensure_identity()
    ran = []

    @ag.handle("read")
    def read(payload):
        ran.append("read")
        return {"ok": "read"}

    @ag.handle("admin")
    def admin(payload):
        ran.append("admin")
        return {"ok": "admin"}

    return ag, ran


def _send(server_agent, sender: Identity, cap: CapabilityToken, action: str):
    req = build_req(
        from_private_key=sender._private_key, from_id=sender.agent_id,
        to_id=server_agent._identity.agent_id, intent="task", payload={"action": action},
        cap_id=cap.cap_id, holder_proof_key=sender._private_key,
        identity_doc=sender.to_identity_document(), cap_envelope=cap.to_dict(),
        deadline_seconds=60,
    )
    return server_agent._handle_task(req, server_agent._identity)


def _ident(tmp_path, name):
    return Identity.create(name, store=PACTStore(tmp_path / name))


def _grant_and_introduce(ag, holder: Identity, action: str) -> CapabilityToken:
    """Grant ``holder`` a root cap and have it use the cap once, so the server knows its key."""
    root = ag.grant(holder.agent_id, action)
    if isinstance(root, dict):
        root = CapabilityToken.from_dict(root)
    req = build_req(
        from_private_key=holder._private_key, from_id=holder.agent_id,
        to_id=ag._identity.agent_id, intent="task", payload={"action": action},
        cap_id=root.cap_id, holder_proof_key=holder._private_key,
        identity_doc=holder.to_identity_document(), deadline_seconds=60,
    )
    assert ag._handle_task(req, ag._identity)["status"] == "ok"
    return root


def test_stranger_cannot_forge_capability_end_to_end(server, tmp_path):
    ag, ran = server
    mal = _ident(tmp_path, "mallory")
    signer = {"priv": mal._private_key, "id": mal.agent_id}
    forged = _rogue_child(ag._identity.agent_id, str(uuid.uuid4()), signer, mal.agent_id, "admin", [])
    res = _send(ag, mal, forged, "admin")
    assert res["status"] == "error" and res["fault"]["code"] == "capability_invalid"
    assert ran == []


def test_holder_cannot_widen_action_end_to_end(server, tmp_path):
    ag, ran = server
    bob, carol = _ident(tmp_path, "bob"), _ident(tmp_path, "carol")
    root = _grant_and_introduce(ag, bob, "read")
    signer = {"priv": bob._private_key, "id": bob.agent_id}
    forged = _rogue_child(ag._identity.agent_id, root.cap_id, signer, carol.agent_id, "admin", list(root.caveats))
    res = _send(ag, carol, forged, "admin")
    assert res["status"] == "error" and "Action mutated" in res["fault"]["detail"], res
    assert "admin" not in ran


def test_legitimate_delegation_still_served_end_to_end(server, tmp_path):
    ag, ran = server
    bob, carol = _ident(tmp_path, "bob2"), _ident(tmp_path, "carol2")
    root = _grant_and_introduce(ag, bob, "read")
    child = attenuate(root, bob._private_key, bob.agent_id, carol.agent_id, [])
    res = _send(ag, carol, child, "read")
    assert res["status"] == "ok", res
    assert ran.count("read") == 2
