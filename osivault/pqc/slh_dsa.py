"""
osivault.pqc.slh_dsa: Pure-Python Stateless Hash-Based Signatures (WOTS+ + FORS + Merkle).

Lattice-independent design inspired by NIST FIPS 205 (SLH-DSA / SPHINCS+):
  - Zero algebraic lattice assumptions (100% immune to Shor's and structured-lattice attacks).
  - Stateless signing via FORS (Forest of Random Subsets) + WOTS+ + Merkle authentication paths
    with randomized message hashing (R || PK.seed || PK.root || M).
  - Supports SHA2-256 ('SLH-DSA-SHA2-128f') and SHAKE-256 ('SLH-DSA-SHAKE-128f').
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Callable, List, Tuple

_N = 16  # 128-bit security parameter (bytes)
_WOTS_LEN = 35  # 32 message nibbles + 3 checksum nibbles for w=16, n=16
_W = 16
_FORS_K = 8
_FORS_A = 6  # 2^6 = 64 leaves per FORS tree
_FORS_LEAVES = 1 << _FORS_A
_TREE_H = 4  # 16 top-level XMSS-style Merkle leaves (each signs a FORS subtree)


def _hash_fn(variant: str) -> Callable[[bytes], bytes]:
    if variant == "SLH-DSA-SHAKE-128f":
        return lambda data: hashlib.shake_256(data).digest(_N)
    return lambda data: hashlib.sha256(data).digest()[:_N]


def _prf(h: Callable[[bytes], bytes], seed: bytes, domain: bytes, adrs: bytes) -> bytes:
    return h(b"OSIV-SLH-PRF" + domain + seed + adrs)


def _thash(h: Callable[[bytes], bytes], pk_seed: bytes, adrs: bytes, msg: bytes) -> bytes:
    return h(b"OSIV-SLH-T" + pk_seed + adrs + msg)


def _h_msg(variant: str, r: bytes, pk_seed: bytes, pk_root: bytes, message: bytes) -> bytes:
    payload = b"OSIV-SLH-MSG" + r + pk_seed + pk_root + message
    if variant == "SLH-DSA-SHAKE-128f":
        return hashlib.shake_256(payload).digest(32)
    return hashlib.sha256(payload).digest()


def _base_w(msg_bytes: bytes) -> List[int]:
    digits: List[int] = []
    for b in msg_bytes:
        digits.append((b >> 4) & 0x0F)
        digits.append(b & 0x0F)
    csum = sum((_W - 1 - d) for d in digits)
    csum_digits = [(csum >> 8) & 0x0F, (csum >> 4) & 0x0F, csum & 0x0F]
    return digits + csum_digits


def _wots_chain(h: Callable[[bytes], bytes], x: bytes, start: int, steps: int, pk_seed: bytes, adrs_prefix: bytes, chain_idx: int) -> bytes:
    cur = x
    for step in range(start, start + steps):
        adrs = adrs_prefix + chain_idx.to_bytes(2, "big") + step.to_bytes(2, "big")
        cur = _thash(h, pk_seed, adrs, cur)
    return cur


def _wots_pk_from_sk(h: Callable[[bytes], bytes], sk_seed: bytes, pk_seed: bytes, tree_idx: int) -> Tuple[List[bytes], bytes]:
    adrs_prefix = b"WOTS" + tree_idx.to_bytes(4, "big")
    sk_elems = [_prf(h, sk_seed, b"W", adrs_prefix + i.to_bytes(2, "big")) for i in range(_WOTS_LEN)]
    pk_elems = [_wots_chain(h, sk_elems[i], 0, _W - 1, pk_seed, adrs_prefix, i) for i in range(_WOTS_LEN)]
    pk_compressed = _thash(h, pk_seed, adrs_prefix + b"PK", b"".join(pk_elems))
    return sk_elems, pk_compressed


def _wots_sign_root(h: Callable[[bytes], bytes], root_digest: bytes, sk_seed: bytes, pk_seed: bytes, tree_idx: int) -> List[bytes]:
    adrs_prefix = b"WOTS" + tree_idx.to_bytes(4, "big")
    msg_digits = _base_w(root_digest[:_N])
    sig: List[bytes] = []
    for i in range(_WOTS_LEN):
        sk_i = _prf(h, sk_seed, b"W", adrs_prefix + i.to_bytes(2, "big"))
        sig.append(_wots_chain(h, sk_i, 0, msg_digits[i], pk_seed, adrs_prefix, i))
    return sig


def _wots_pk_from_sig(h: Callable[[bytes], bytes], sig: List[bytes], root_digest: bytes, pk_seed: bytes, tree_idx: int) -> bytes:
    adrs_prefix = b"WOTS" + tree_idx.to_bytes(4, "big")
    msg_digits = _base_w(root_digest[:_N])
    pk_elems = [
        _wots_chain(h, sig[i], msg_digits[i], (_W - 1) - msg_digits[i], pk_seed, adrs_prefix, i)
        for i in range(_WOTS_LEN)
    ]
    return _thash(h, pk_seed, adrs_prefix + b"PK", b"".join(pk_elems))


def _build_merkle_tree(h: Callable[[bytes], bytes], leaves: List[bytes], pk_seed: bytes, domain: bytes) -> Tuple[bytes, List[List[bytes]]]:
    levels: List[List[bytes]] = [leaves]
    cur = leaves
    lvl = 0
    while len(cur) > 1:
        nxt: List[bytes] = []
        for idx in range(0, len(cur), 2):
            adrs = domain + lvl.to_bytes(2, "big") + (idx // 2).to_bytes(4, "big")
            nxt.append(_thash(h, pk_seed, adrs, cur[idx] + cur[idx + 1]))
        levels.append(nxt)
        cur = nxt
        lvl += 1
    return cur[0], levels


def _merkle_auth_path(levels: List[List[bytes]], leaf_idx: int) -> List[bytes]:
    path: List[bytes] = []
    idx = leaf_idx
    for lvl in range(len(levels) - 1):
        sibling = idx ^ 1
        path.append(levels[lvl][sibling])
        idx >>= 1
    return path


def _merkle_root_from_path(h: Callable[[bytes], bytes], leaf: bytes, leaf_idx: int, auth_path: List[bytes], pk_seed: bytes, domain: bytes) -> bytes:
    node = leaf
    idx = leaf_idx
    for lvl, sibling in enumerate(auth_path):
        adrs = domain + lvl.to_bytes(2, "big") + (idx // 2).to_bytes(4, "big")
        if idx % 2 == 0:
            node = _thash(h, pk_seed, adrs, node + sibling)
        else:
            node = _thash(h, pk_seed, adrs, sibling + node)
        idx >>= 1
    return node


def _fors_indices(digest: bytes) -> Tuple[int, List[int]]:
    # Top 4 bits select which XMSS leaf signs the FORS root; remaining bits index FORS trees
    val = int.from_bytes(digest, "big")
    tree_idx = (val >> 252) & ((1 << _TREE_H) - 1)
    indices: List[int] = []
    for i in range(_FORS_K):
        shift = i * _FORS_A
        indices.append((val >> shift) & (_FORS_LEAVES - 1))
    return tree_idx, indices


def _fors_sign(h: Callable[[bytes], bytes], indices: List[int], sk_seed: bytes, pk_seed: bytes, tree_idx: int) -> Tuple[List[Tuple[bytes, List[bytes]]], bytes]:
    roots: List[bytes] = []
    sig_trees: List[Tuple[bytes, List[bytes]]] = []
    for k, idx in enumerate(indices):
        domain = b"FORS" + tree_idx.to_bytes(2, "big") + k.to_bytes(2, "big")
        leaves = [_thash(h, pk_seed, domain + b"L" + j.to_bytes(2, "big"), _prf(h, sk_seed, b"F", domain + j.to_bytes(2, "big"))) for j in range(_FORS_LEAVES)]
        root_k, levels_k = _build_merkle_tree(h, leaves, pk_seed, domain)
        sk_val = _prf(h, sk_seed, b"F", domain + idx.to_bytes(2, "big"))
        auth_k = _merkle_auth_path(levels_k, idx)
        sig_trees.append((sk_val, auth_k))
        roots.append(root_k)
    fors_pk = _thash(h, pk_seed, b"FORS_PK" + tree_idx.to_bytes(2, "big"), b"".join(roots))
    return sig_trees, fors_pk


def _fors_pk_from_sig(h: Callable[[bytes], bytes], sig_trees: List[Tuple[bytes, List[bytes]]], indices: List[int], pk_seed: bytes, tree_idx: int) -> bytes:
    roots: List[bytes] = []
    for k, (sk_val, auth_k) in enumerate(sig_trees):
        idx = indices[k]
        domain = b"FORS" + tree_idx.to_bytes(2, "big") + k.to_bytes(2, "big")
        leaf = _thash(h, pk_seed, domain + b"L" + idx.to_bytes(2, "big"), sk_val)
        roots.append(_merkle_root_from_path(h, leaf, idx, auth_k, pk_seed, domain))
    return _thash(h, pk_seed, b"FORS_PK" + tree_idx.to_bytes(2, "big"), b"".join(roots))


def generate_keypair(variant: str = "SLH-DSA-SHA2-128f") -> Tuple[bytes, bytes]:
    """Generate stateless SLH-DSA keypair returning (private_key_bytes, public_key_bytes)."""
    h = _hash_fn(variant)
    sk_seed = os.urandom(_N)
    sk_prf = os.urandom(_N)
    pk_seed = os.urandom(_N)

    leaves = [_wots_pk_from_sk(h, sk_seed, pk_seed, t)[1] for t in range(1 << _TREE_H)]
    pk_root, _ = _build_merkle_tree(h, leaves, pk_seed, b"XMSS")

    pk_obj = {"v": 1, "alg": variant, "pk_seed": pk_seed.hex(), "pk_root": pk_root.hex()}
    sk_obj = {
        "v": 1,
        "alg": variant,
        "sk_seed": sk_seed.hex(),
        "sk_prf": sk_prf.hex(),
        "pk_seed": pk_seed.hex(),
        "pk_root": pk_root.hex(),
    }
    return json.dumps(sk_obj, separators=(",", ":")).encode("utf-8"), json.dumps(pk_obj, separators=(",", ":")).encode("utf-8")


def sign(private_key: bytes, message: bytes, variant: str = "SLH-DSA-SHA2-128f") -> bytes:
    """Statelessly sign message bytes with SLH-DSA private key."""
    sk = json.loads(private_key.decode("utf-8"))
    alg = sk.get("alg", variant)
    h = _hash_fn(alg)
    sk_seed = bytes.fromhex(sk["sk_seed"])
    sk_prf = bytes.fromhex(sk["sk_prf"])
    pk_seed = bytes.fromhex(sk["pk_seed"])
    pk_root = bytes.fromhex(sk["pk_root"])

    opt_rand = os.urandom(_N)
    r = _prf(h, sk_prf, b"RND", opt_rand + message[:64])
    digest = _h_msg(alg, r, pk_seed, pk_root, message)
    tree_idx, fors_idx = _fors_indices(digest)

    fors_sig, fors_pk = _fors_sign(h, fors_idx, sk_seed, pk_seed, tree_idx)
    wots_sig = _wots_sign_root(h, fors_pk, sk_seed, pk_seed, tree_idx)

    leaves = [_wots_pk_from_sk(h, sk_seed, pk_seed, t)[1] for t in range(1 << _TREE_H)]
    _, levels = _build_merkle_tree(h, leaves, pk_seed, b"XMSS")
    xmss_auth = _merkle_auth_path(levels, tree_idx)

    sig_obj = {
        "v": 1,
        "alg": alg,
        "r": r.hex(),
        "fors": [[skv.hex(), [p.hex() for p in path]] for skv, path in fors_sig],
        "wots": [w.hex() for w in wots_sig],
        "auth": [a.hex() for a in xmss_auth],
    }
    return json.dumps(sig_obj, separators=(",", ":")).encode("utf-8")


def verify(public_key: bytes, message: bytes, signature: bytes, variant: str = "SLH-DSA-SHA2-128f") -> bool:
    """Verify SLH-DSA signature against public key and message bytes."""
    try:
        pk = json.loads(public_key.decode("utf-8"))
        sig = json.loads(signature.decode("utf-8"))
    except Exception:
        return False

    alg = pk.get("alg", variant)
    if sig.get("alg") != alg:
        return False

    try:
        h = _hash_fn(alg)
        pk_seed = bytes.fromhex(pk["pk_seed"])
        pk_root = bytes.fromhex(pk["pk_root"])
        r = bytes.fromhex(sig["r"])
        fors_sig = [(bytes.fromhex(item[0]), [bytes.fromhex(p) for p in item[1]]) for item in sig["fors"]]
        wots_sig = [bytes.fromhex(w) for w in sig["wots"]]
        xmss_auth = [bytes.fromhex(a) for a in sig["auth"]]
    except Exception:
        return False

    if len(fors_sig) != _FORS_K or len(wots_sig) != _WOTS_LEN or len(xmss_auth) != _TREE_H:
        return False

    digest = _h_msg(alg, r, pk_seed, pk_root, message)
    tree_idx, fors_idx = _fors_indices(digest)

    fors_pk = _fors_pk_from_sig(h, fors_sig, fors_idx, pk_seed, tree_idx)
    wots_leaf = _wots_pk_from_sig(h, wots_sig, fors_pk, pk_seed, tree_idx)
    computed_root = _merkle_root_from_path(h, wots_leaf, tree_idx, xmss_auth, pk_seed, b"XMSS")

    return hmac.compare_digest(computed_root, pk_root)
