"""
chain.py - core of the educational blockchain used in the COMP 2500 final project.

This is a single-process simulation so that every test is
reproducible on one laptop with test data only.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, replace
from itertools import count
from typing import Optional

try:
    from cryptography.exceptions import InvalidSignature  # type: ignore[reportMissingImports]
    from cryptography.hazmat.primitives import hashes, serialization  # type: ignore[reportMissingImports]
    from cryptography.hazmat.primitives.asymmetric import ec  # type: ignore[reportMissingImports]
except ImportError as exc:
    raise ImportError(
        "Install cryptography with: py -m pip install cryptography"
    ) from exc


# Parameters
DEFAULT_BITS = 16          
BLOCK_REWARD = 50
COINBASE_SENDER = "COINBASE"
GENESIS_PREV = "0" * 64


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def address_from_pubkey(pub_hex: str) -> str:
    return sha256_hex(pub_hex)[:40]


def is_address(value: str) -> bool:
    return isinstance(value, str) and len(value) == 40 and all(c in "0123456789abcdef" for c in value)


# Transactions and wallets
@dataclass(frozen=True)
class Transaction:
    sender_pub: str       
    recipient: str        
    amount: int
    nonce: int            
    signature: str = ""  

    def payload(self) -> str:
        return json.dumps(
            {"sender_pub": self.sender_pub, "recipient": self.recipient,
             "amount": self.amount, "nonce": self.nonce},
            sort_keys=True, separators=(",", ":"),
        )

    @property
    def tx_id(self) -> str:
        return sha256_hex(self.payload())

    @property
    def is_coinbase(self) -> bool:
        return self.sender_pub == COINBASE_SENDER

    @property
    def sender_address(self) -> Optional[str]:
        return None if self.is_coinbase else address_from_pubkey(self.sender_pub)

    def signature_is_valid(self) -> bool:
        if self.is_coinbase:
            return False
        try:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(), bytes.fromhex(self.sender_pub))
            pub.verify(bytes.fromhex(self.signature), self.payload().encode(),
                       ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


class Wallet:
    def __init__(self, name: str = ""):
        self.name = name
        self._private_key = ec.generate_private_key(ec.SECP256K1())
        self.public_key = self._private_key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
        self.address = address_from_pubkey(self.public_key)

    def sign(self, recipient: str, amount: int, nonce: int) -> Transaction:
        unsigned = Transaction(self.public_key, recipient, amount, nonce)
        sig = self._private_key.sign(unsigned.payload().encode(), ec.ECDSA(hashes.SHA256()))
        return replace(unsigned, signature=sig.hex())


# Blocks and proof of work
def merkle_root(tx_ids: list[str]) -> str:
    if not tx_ids:
        return sha256_hex("")
    level = list(tx_ids)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256_hex(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


@dataclass
class Block:
    index: int
    prev_hash: str
    transactions: list
    timestamp: float
    bits: int
    nonce: int = 0
    hash: str = ""

    def merkle(self) -> str:
        return merkle_root([t.tx_id for t in self.transactions])

    def _prefix(self) -> str:
        return f"{self.index}|{self.prev_hash}|{self.merkle()}|{self.timestamp}|{self.bits}|"

    def compute_hash(self) -> str:
        return sha256_hex(self._prefix() + str(self.nonce))

    def meets_target(self) -> bool:
        return int(self.hash, 16) < (1 << (256 - self.bits))

    def work(self) -> int:
        """Expected number of hashes needed to produce this block."""
        return 1 << self.bits

    def mine(self) -> int:
        """Brute-force a nonce. Returns the number of hashes tried."""
        prefix = self._prefix().encode()
        target = 1 << (256 - self.bits)
        for nonce in count():
            digest = hashlib.sha256(prefix + str(nonce).encode()).digest()
            if int.from_bytes(digest, "big") < target:
                self.nonce, self.hash = nonce, digest.hex()
                return nonce + 1


def genesis_block(bits: int = DEFAULT_BITS) -> Block:
    g = Block(0, GENESIS_PREV, [], 0, bits)
    g.hash = g.compute_hash()           
    return g


# Ledger rules
class LedgerState:
    def __init__(self):
        self.balances: dict[str, int] = {}
        self.nonces: dict[str, int] = {}

    def copy(self) -> "LedgerState":
        s = LedgerState()
        s.balances, s.nonces = dict(self.balances), dict(self.nonces)
        return s

    def balance(self, addr: str) -> int:
        return self.balances.get(addr, 0)

    def next_nonce(self, addr: str) -> int:
        return self.nonces.get(addr, 0)

    def apply_coinbase(self, tx: Transaction) -> None:
        self.balances[tx.recipient] = self.balance(tx.recipient) + tx.amount

    def apply_transaction(self, tx: Transaction) -> tuple[bool, str]:
        """Validate AND apply. Order: shape -> signature -> nonce -> funds."""
        if tx.is_coinbase:
            return False, "coinbase transaction outside the first slot of a block"
        if not is_address(tx.recipient):
            return False, "malformed recipient address"
        if not isinstance(tx.amount, int) or tx.amount <= 0:
            return False, "amount must be a positive integer"
        if not tx.signature_is_valid():
            return False, "invalid signature (authentication failed)"
        sender = tx.sender_address
        expected = self.next_nonce(sender)
        if tx.nonce != expected:
            return False, f"bad nonce: expected {expected}, got {tx.nonce} (replay or conflicting spend)"
        bal = self.balance(sender)
        if bal < tx.amount:
            return False, f"insufficient funds: balance {bal} < amount {tx.amount}"
        self.balances[sender] = bal - tx.amount
        self.balances[tx.recipient] = self.balance(tx.recipient) + tx.amount
        self.nonces[sender] = expected + 1
        return True, "ok"


def _check_block(prev: Block, blk: Block, bits: int, state: LedgerState) -> tuple[bool, str]:
    if blk.index != prev.index + 1:
        return False, "bad block index"
    if blk.prev_hash != prev.hash:
        return False, "prev_hash does not link to the previous block"
    if blk.bits != bits:
        return False, "wrong difficulty"
    if blk.hash != blk.compute_hash():
        return False, "stored hash does not match block contents (block was altered)"
    if not blk.meets_target():
        return False, "insufficient proof of work"
    txs = blk.transactions
    if not txs or not txs[0].is_coinbase:
        return False, "first transaction must be the coinbase"
    cb = txs[0]
    if cb.amount != BLOCK_REWARD or cb.nonce != blk.index or not is_address(cb.recipient):
        return False, f"invalid coinbase (reward must be {BLOCK_REWARD})"
    state.apply_coinbase(cb)
    for t in txs[1:]:
        ok, why = state.apply_transaction(t)
        if not ok:
            return False, f"invalid transaction {t.tx_id[:10]}...: {why}"
    return True, "ok"


def validate_chain(blocks: list[Block], bits: int = DEFAULT_BITS
                   ) -> tuple[bool, str, Optional[LedgerState]]:
    """Fully re-validate a chain from genesis. Returns (ok, reason, final_state)."""
    if not blocks:
        return False, "empty chain", None
    g = genesis_block(bits)
    if blocks[0].hash != g.hash or blocks[0].compute_hash() != g.hash:
        return False, "genesis block mismatch", None
    state = LedgerState()
    for prev, blk in zip(blocks, blocks[1:]):
        ok, why = _check_block(prev, blk, bits, state)
        if not ok:
            return False, f"block {blk.index}: {why}", None
    return True, "valid", state


# Node mining and mempool management
class Node:
    def __init__(self, name: str, bits: int = DEFAULT_BITS, chain: Optional[list[Block]] = None):
        self.name, self.bits = name, bits
        self.chain: list[Block] = list(chain) if chain else [genesis_block(bits)]
        ok, why, self.state = validate_chain(self.chain, bits)
        assert ok, why
        self.mempool: list[Transaction] = []

    # chain queries
    @property
    def height(self) -> int:
        return len(self.chain) - 1

    def total_work(self) -> int:
        return sum(b.work() for b in self.chain)

    def balance(self, addr: str) -> int:
        return self.state.balance(addr)

    def confirmations(self, tx_id: str) -> int:
        for blk in self.chain:
            if any(t.tx_id == tx_id for t in blk.transactions):
                return self.height - blk.index + 1
        return 0

    def fork(self, name: str, height: int) -> "Node":
        return Node(name, self.bits, chain=self.chain[: height + 1])

    # mempool management
    def _pending_state(self) -> LedgerState:
        s = self.state.copy()
        for tx in self.mempool:
            s.apply_transaction(tx)
        return s

    def submit_transaction(self, tx: Transaction) -> tuple[bool, str]:
        ok, why = self._pending_state().apply_transaction(tx)
        if ok:
            self.mempool.append(tx)
        return ok, why

    # mining
    def mine_block(self, miner_address: str) -> tuple[Block, int]:
        state = self.state.copy()
        cb = Transaction(COINBASE_SENDER, miner_address, BLOCK_REWARD, self.height + 1)
        state.apply_coinbase(cb)
        selected = []
        for tx in self.mempool:
            if state.apply_transaction(tx)[0]:
                selected.append(tx)
        block = Block(self.height + 1, self.chain[-1].hash, [cb] + selected, time.time(), self.bits)
        attempts = block.mine()
        self.chain.append(block)
        self.state = state
        included = {t.tx_id for t in selected}
        self.mempool = [t for t in self.mempool if t.tx_id not in included]
        return block, attempts

    # fork choice
    def receive_chain(self, candidate: list[Block]) -> tuple[bool, str]:
        """Adopt `candidate` only if it is fully valid AND has more cumulative work."""
        ok, why, new_state = validate_chain(candidate, self.bits)
        if not ok:
            return False, f"rejected: {why}"
        if sum(b.work() for b in candidate) <= self.total_work():
            return False, "rejected: not more cumulative work than current chain"
        common = 0
        for a, b in zip(self.chain, candidate):
            if a.hash != b.hash:
                break
            common = a.index
        depth = self.height - common
        old_chain, old_pool = self.chain, self.mempool
        self.chain, self.state = list(candidate), new_state
        included = {t.tx_id for blk in candidate for t in blk.transactions}
        orphaned = [t for blk in old_chain[common + 1:] for t in blk.transactions[1:]]
        self.mempool = []
        for tx in orphaned + old_pool:           
            if tx.tx_id not in included:
                self.submit_transaction(tx)
        if depth == 0:
            return True, f"accepted: chain extended by {len(candidate) - 1 - common} block(s)"
        return True, f"accepted: reorganised chain, {depth} block(s) replaced"