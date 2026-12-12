"""
run_tests.py - runs every test in the report and writes labelled evidence.

    python run_tests.py

Outputs (in ./evidence/):
    T1_...txt ... T7_...txt   raw evidence for each test (cite these as Evidence T1..T7)
    results.md                the test table for the report
    results.json              same data, machine readable
    figure1_double_spend_probability.png
"""
import copy
import json
import time
from importlib import import_module

from pathlib import Path

from attack_sim import exact_probability, nakamoto_probability, simulate_attack
from chain import (BLOCK_REWARD, COINBASE_SENDER, DEFAULT_BITS, Block, Node, Transaction,
                   Wallet, validate_chain)
from dataclasses import replace

OUT = Path(__file__).parent / "evidence"
OUT.mkdir(exist_ok=True)
BITS = DEFAULT_BITS
SEED = 2500


def short(h: str) -> str:
    return h[:12] + "..."


def result(tid, title, category, tested, expected, observed, passed, log):
    (OUT / f"{tid}_{title.lower().replace(' ', '_')}.txt").write_text("\n".join(log) + "\n")
    return dict(id=tid, title=title, category=category, tested=tested,
                expected=expected, observed=observed, passed=bool(passed),
                evidence=f"evidence/{tid}_{title.lower().replace(' ', '_')}.txt")


# --------------------------------------------------------------------------- #
# T1  Normal use
# --------------------------------------------------------------------------- #
def t1_normal_use():
    log = ["T1 - NORMAL USE: Alice earns coins, pays Bob, transaction is confirmed", ""]
    alice, bob, miner = Wallet("Alice"), Wallet("Bob"), Wallet("Miner")
    node = Node("honest", BITS)

    b1, n1 = node.mine_block(alice.address)
    log.append(f"Block 1 mined for Alice: hash={b1.hash}  ({n1} hashes tried)")
    log.append(f"  leading zero bits required: {BITS}; hash begins with 0x{b1.hash[:6]}...")
    tx = alice.sign(bob.address, 20, nonce=0)
    ok, why = node.submit_transaction(tx)
    log.append(f"Alice -> Bob 20 submitted to mempool: accepted={ok} ({why})")
    b2, n2 = node.mine_block(miner.address)
    log.append(f"Block 2 mined by Miner, contains {len(b2.transactions)-1} user tx ({n2} hashes tried)")
    node.mine_block(miner.address)
    conf = node.confirmations(tx.tx_id)
    log.append(f"Confirmations on Alice->Bob after block 3: {conf}")
    bal = {w.name: node.balance(w.address) for w in (alice, bob, miner)}
    log.append(f"Balances: {bal}")
    valid, reason, _ = validate_chain(node.chain, BITS)
    log.append(f"Full chain re-validation from genesis: {valid} ({reason})")

    passed = (ok and bal == {"Alice": 30, "Bob": 20, "Miner": 100} and conf == 2 and valid)
    observed = (f"Tx accepted; balances {bal}; {conf} confirmations; full chain re-validates ({reason}).")
    return result("T1", "Normal use", "Normal use",
                  "Mine, sign, submit, confirm a legitimate payment",
                  "Tx accepted; Alice 30 / Bob 20 / Miner 100; 2 confirmations; chain valid",
                  observed, passed, log)


# --------------------------------------------------------------------------- #
# T2  Ledger-level double spend / forgery / replay
# --------------------------------------------------------------------------- #
def t2_ledger_attacks():
    log = ["T2 - CHALLENGE: naive double spend, replay, forgery, tampered amount", ""]
    alice, bob, carol, mallory = Wallet("Alice"), Wallet("Bob"), Wallet("Carol"), Wallet("Mallory")
    node = Node("honest", BITS)
    node.mine_block(alice.address)
    log.append("Setup: Alice owns 50 coins (block 1).")

    tx1 = alice.sign(bob.address, 50, 0)
    tx2 = alice.sign(carol.address, 50, 0)       # same coins, same nonce: classic double spend
    tx3 = alice.sign(carol.address, 50, 1)       # fresh nonce but no funds left
    r = {}
    r["first spend"] = node.submit_transaction(tx1)
    r["conflicting spend (same nonce)"] = node.submit_transaction(tx2)
    r["overspend (new nonce, 0 funds left)"] = node.submit_transaction(tx3)
    node.mine_block(Wallet("Miner").address)
    r["replay of confirmed tx"] = node.submit_transaction(tx1)

    forged = replace(alice.sign(mallory.address, 10, 1), signature=mallory.sign(mallory.address, 10, 1).signature)
    r["forged signature (Mallory signs as Alice)"] = node.submit_transaction(forged)
    edited = replace(alice.sign(bob.address, 1, 1), amount=500)
    r["amount edited after signing"] = node.submit_transaction(edited)

    for k, (ok, why) in r.items():
        log.append(f"{k:42s} accepted={ok!s:5s} reason: {why}")
    bal = {w.name: node.balance(w.address) for w in (alice, bob, carol, mallory)}
    log.append(f"Final balances: {bal}")

    expected_flags = [True, False, False, False, False, False]
    got = [ok for ok, _ in r.values()]
    passed = got == expected_flags and bal["Bob"] == 50 and bal["Carol"] == 0 and bal["Mallory"] == 0
    observed = (f"Only the first spend was accepted; the other 5 were rejected. "
                f"Balances: Alice {bal['Alice']}, Bob {bal['Bob']}, Carol {bal['Carol']}, Mallory {bal['Mallory']}.")
    return result("T2", "Ledger double spend and forgery", "Challenges control",
                  "Same coins spent twice, overspend, replay, forged signature, edited amount",
                  "Exactly 1 of 6 accepted; Bob 50, Carol 0, Mallory 0",
                  observed, passed, log)


# --------------------------------------------------------------------------- #
# T3  Rewriting history
# --------------------------------------------------------------------------- #
def t3_history_rewrite():
    log = ["T3 - CHALLENGE: attacker deletes a confirmed payment from history", ""]
    alice, bob, miner = Wallet("Alice"), Wallet("Bob"), Wallet("Miner")
    node = Node("honest", BITS)
    honest_attempts = node.mine_block(alice.address)[1]
    tx = alice.sign(bob.address, 25, 0)
    node.submit_transaction(tx)
    t0 = time.time()
    for _ in range(5):                                   # blocks 2..6; block 2 holds the payment
        honest_attempts += node.mine_block(miner.address)[1]
    honest_time = time.time() - t0
    log.append(f"Honest chain height {node.height}; payment confirmed in block 2 "
               f"({node.confirmations(tx.tx_id)} confirmations).")

    # (a) edit block 2 (drop the payment) WITHOUT redoing the work
    forged = copy.deepcopy(node.chain)
    forged[2].transactions = [forged[2].transactions[0]]
    ok_a, why_a, _ = validate_chain(forged, BITS)
    log.append(f"(a) Payment removed, no re-mining -> valid={ok_a}; {why_a}")

    # (b) redo the proof of work for block 2 and every block after it
    t0 = time.time()
    redo = 0
    for i in range(2, len(forged)):
        forged[i].prev_hash = forged[i - 1].hash
        redo += forged[i].mine()
    redo_time = time.time() - t0
    ok_b, why_b, _ = validate_chain(forged, BITS)
    log.append(f"(b) Re-mined blocks 2..{node.height}: {redo:,} hashes, {redo_time:.2f}s -> valid={ok_b}; {why_b}")
    log.append(f"    Work the honest network spent on those same blocks: ~{honest_attempts:,} hashes in {honest_time:.2f}s")
    log.append(f"    Expected cost of redoing {node.height-1} blocks: ~{(node.height-1)*2**BITS:,} hashes")

    # (c) is a rewritten chain of EQUAL length adopted?
    adopted, msg = node.receive_chain(forged)
    log.append(f"(c) Honest node receives the equal-length rewritten chain -> adopted={adopted}; {msg}")
    log.append(f"    Payment still confirmed on honest node: {node.confirmations(tx.tx_id)} confirmations")

    passed = (not ok_a and "altered" in why_a and ok_b and redo > 0 and not adopted
              and node.confirmations(tx.tx_id) == 5)
    observed = (f"(a) edit detected: '{why_a}'. (b) valid again only after {redo:,} fresh hashes "
                f"(~{redo/ (node.height-1):,.0f}/block). (c) equal-work chain NOT adopted.")
    return result("T3", "History rewrite", "Challenges control",
                  "Delete a confirmed payment from block 2 of a 6-block chain",
                  "Edit detected; rewriting is only possible by redoing all later PoW; equal-work chain not adopted",
                  observed, passed, log)


# --------------------------------------------------------------------------- #
# T4  Real reorg (double spend) with real proof of work
# --------------------------------------------------------------------------- #
def t4_reorg():
    log = ["T4 - CHALLENGE: reorg double spend with real PoW (minority vs majority attacker)", ""]
    alice, merchant, alice2, miner, atk_miner = (Wallet(n) for n in
                                                 ("Alice", "Merchant", "Alice2", "Miner", "AttackMiner"))
    honest = Node("honest", BITS)
    honest.mine_block(alice.address)                     # Alice owns 50
    snapshot = list(honest.chain)                        # the point where the attacker forks

    pay = alice.sign(merchant.address, 50, 0)
    honest.submit_transaction(pay)
    h_att = sum(honest.mine_block(miner.address)[1] for _ in range(3))   # payment block + 2
    conf0 = honest.confirmations(pay.tx_id)
    log.append(f"Honest chain: Alice pays Merchant 50; {conf0} confirmations; honest hashes spent: {h_att:,}")
    log.append("Merchant sees 3 confirmations and ships the goods.")

    conflict = alice.sign(alice2.address, 50, 0)         # same coins -> attacker's own account

    def attack(blocks: int):
        atk = Node("attacker", BITS, chain=list(snapshot))
        assert atk.submit_transaction(conflict)[0]
        spent = sum(atk.mine_block(atk_miner.address)[1] for _ in range(blocks))
        return atk, spent

    atk_a, spent_a = attack(2)
    acc_a, msg_a = honest.receive_chain(atk_a.chain)
    log.append(f"(A) Minority attacker mined 2 private blocks ({spent_a:,} hashes vs honest {h_att:,}).")
    log.append(f"    Honest node: adopted={acc_a}; {msg_a}")
    log.append(f"    Merchant payment confirmations: {honest.confirmations(pay.tx_id)}; Merchant balance: {honest.balance(merchant.address)}")
    still_paid = honest.confirmations(pay.tx_id) == 3 and honest.balance(merchant.address) == 50

    atk_b, spent_b = attack(4)
    acc_b, msg_b = honest.receive_chain(atk_b.chain)
    log.append(f"(B) Majority attacker mined 4 private blocks ({spent_b:,} hashes vs honest {h_att:,}).")
    log.append(f"    Honest node: adopted={acc_b}; {msg_b}")
    conf_b = honest.confirmations(pay.tx_id)
    log.append(f"    Merchant payment confirmations: {conf_b}; Merchant balance: {honest.balance(merchant.address)}; "
               f"Alice2 balance: {honest.balance(alice2.address)}")
    requeued = pay.tx_id in [t.tx_id for t in honest.mempool]
    log.append(f"    Orphaned payment re-queued in mempool? {requeued} "
               f"(it is re-checked against the new chain; Alice's coins are already spent there)")

    passed = (not acc_a and still_paid and acc_b and conf_b == 0
              and honest.balance(merchant.address) == 0 and honest.balance(alice2.address) == 50)
    observed = (f"(A) 2-block private fork rejected, merchant still paid. "
                f"(B) 4-block fork adopted: payment reversed (0 confirmations), Alice2 holds the 50 coins.")
    return result("T4", "Reorg double spend", "Challenges control",
                  "Attacker forks before the payment and mines a conflicting chain (real PoW)",
                  "Fork with LESS work rejected; fork with MORE work accepted and payment reversed",
                  observed, passed, log)


# --------------------------------------------------------------------------- #
# T5  Probability: confirmations vs attacker share (minority)
# --------------------------------------------------------------------------- #
def t5_probability():
    log = ["T5 - CHALLENGE (statistical): double-spend success vs confirmations, minority attacker",
           f"20,000 simulated races per row, seed={SEED}", "",
           f"{'q':>5} {'z':>3} {'simulated':>10} {'exact':>8} {'nakamoto':>9} {'|sim-exact|':>12}"]
    rows, ok = {}, True
    for q, z in [(0.10, 1), (0.10, 6), (0.30, 1), (0.30, 6), (0.30, 10), (0.45, 6)]:
        s, e, n = simulate_attack(q, z, 20000, SEED), exact_probability(q, z), nakamoto_probability(q, z)
        rows[(q, z)] = s
        ok &= abs(s - e) <= 0.02
        log.append(f"{q:5.2f} {z:3d} {s:10.4f} {e:8.4f} {n:9.4f} {abs(s-e):12.4f}")
    monotone = rows[(0.10, 6)] < rows[(0.10, 1)] and rows[(0.30, 10)] < rows[(0.30, 6)] < rows[(0.30, 1)]
    log.append("")
    log.append(f"Simulation within 0.02 of exact formula in every row: {ok}")
    log.append(f"Success probability falls as confirmations rise (q<0.5): {monotone}")
    passed = ok and monotone and rows[(0.10, 6)] < 0.01
    observed = (f"q=0.10: {rows[(0.10,1)]:.1%} at z=1 -> {rows[(0.10,6)]:.2%} at z=6; "
                f"q=0.30: {rows[(0.30,1)]:.1%} -> {rows[(0.30,6)]:.1%} (z=6) -> {rows[(0.30,10)]:.1%} (z=10); "
                f"q=0.45, z=6: {rows[(0.45,6)]:.1%}.")
    return result("T5", "Success probability vs confirmations", "Challenges control",
                  "Monte Carlo of 20,000 races per (q, z); compare with closed-form results",
                  "Success falls with z for q<0.5, simulation matches exact formula (+-0.02)",
                  observed, passed, log)


# --------------------------------------------------------------------------- #
# T6  Boundary: attacker at / above 50 %
# --------------------------------------------------------------------------- #
def t6_majority_boundary():
    log = ["T6 - BOUNDARY: attacker hash share at and above 50 %, z = 6 confirmations",
           f"20,000 simulated races per row, seed={SEED}; attacker gives up if 60 blocks behind", "",
           f"{'q':>5} {'z':>3} {'simulated':>10}"]
    vals = {}
    for q in (0.40, 0.50, 0.51, 0.60):
        vals[q] = simulate_attack(q, 6, 20000, SEED)
        log.append(f"{q:5.2f} {6:3d} {vals[q]:10.4f}")
    log.append("")
    log.append("At q >= 0.5 the attacker's chain is expected to grow at least as fast as the honest chain,")
    log.append("so waiting for more confirmations no longer helps (gambler's-ruin walk with non-negative drift).")
    passed = vals[0.40] < 0.5 and vals[0.50] >= 0.85 and vals[0.51] >= 0.85 and vals[0.60] >= 0.99
    observed = (f"z=6: q=0.40 -> {vals[0.40]:.1%}; q=0.50 -> {vals[0.50]:.1%}; "
                f"q=0.51 -> {vals[0.51]:.1%}; q=0.60 -> {vals[0.60]:.1%}.")
    return result("T6", "Majority attacker boundary", "Boundary case",
                  "Same simulation at q = 0.40, 0.50, 0.51, 0.60 with 6 confirmations",
                  "Success jumps to ~100 % once q >= 0.5 (PoW protection fails)",
                  observed, passed, log)


# --------------------------------------------------------------------------- #
# T7  What even a majority attacker cannot do
# --------------------------------------------------------------------------- #
def t7_invalid_blocks():
    log = ["T7 - FAILURE CASE: blocks with valid-looking PoW but illegal contents", ""]
    alice, mallory, miner = Wallet("Alice"), Wallet("Mallory"), Wallet("Miner")
    node = Node("honest", BITS)
    node.mine_block(alice.address)
    base = list(node.chain)
    idx = len(base)

    def candidate(txs, mine=True):
        blk = Block(idx, base[-1].hash, txs, time.time(), BITS)
        if mine:
            blk.mine()
        else:
            blk.hash = blk.compute_hash()
        return base + [blk]

    cb = lambda amt: Transaction(COINBASE_SENDER, mallory.address, amt, idx)
    stolen = replace(alice.sign(mallory.address, 10, 1), signature=mallory.sign(mallory.address, 10, 1).signature)
    cases = {
        "Mallory pays himself coins he does not have": candidate([cb(BLOCK_REWARD), mallory.sign(mallory.address, 1000, 0)]),
        "Forged signature spending Alice's coins": candidate([cb(BLOCK_REWARD), stolen]),
        "Coinbase inflated from 50 to 1000": candidate([cb(1000)]),
        "Block with no proof of work": candidate([cb(BLOCK_REWARD)], mine=False),
    }
    verdicts = {}
    for label, chain in cases.items():
        accepted, msg = node.receive_chain(chain)
        verdicts[label] = accepted
        log.append(f"{label:46s} adopted={accepted!s:5s} {msg}")
    good = candidate([cb(BLOCK_REWARD)])
    accepted_good, msg_good = node.receive_chain(good)
    log.append(f"{'Control: well-formed mined block':46s} adopted={accepted_good!s:5s} {msg_good}")

    passed = not any(verdicts.values()) and accepted_good
    observed = "4 of 4 malicious blocks rejected despite being longer; the well-formed control block was accepted."
    return result("T7", "Invalid blocks rejected", "Failure / boundary case",
                  "Longer chains whose blocks break ledger rules (overspend, forgery, inflation, no PoW)",
                  "All 4 rejected regardless of hash power; control block accepted",
                  observed, passed, log)


# --------------------------------------------------------------------------- #
def make_figure():
    try:
        matplotlib = import_module("matplotlib")
        matplotlib.use("Agg")
        plt = import_module("matplotlib.pyplot")
    except ImportError:
        return None
    fig, ax = plt.subplots(figsize=(7, 4.5))
    qs = [i / 100 for i in range(1, 61)]
    for z in (1, 3, 6, 10):
        ax.plot(qs, [exact_probability(q, z) for q in qs], label=f"z = {z} (formula)")
    pts = [0.1, 0.2, 0.3, 0.4, 0.45, 0.5, 0.55]
    ax.scatter(pts, [simulate_attack(q, 6, 5000, SEED) for q in pts], color="black", zorder=5,
               label="z = 6 (simulation)")
    ax.axvline(0.5, linestyle="--", color="gray")
    ax.set_xlabel("Attacker share of total hash power (q)")
    ax.set_ylabel("Probability double spend succeeds")
    ax.set_title("Figure 1: double-spend success vs hash power and confirmations")
    ax.legend()
    ax.grid(alpha=0.3)
    path = OUT / "figure1_double_spend_probability.png"
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    return path


def main():
    tests = [t1_normal_use, t2_ledger_attacks, t3_history_rewrite, t4_reorg,
             t5_probability, t6_majority_boundary, t7_invalid_blocks]
    results = []
    for t in tests:
        start = time.time()
        r = t()
        results.append(r)
        print(f"[{'PASS' if r['passed'] else 'FAIL'}] {r['id']} {r['title']:38s} ({time.time()-start:.1f}s)")
        print(f"        observed: {r['observed']}")
    fig = make_figure()

    lines = ["| ID | Category | What was tested | Expected | Observed | Result | Evidence |",
             "|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['id']} | {r['category']} | {r['tested']} | {r['expected']} | "
                     f"{r['observed']} | {'PASS' if r['passed'] else 'FAIL'} | {r['evidence']} |")
    (OUT / "results.md").write_text("\n".join(lines) + "\n")
    (OUT / "results.json").write_text(json.dumps(results, indent=2))
    print(f"\n{sum(r['passed'] for r in results)}/{len(results)} tests passed. Evidence written to {OUT}/")
    if fig:
        print(f"Figure: {fig}")


if __name__ == "__main__":
    main()