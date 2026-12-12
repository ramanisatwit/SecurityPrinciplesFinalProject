"""
attack_sim.py - how likely is a double spend by an attacker with hash-power share q?

Model (Nakamoto 2008, section 11; Rosenfeld 2014)
-------------------------------------------------
* The attacker pays a merchant, then secretly mines a competing chain that leaves
  that payment out (and pays the attacker instead).
* Every new block is found by the attacker with probability q, otherwise by the
  honest network (p = 1 - q). Block finding is memoryless, so one random draw per
  block is an accurate model of a race between two sets of miners.
* The merchant waits for z confirmations. Once the honest chain has z blocks, the
  attacker wins if his private chain has caught up; if he is still behind he keeps
  racing until he catches up or falls `give_up` blocks behind.

Why simulate instead of mining for real? Real mining (see chain.py) is used for
the end-to-end tests; probabilities need tens of thousands of races, which would
take hours with real hashing but milliseconds with this model.
"""
import math
import random


def nakamoto_probability(q: float, z: int) -> float:
    """Nakamoto's Poisson approximation of the attacker's success probability."""
    p = 1.0 - q
    if q >= p:
        return 1.0
    lam = z * q / p
    total = 0.0
    for k in range(z + 1):
        poisson = math.exp(-lam) * lam ** k / math.factorial(k)
        total += poisson * (1.0 - (q / p) ** (z - k))
    return 1.0 - total


def exact_probability(q: float, z: int) -> float:
    """Rosenfeld's exact result (negative-binomial instead of Poisson)."""
    p = 1.0 - q
    if z == 0 or q >= p:
        return 1.0
    total = 0.0
    for m in range(z + 1):
        total += math.comb(m + z - 1, m) * (p ** z * q ** m - p ** m * q ** z)
    return 1.0 - total


def simulate_attack(q: float, z: int, trials: int = 20000, seed: int = 1,
                    give_up: int = 60, max_steps: int = 200000) -> float:
    """Monte Carlo estimate of P(attacker's private chain catches the honest chain)."""
    rng = random.Random(seed)
    wins = 0
    for _ in range(trials):
        honest = attacker = 0
        while honest < z:                    # phase 1: honest chain reaches z blocks
            if rng.random() < q:
                attacker += 1
            else:
                honest += 1
        deficit = honest - attacker          # phase 2: catch-up race
        steps = 0
        while 0 < deficit < give_up and steps < max_steps:
            deficit += -1 if rng.random() < q else 1
            steps += 1
        if deficit <= 0:
            wins += 1
    return wins / trials


if __name__ == "__main__":
    print(f"{'q':>5} {'z':>3} {'simulated':>10} {'exact':>8} {'nakamoto':>9}")
    for q in (0.1, 0.3, 0.45):
        for z in (1, 3, 6, 10):
            print(f"{q:5.2f} {z:3d} {simulate_attack(q, z):10.4f} "
                  f"{exact_probability(q, z):8.4f} {nakamoto_probability(q, z):9.4f}")