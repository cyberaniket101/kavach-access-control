"""Synthetic enterprise behaviour simulator for the NETRA evaluation (v2).

Design goals (fixed before any detector was run on the data):
  * every window belongs to an identity with its own habits (shift, devices,
    networks, activity rate, sensitivity profile, role);
  * benign data contains atypical-but-legitimate episodes (travel, on-call,
    device replacement, quarter-end bursts, onboarding days, password trouble);
  * attack windows are sampled from distributions that overlap benign behaviour;
    no feature is set to a constant and no label-derived feature exists;
  * splits are chronological per identity: train -> validation -> test.

Each sample is one access-request window described by 17 features
(the deployed 18-feature schema minus `risk_ewma`, which is a function of past
risk scores and is excluded to avoid feeding detector output back as input).
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

FEATURES = [
    "hour_z", "day_novelty", "minutes_since_last", "device_novelty", "asn_novelty",
    "failed_auth_24h", "session_age", "stepup_failures_30d", "resources_1h",
    "distinct_sensitivity_1h", "cross_sbu_flag", "denied_ratio_7d",
    "transfers_24h", "sens_delta", "first_time_asset", "grants_24h",
    "role_change_novelty",
]
F = {n: i for i, n in enumerate(FEATURES)}
SCENARIOS = ["A_offhours_exfil", "B_cred_stuffing", "C_low_slow_insider",
             "D_transfer_burst", "E_priv_escalation"]
ROLES = ["engineer", "analyst", "admin", "contractor"]


@dataclass
class Population:
    n: int
    role: np.ndarray          # index into ROLES
    shift_mu: np.ndarray      # personal mean working hour (0..24)
    shift_sd: np.ndarray      # personal spread (hours)
    rate: np.ndarray          # personal mean resources per hour
    p_new_device: np.ndarray  # chance a benign window comes from a rarely used device
    p_cross: np.ndarray       # personal cross-SBU propensity
    p_fail: np.ndarray        # personal failed-auth propensity
    xfer: np.ndarray          # personal transfers / 24h
    grants: np.ndarray        # personal grants / 24h (admins only)
    multi_sens: np.ndarray    # chance of touching 2 sensitivity tiers in an hour
    weekend: np.ndarray       # chance of working on an unusual weekday


def make_population(rng: np.random.Generator, n: int) -> Population:
    role = rng.choice(4, size=n, p=[0.60, 0.20, 0.10, 0.10])
    shift = rng.choice(3, size=n, p=[0.75, 0.15, 0.10])          # day / evening / night
    shift_mu = np.where(shift == 0, rng.normal(11.0, 1.2, n),
               np.where(shift == 1, rng.normal(17.5, 1.2, n), rng.normal(1.0, 1.2, n))) % 24
    shift_sd = rng.uniform(1.0, 2.6, n)
    rate = np.exp(rng.normal(np.log(2.5), 0.45, n))
    rate = np.where(role == 2, rate * 1.3, rate)
    return Population(
        n=n, role=role, shift_mu=shift_mu, shift_sd=shift_sd, rate=rate,
        p_new_device=rng.beta(1.2, 18, n),
        p_cross=rng.beta(1.0, 14, n),
        p_fail=rng.beta(1.5, 14, n),
        xfer=np.where(role == 1, rng.gamma(2.0, 0.5, n), rng.gamma(1.2, 0.25, n)),
        grants=np.where(role == 2, rng.gamma(2.0, 0.4, n), 0.0),
        multi_sens=rng.beta(2, 10, n),
        weekend=rng.beta(1.2, 12, n),
    )


def _circ_diff(h, mu):
    d = (h - mu + 12.0) % 24.0 - 12.0
    return d


def benign_raw(rng, pop: Population, uid: np.ndarray, p_atypical: float = 0.04):
    """Raw (not yet identity-normalised) benign windows for identities `uid`."""
    m = len(uid)
    X = np.zeros((m, len(FEATURES)))
    hour = (pop.shift_mu[uid] + rng.normal(0, 1, m) * pop.shift_sd[uid]) % 24
    X[:, F["day_novelty"]] = np.where(rng.random(m) < pop.weekend[uid], rng.uniform(0.4, 1.0, m),
                                      rng.beta(1, 12, m))
    X[:, F["minutes_since_last"]] = np.clip(rng.exponential(40.0, m), 0.2, 600.0)
    newdev = rng.random(m) < pop.p_new_device[uid]
    X[:, F["device_novelty"]] = np.where(newdev, rng.uniform(0.5, 1.0, m), rng.beta(1, 14, m))
    newasn = rng.random(m) < pop.p_new_device[uid] * 0.8
    X[:, F["asn_novelty"]] = np.where(newasn, rng.uniform(0.4, 1.0, m), rng.beta(1, 16, m))
    X[:, F["failed_auth_24h"]] = rng.binomial(4, pop.p_fail[uid])
    X[:, F["session_age"]] = np.clip(rng.gamma(2.0, 70.0, m), 0.5, 600.0)
    X[:, F["stepup_failures_30d"]] = rng.poisson(0.15, m)
    X[:, F["resources_1h"]] = 1 + rng.poisson(pop.rate[uid])
    X[:, F["distinct_sensitivity_1h"]] = 1 + (rng.random(m) < pop.multi_sens[uid]) \
        + (rng.random(m) < pop.multi_sens[uid] * 0.15)
    X[:, F["cross_sbu_flag"]] = rng.random(m) < pop.p_cross[uid]
    X[:, F["denied_ratio_7d"]] = rng.beta(0.6, 14, m)
    X[:, F["transfers_24h"]] = rng.poisson(pop.xfer[uid])
    X[:, F["sens_delta"]] = rng.choice([0, 1, 2], size=m, p=[0.86, 0.12, 0.02])
    X[:, F["first_time_asset"]] = rng.random(m) < 0.14
    X[:, F["grants_24h"]] = rng.poisson(pop.grants[uid])
    X[:, F["role_change_novelty"]] = np.where(pop.role[uid] == 2, rng.beta(1, 9, m), 0.0)

    # atypical-but-legitimate episodes (hard negatives)
    kind = np.where(rng.random(m) < p_atypical, rng.integers(0, 6, m), -1)
    k = kind == 0   # travel: odd hours, new network and often a new device
    hour[k] = rng.uniform(0, 24, k.sum())
    X[k, F["asn_novelty"]] = rng.uniform(0.7, 1.0, k.sum())
    X[k, F["device_novelty"]] = np.where(rng.random(k.sum()) < 0.5, rng.uniform(0.7, 1.0, k.sum()),
                                         X[k, F["device_novelty"]])
    k = kind == 1   # on-call incident: odd hours, heavy access, cross-SBU
    hour[k] = rng.uniform(0, 24, k.sum())
    X[k, F["resources_1h"]] = 1 + rng.poisson(pop.rate[uid[k]] * rng.uniform(2.0, 4.5, k.sum()))
    X[k, F["cross_sbu_flag"]] = rng.random(k.sum()) < 0.7
    X[k, F["distinct_sensitivity_1h"]] = rng.integers(2, 4, k.sum())
    X[k, F["first_time_asset"]] = rng.random(k.sum()) < 0.7
    k = kind == 2   # device replacement: brand-new device, short session
    X[k, F["device_novelty"]] = 1.0
    X[k, F["session_age"]] = rng.uniform(0.5, 15, k.sum())
    k = kind == 3   # quarter-end / hand-over: transfer burst, higher sensitivity
    X[k, F["transfers_24h"]] = 2 + rng.poisson(3.0, k.sum())
    X[k, F["sens_delta"]] = rng.choice([0, 1, 2], size=k.sum(), p=[0.4, 0.45, 0.15])
    k = (kind == 4) & (pop.role[uid] == 2)   # onboarding day (admins): grant burst
    X[k, F["grants_24h"]] = 3 + rng.poisson(3.0, k.sum())
    X[k, F["role_change_novelty"]] = rng.uniform(0.3, 0.9, k.sum())
    k = kind == 5   # password trouble: several failed logins, step-up failures
    X[k, F["failed_auth_24h"]] = 2 + rng.poisson(1.5, k.sum())
    X[k, F["stepup_failures_30d"]] = 1 + rng.poisson(0.7, k.sum())
    X[k, F["minutes_since_last"]] = rng.exponential(4.0, k.sum()) + 0.2
    return X, hour


def attack_raw(rng, pop: Population, uid: np.ndarray, scen: np.ndarray):
    """Attack windows on identities `uid`; `scen` indexes SCENARIOS."""
    m = len(uid)
    X, hour = benign_raw(rng, pop, uid, p_atypical=0.0)   # start from the victim's normal behaviour
    own_hours = rng.random(m)

    s = scen == 0   # A: off-hours exfiltration through a taken-over or insider account
    n = s.sum()
    hour[s] = np.where(own_hours[s] < 0.2, hour[s], rng.uniform(0, 24, n))
    nd = rng.random(n) < 0.65
    X[s, F["device_novelty"]] = np.where(nd, rng.uniform(0.6, 1.0, n), X[s, F["device_novelty"]])
    X[s, F["asn_novelty"]] = np.where(rng.random(n) < 0.6, rng.uniform(0.5, 1.0, n), X[s, F["asn_novelty"]])
    X[s, F["resources_1h"]] = 1 + rng.poisson(pop.rate[uid[s]] * np.exp(rng.normal(np.log(3.0), 0.4, n)))
    X[s, F["sens_delta"]] = rng.choice([0, 1, 2], size=n, p=[0.25, 0.45, 0.30])
    X[s, F["cross_sbu_flag"]] = rng.random(n) < 0.5
    X[s, F["transfers_24h"]] = rng.poisson(pop.xfer[uid[s]] + 2.5)
    X[s, F["first_time_asset"]] = rng.random(n) < 0.75
    X[s, F["distinct_sensitivity_1h"]] = rng.integers(1, 4, n)

    s = scen == 1   # B: credential stuffing followed by first access
    n = s.sum()
    hour[s] = rng.uniform(0, 24, n)
    X[s, F["failed_auth_24h"]] = 2 + rng.poisson(3.5, n)
    X[s, F["minutes_since_last"]] = rng.exponential(1.5, n) + 0.05
    X[s, F["device_novelty"]] = np.where(rng.random(n) < 0.85, rng.uniform(0.7, 1.0, n), X[s, F["device_novelty"]])
    X[s, F["asn_novelty"]] = np.where(rng.random(n) < 0.85, rng.uniform(0.6, 1.0, n), X[s, F["asn_novelty"]])
    X[s, F["session_age"]] = rng.uniform(0.2, 20, n)
    X[s, F["denied_ratio_7d"]] = rng.beta(2.0, 4.0, n)
    X[s, F["stepup_failures_30d"]] = rng.poisson(1.2, n)

    s = scen == 2   # C: low-and-slow insider -- own device, own hours, modest uplift
    n = s.sum()
    hour[s] = (hour[s] + rng.normal(1.0, 1.0, n) * pop.shift_sd[uid[s]]) % 24
    X[s, F["resources_1h"]] = 1 + rng.poisson(pop.rate[uid[s]] * rng.uniform(1.4, 2.6, n))
    X[s, F["sens_delta"]] = rng.choice([0, 1, 2], size=n, p=[0.35, 0.50, 0.15])
    X[s, F["cross_sbu_flag"]] = rng.random(n) < 0.5
    X[s, F["first_time_asset"]] = rng.random(n) < 0.8
    X[s, F["denied_ratio_7d"]] = rng.beta(1.5, 8.0, n)
    X[s, F["distinct_sensitivity_1h"]] = rng.integers(1, 4, n)

    s = scen == 3   # D: asset transfer burst
    n = s.sum()
    hour[s] = np.where(own_hours[s] < 0.5, hour[s], rng.uniform(0, 24, n))
    X[s, F["transfers_24h"]] = 3 + rng.poisson(3.5, n)
    X[s, F["sens_delta"]] = rng.choice([0, 1, 2], size=n, p=[0.2, 0.45, 0.35])
    X[s, F["distinct_sensitivity_1h"]] = rng.integers(2, 4, n)
    X[s, F["first_time_asset"]] = rng.random(n) < 0.7
    X[s, F["device_novelty"]] = np.where(rng.random(n) < 0.45, rng.uniform(0.6, 1.0, n), X[s, F["device_novelty"]])

    s = scen == 4   # E: privilege-escalation burst from an administrative account
    n = s.sum()
    hour[s] = np.where(own_hours[s] < 0.5, hour[s], rng.uniform(0, 24, n))
    X[s, F["grants_24h"]] = 2 + rng.poisson(3.5, n)
    X[s, F["role_change_novelty"]] = rng.uniform(0.4, 1.0, n)
    X[s, F["device_novelty"]] = np.where(rng.random(n) < 0.4, rng.uniform(0.6, 1.0, n), X[s, F["device_novelty"]])
    X[s, F["cross_sbu_flag"]] = rng.random(n) < 0.4
    return X, hour


@dataclass
class Dataset:
    Xtr: np.ndarray; utr: np.ndarray
    Xva: np.ndarray; uva: np.ndarray; yva: np.ndarray; sva: np.ndarray
    Xte: np.ndarray; ute: np.ndarray; yte: np.ndarray; ste: np.ndarray
    pop: Population


def _finish(X, hour, uid, mu_hat, sd_hat):
    X = X.copy()
    X[:, F["hour_z"]] = _circ_diff(hour, mu_hat[uid]) / sd_hat[uid]
    return X


def make_dataset(seed: int, n_users: int = 400, n_train: int = 60, n_val: int = 20,
                 n_test: int = 25, prevalence: float = 0.02,
                 train_contamination: float = 0.0) -> Dataset:
    rng = np.random.default_rng(seed)
    pop = make_population(rng, n_users)
    admins = np.flatnonzero(pop.role == 2)

    def attacks(n):
        scen = rng.integers(0, len(SCENARIOS), n)
        uid = rng.integers(0, n_users, n)
        e = scen == 4                                  # escalation needs an admin account
        uid[e] = rng.choice(admins, e.sum())
        X, hour = attack_raw(rng, pop, uid, scen)
        return X, hour, uid, scen

    # training period (identity history)
    utr = np.repeat(np.arange(n_users), n_train)
    Xtr, htr = benign_raw(rng, pop, utr)
    if train_contamination > 0:
        Xa, ha, ua, _ = attacks(int(round(len(utr) * train_contamination)))
        Xtr, htr, utr = np.vstack([Xtr, Xa]), np.concatenate([htr, ha]), np.concatenate([utr, ua])
    # per-identity hour baseline estimated from the identity's own history (circular mean / sd)
    ang = htr / 24.0 * 2 * np.pi
    c = np.bincount(utr, np.cos(ang), n_users) / np.bincount(utr, minlength=n_users)
    s_ = np.bincount(utr, np.sin(ang), n_users) / np.bincount(utr, minlength=n_users)
    mu_hat = (np.arctan2(s_, c) / (2 * np.pi) * 24.0) % 24
    d = _circ_diff(htr, mu_hat[utr])
    sd_hat = np.sqrt(np.bincount(utr, d * d, n_users) / np.bincount(utr, minlength=n_users))
    sd_hat = np.clip(sd_hat, 0.5, None)
    Xtr = _finish(Xtr, htr, utr, mu_hat, sd_hat)

    def split(n_per_user):
        ub = np.repeat(np.arange(n_users), n_per_user)
        Xb, hb = benign_raw(rng, pop, ub)
        na = int(round(len(ub) * prevalence / (1 - prevalence)))
        Xa, ha, ua, sa = attacks(na)
        X = np.vstack([_finish(Xb, hb, ub, mu_hat, sd_hat), _finish(Xa, ha, ua, mu_hat, sd_hat)])
        u = np.concatenate([ub, ua])
        y = np.concatenate([np.zeros(len(ub), int), np.ones(na, int)])
        s = np.concatenate([np.full(len(ub), -1), sa])
        return X, u, y, s

    Xva, uva, yva, sva = split(n_val)
    Xte, ute, yte, ste = split(n_test)
    return Dataset(Xtr, utr, Xva, uva, yva, sva, Xte, ute, yte, ste, pop)
