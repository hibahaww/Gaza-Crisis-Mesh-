# =========================================
# File: outage_mesh_sim.py
# =========================================
"""
Mesh Outage Simulation (NetworkX + Dijkstra + RL Q-Learning + Quantum QUBO)

Enhancements in this version:
- Report button auto-saves "report.txt" into the same folder as the EXE (or script folder when not frozen)
- Still shows a report window + optional save/copy
- Designed to work nicely with PyInstaller --windowed

Install:
  pip install networkx matplotlib
  pip install qiskit qiskit-aer qiskit-optimization qiskit-algorithms scipy

Run:
  python outage_mesh_sim.py

Build EXE:
  pyinstaller --clean MeshOutageSim.spec
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import random
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx

import tkinter as tk
from tkinter import ttk, messagebox
from tkinter import filedialog

import matplotlib

matplotlib.use("TkAgg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg  # noqa: E402


def clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


def now_ms() -> int:
    return int(time.time() * 1000)


def fmt_bool(b: bool) -> str:
    return "yes" if b else "no"


def safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0


def app_base_dir() -> str:
    """
    Returns a writable folder next to the EXE (PyInstaller frozen),
    or next to this .py file (dev mode).
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def safe_write_text(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


@dataclass
class PackageStatus:
    qiskit: bool
    qiskit_aer: bool
    qiskit_optimization: bool
    qiskit_algorithms: bool
    scipy: bool

    @staticmethod
    def detect() -> "PackageStatus":
        def can_import(mod: str) -> bool:
            try:
                __import__(mod)
                return True
            except Exception:
                return False

        return PackageStatus(
            qiskit=can_import("qiskit"),
            qiskit_aer=can_import("qiskit_aer"),
            qiskit_optimization=can_import("qiskit_optimization"),
            qiskit_algorithms=can_import("qiskit_algorithms") or can_import("qiskit.algorithms"),
            scipy=can_import("scipy"),
        )


@dataclass
class Packet:
    packet_id: str
    src: str
    dst: str
    plaintext: bytes
    ciphertext: bytes
    tag: bytes
    created_ms: int
    algo: str
    path_taken: List[str] = field(default_factory=list)
    delivered: bool = False
    dropped_reason: str = ""
    total_latency_ms: float = 0.0
    total_cost: float = 0.0
    hops: int = 0


class SecurityLayer:
    """
    Simulation-level E2E confidentiality + integrity + authenticity.

    Toy construction: XOR keystream + HMAC.
    Not real-world crypto.
    """

    def __init__(self, seed: Optional[bytes] = None) -> None:
        self._master = seed or os.urandom(32)
        self._pair_secrets: Dict[Tuple[str, str], bytes] = {}

    def ensure_pair(self, a: str, b: str) -> None:
        key = tuple(sorted((a, b)))
        if key not in self._pair_secrets:
            self._pair_secrets[key] = hmac.new(
                self._master, f"{key[0]}|{key[1]}".encode(), hashlib.sha256
            ).digest()

    def _derive_keystream(self, secret: bytes, nonce: bytes, length: int) -> bytes:
        out = b""
        counter = 0
        while len(out) < length:
            out += hashlib.sha256(secret + nonce + counter.to_bytes(4, "big")).digest()
            counter += 1
        return out[:length]

    def encrypt(self, src: str, dst: str, plaintext: bytes) -> Tuple[bytes, bytes]:
        self.ensure_pair(src, dst)
        secret = self._pair_secrets[tuple(sorted((src, dst)))]
        nonce = hashlib.sha256(f"{src}->{dst}:{len(plaintext)}:{now_ms()}".encode()).digest()[:16]
        ks = self._derive_keystream(secret, nonce, len(plaintext))
        ciphertext = bytes([p ^ k for p, k in zip(plaintext, ks)])
        tag = hmac.new(secret, nonce + ciphertext, hashlib.sha256).digest()
        return nonce + ciphertext, tag

    def decrypt_and_verify(self, src: str, dst: str, ciphertext_blob: bytes, tag: bytes) -> bytes:
        self.ensure_pair(src, dst)
        secret = self._pair_secrets[tuple(sorted((src, dst)))]
        nonce, ciphertext = ciphertext_blob[:16], ciphertext_blob[16:]
        expected = hmac.new(secret, nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            raise ValueError("Integrity/authenticity check failed")
        ks = self._derive_keystream(secret, nonce, len(ciphertext))
        return bytes([c ^ k for c, k in zip(ciphertext, ks)])


class NetworkModel:
    """
    Node:
      kind: tower/router/ap/device
      up: bool
      energy: 0..100
      zone: str
      pos: (x,y)

    Edge:
      up: bool
      latency_ms >= 1
      reliability: 0..1
      congestion: 0..1
    """

    def __init__(self) -> None:
        self.g = nx.Graph()

    def clear(self) -> None:
        self.g.clear()

    def add_node(
        self,
        node_id: str,
        kind: str,
        zone: str,
        pos: Tuple[float, float],
        energy: float = 100.0,
        up: bool = True,
    ) -> None:
        self.g.add_node(node_id, kind=kind, zone=zone, pos=pos, energy=float(energy), up=bool(up))

    def add_edge(
        self,
        a: str,
        b: str,
        latency_ms: float,
        reliability: float,
        congestion: float = 0.0,
        up: bool = True,
    ) -> None:
        self.g.add_edge(
            a,
            b,
            latency_ms=float(max(1.0, latency_ms)),
            reliability=float(clamp(reliability, 0.0, 1.0)),
            congestion=float(clamp(congestion, 0.0, 1.0)),
            up=bool(up),
        )

    def nodes(self) -> List[str]:
        return list(self.g.nodes())

    def edges(self) -> List[Tuple[str, str]]:
        return list(self.g.edges())

    def is_node_up(self, n: str) -> bool:
        return bool(self.g.nodes[n].get("up", False))

    def is_edge_up(self, a: str, b: str) -> bool:
        return bool(self.g.edges[a, b].get("up", False))

    def set_node_up(self, n: str, up: bool) -> None:
        if n in self.g:
            self.g.nodes[n]["up"] = bool(up)

    def set_edge_up(self, a: str, b: str, up: bool) -> None:
        if self.g.has_edge(a, b):
            self.g.edges[a, b]["up"] = bool(up)

    def set_node_energy(self, n: str, energy: float) -> None:
        if n in self.g:
            self.g.nodes[n]["energy"] = float(clamp(energy, 0.0, 100.0))
            if self.g.nodes[n]["energy"] <= 0.0:
                self.g.nodes[n]["up"] = False

    def modify_edge(
        self,
        a: str,
        b: str,
        latency_ms: Optional[float] = None,
        reliability: Optional[float] = None,
        congestion: Optional[float] = None,
    ) -> None:
        if not self.g.has_edge(a, b):
            return
        e = self.g.edges[a, b]
        if latency_ms is not None:
            e["latency_ms"] = float(max(1.0, latency_ms))
        if reliability is not None:
            e["reliability"] = float(clamp(reliability, 0.0, 1.0))
        if congestion is not None:
            e["congestion"] = float(clamp(congestion, 0.0, 1.0))

    def operational_subgraph(self) -> nx.Graph:
        sg = nx.Graph()
        for n, data in self.g.nodes(data=True):
            if data.get("up", False):
                sg.add_node(n, **data)
        for a, b, data in self.g.edges(data=True):
            if data.get("up", False) and sg.has_node(a) and sg.has_node(b):
                sg.add_edge(a, b, **data)
        return sg

    def neighbors_operational(self, n: str) -> List[str]:
        if n not in self.g or not self.is_node_up(n):
            return []
        out = []
        for nb in self.g.neighbors(n):
            if self.is_node_up(nb) and self.is_edge_up(n, nb):
                out.append(nb)
        return out

    def pos_dict(self) -> Dict[str, Tuple[float, float]]:
        return {n: self.g.nodes[n].get("pos", (0.0, 0.0)) for n in self.g.nodes()}


@dataclass
class RoutingWeights:
    w_latency: float = 1.0
    w_congestion: float = 1.0
    w_unreliability: float = 2.0
    w_hop: float = 0.5
    w_energy: float = 1.0


def step_cost(model: NetworkModel, u: str, v: str, weights: RoutingWeights) -> float:
    e = model.g.edges[u, v]
    latency = float(e.get("latency_ms", 10.0))
    congestion = float(e.get("congestion", 0.0))
    reliability = float(e.get("reliability", 0.99))
    unreliability = -math.log(max(1e-6, reliability))
    energy_v = float(model.g.nodes[v].get("energy", 100.0))
    energy_penalty = 1.0 - (energy_v / 100.0)
    eff_latency = latency * (1.0 + congestion)

    return (
        weights.w_latency * eff_latency
        + weights.w_congestion * congestion * 10.0
        + weights.w_unreliability * unreliability * 10.0
        + weights.w_hop
        + weights.w_energy * energy_penalty * 10.0
    )


class BaseRouter:
    def __init__(self, weights: Optional[RoutingWeights] = None) -> None:
        self.weights = weights or RoutingWeights()

    def name(self) -> str:
        raise NotImplementedError

    def compute_path(self, model: NetworkModel, src: str, dst: str) -> List[str]:
        raise NotImplementedError


class DijkstraRouter(BaseRouter):
    def name(self) -> str:
        return "dijkstra"

    def compute_path(self, model: NetworkModel, src: str, dst: str) -> List[str]:
        sg = model.operational_subgraph()
        if src not in sg or dst not in sg:
            return []

        def w(u: str, v: str, data: Dict[str, Any]) -> float:
            return step_cost(model, u, v, self.weights)

        try:
            return nx.dijkstra_path(sg, src, dst, weight=w)
        except Exception:
            return []


class QLearningRouter(BaseRouter):
    """
    Online Q-learning router.
    State: (current, destination)
    Action: neighbor choice
    """

    def __init__(
        self,
        weights: Optional[RoutingWeights] = None,
        alpha: float = 0.4,
        gamma: float = 0.9,
        epsilon: float = 0.15,
        epsilon_decay: float = 0.999,
        min_epsilon: float = 0.03,
    ) -> None:
        super().__init__(weights=weights)
        self.alpha = float(alpha)
        self.gamma = float(gamma)
        self.epsilon = float(epsilon)
        self.epsilon_decay = float(epsilon_decay)
        self.min_epsilon = float(min_epsilon)
        self.q: Dict[Tuple[str, str, str], float] = {}

    def name(self) -> str:
        return "q_learning"

    def _q(self, s: Tuple[str, str], a: str) -> float:
        return self.q.get((s[0], s[1], a), 0.0)

    def _set_q(self, s: Tuple[str, str], a: str, val: float) -> None:
        self.q[(s[0], s[1], a)] = float(val)

    def choose_next_hop(self, model: NetworkModel, current: str, dst: str) -> Optional[str]:
        nbs = model.neighbors_operational(current)
        if not nbs:
            return None
        if random.random() < self.epsilon:
            return random.choice(nbs)
        s = (current, dst)
        return max(nbs, key=lambda a: self._q(s, a))

    def update(self, s: Tuple[str, str], a: str, r: float, s2: Tuple[str, str], model: NetworkModel) -> None:
        nbs2 = model.neighbors_operational(s2[0])
        max_next = max((self._q(s2, a2) for a2 in nbs2), default=0.0)
        old = self._q(s, a)
        self._set_q(s, a, (1 - self.alpha) * old + self.alpha * (r + self.gamma * max_next))

    def decay(self) -> None:
        self.epsilon = max(self.min_epsilon, self.epsilon * self.epsilon_decay)


class PathOptimizationSolver:
    """
    QUBO solver:
      - QAOA (sim)
      - Strong fallback: MinimumEigenOptimizer + NumPyMinimumEigensolver exact (small vars)
      - If too big: MILP(HiGHS) -> ADMM
    """

    def __init__(
        self,
        weights: RoutingWeights,
        max_vars: int = 24,
        k_alt_paths: int = 4,
        neighborhood_hops: int = 1,
        qaoa_reps: int = 1,
        maxiter: int = 35,
        seed: int = 7,
        numpy_exact_max_vars: int = 18,
    ) -> None:
        self.weights = weights
        self.max_vars = int(max_vars)
        self.k_alt_paths = int(k_alt_paths)
        self.neighborhood_hops = int(neighborhood_hops)
        self.qaoa_reps = int(qaoa_reps)
        self.maxiter = int(maxiter)
        self.seed = int(seed)
        self.numpy_exact_max_vars = int(numpy_exact_max_vars)
        self.last_info: str = ""

    @staticmethod
    def qiskit_available() -> bool:
        try:
            import qiskit  # noqa: F401
            import qiskit_optimization  # noqa: F401
            return True
        except Exception:
            return False

    @staticmethod
    def _sanitize(name: str) -> str:
        return name.replace("-", "_").replace(" ", "_").replace("<", "_").replace(">", "_")

    def _candidate_subgraph(self, model: NetworkModel, src: str, dst: str) -> nx.Graph:
        sg = model.operational_subgraph()
        if src not in sg or dst not in sg:
            return nx.Graph()

        def edge_w(u: str, v: str, data: Dict[str, Any]) -> float:
            return step_cost(model, u, v, self.weights)

        edges_keep: set[Tuple[str, str]] = set()
        try:
            p0 = nx.dijkstra_path(sg, src, dst, weight=edge_w)
            edges_keep |= set(tuple(sorted(e)) for e in zip(p0[:-1], p0[1:]))
        except Exception:
            pass

        rnd = random.Random(self.seed)
        for _ in range(self.k_alt_paths):
            def perturbed_w(u: str, v: str, data: Dict[str, Any]) -> float:
                return edge_w(u, v, data) * (1.0 + rnd.uniform(-0.20, 0.20))
            try:
                pi = nx.dijkstra_path(sg, src, dst, weight=perturbed_w)
                edges_keep |= set(tuple(sorted(e)) for e in zip(pi[:-1], pi[1:]))
            except Exception:
                continue

        nodes_keep: set[str] = set()
        for a, b in edges_keep:
            nodes_keep.add(a)
            nodes_keep.add(b)

        frontier = set(nodes_keep)
        for _ in range(self.neighborhood_hops):
            nxt_frontier = set()
            for n in frontier:
                for nb in sg.neighbors(n):
                    nodes_keep.add(nb)
                    nxt_frontier.add(nb)
            frontier = nxt_frontier

        cand = sg.subgraph(nodes_keep).copy()
        if src not in cand or dst not in cand:
            nodes_keep = {src, dst}
            for n in [src, dst]:
                for nb in sg.neighbors(n):
                    nodes_keep.add(nb)
            cand = sg.subgraph(nodes_keep).copy()
        return cand

    def _build_flow_qp(self, model: NetworkModel, cand: nx.Graph, src: str, dst: str):
        from qiskit_optimization import QuadraticProgram

        arcs: List[Tuple[str, str]] = []
        for u, v in cand.edges():
            arcs.append((u, v))
            arcs.append((v, u))

        arcs = sorted(arcs, key=lambda a: step_cost(model, a[0], a[1], self.weights))
        if len(arcs) > self.max_vars:
            arcs = arcs[: self.max_vars]

        if len(arcs) < 2:
            return None, {}, []

        qp = QuadraticProgram(name="s_t_path")
        var_names: Dict[Tuple[str, str], str] = {}
        costs: Dict[str, float] = {}

        for u, v in arcs:
            vn = f"x_{self._sanitize(u)}__{self._sanitize(v)}"
            var_names[(u, v)] = vn
            qp.binary_var(vn)
            costs[vn] = float(step_cost(model, u, v, self.weights))

        qp.minimize(linear=costs)

        nodes = list(cand.nodes())
        out_map: Dict[str, List[str]] = {n: [] for n in nodes}
        in_map: Dict[str, List[str]] = {n: [] for n in nodes}
        for (u, v), vn in var_names.items():
            out_map.setdefault(u, []).append(vn)
            in_map.setdefault(v, []).append(vn)

        def sum_expr(vs: List[str]) -> Dict[str, float]:
            return {v: 1.0 for v in vs}

        for n in nodes:
            out_vars = out_map.get(n, [])
            in_vars = in_map.get(n, [])

            if n == src:
                qp.linear_constraint(linear=sum_expr(out_vars), sense="==", rhs=1.0, name=f"src_out_{n}")
                qp.linear_constraint(linear=sum_expr(in_vars), sense="==", rhs=0.0, name=f"src_in_{n}")
                qp.linear_constraint(
                    linear={**sum_expr(out_vars), **{v: -1.0 for v in in_vars}},
                    sense="==",
                    rhs=1.0,
                    name=f"flow_{n}",
                )
            elif n == dst:
                qp.linear_constraint(linear=sum_expr(in_vars), sense="==", rhs=1.0, name=f"dst_in_{n}")
                qp.linear_constraint(linear=sum_expr(out_vars), sense="==", rhs=0.0, name=f"dst_out_{n}")
                qp.linear_constraint(
                    linear={**sum_expr(out_vars), **{v: -1.0 for v in in_vars}},
                    sense="==",
                    rhs=-1.0,
                    name=f"flow_{n}",
                )
            else:
                qp.linear_constraint(
                    linear={**sum_expr(out_vars), **{v: -1.0 for v in in_vars}},
                    sense="==",
                    rhs=0.0,
                    name=f"flow_{n}",
                )
                qp.linear_constraint(linear=sum_expr(out_vars), sense="<=", rhs=1.0, name=f"deg_out_{n}")
                qp.linear_constraint(linear=sum_expr(in_vars), sense="<=", rhs=1.0, name=f"deg_in_{n}")

        return qp, var_names, arcs

    def _reconstruct_path(self, src: str, dst: str, var_names: Dict[Tuple[str, str], str], chosen: Dict[str, float]) -> List[str]:
        chosen_arcs: Dict[str, str] = {}
        for (u, v), vn in var_names.items():
            if chosen.get(vn, 0.0) > 0.5:
                chosen_arcs[u] = v

        path = [src]
        cur = src
        visited = {src}
        for _ in range(200):
            if cur == dst:
                break
            if cur not in chosen_arcs:
                break
            nxt = chosen_arcs[cur]
            path.append(nxt)
            if nxt in visited:
                break
            visited.add(nxt)
            cur = nxt

        return path if path and path[0] == src and path[-1] == dst else []

    def solve_milp(self, model: NetworkModel, src: str, dst: str, milp_backend: str) -> List[str]:
        self.last_info = ""
        if not self.qiskit_available():
            self.last_info = "MILP unavailable: install qiskit + qiskit-optimization (+ scipy for HiGHS)"
            return []

        sg = model.operational_subgraph()
        if src not in sg or dst not in sg:
            self.last_info = "MILP: endpoints down/not operational"
            return []

        cand = self._candidate_subgraph(model, src, dst)
        qp, var_names, arcs = self._build_flow_qp(model, cand, src, dst)
        if qp is None:
            self.last_info = "MILP: candidate arcs too small"
            return []

        optimizer = None
        optimizer_name = ""

        if milp_backend == "highs":
            try:
                from qiskit_optimization.algorithms import ScipyMilpOptimizer  # type: ignore
                optimizer = ScipyMilpOptimizer()
                optimizer_name = "ScipyMilpOptimizer(HiGHS)"
            except Exception as e:
                optimizer_name = f"ScipyMilpOptimizer unavailable ({e})"

        if optimizer is None and milp_backend == "cplex":
            try:
                from qiskit_optimization.algorithms import CplexOptimizer  # type: ignore
                optimizer = CplexOptimizer()
                optimizer_name = "CplexOptimizer"
            except Exception as e:
                optimizer_name = f"CplexOptimizer unavailable ({e})"

        if optimizer is None:
            try:
                from qiskit_optimization.algorithms import ADMMOptimizer  # type: ignore
                optimizer = ADMMOptimizer()
                optimizer_name = "ADMMOptimizer(Fallback)"
            except Exception as e:
                self.last_info = f"MILP failed: no optimizer available ({e})"
                return []

        try:
            res = optimizer.solve(qp)  # type: ignore[attr-defined]
        except Exception as e:
            self.last_info = f"MILP solve failed: {optimizer_name} ({e})"
            return []

        names = getattr(res, "variable_names", [v.name for v in qp.variables])
        x = list(getattr(res, "x", []))
        chosen = {names[i]: x[i] for i in range(min(len(names), len(x)))}

        self.last_info = f"MILP solved via {optimizer_name}, vars={len(arcs)}"
        return self._reconstruct_path(src, dst, var_names, chosen)

    def _solve_qubo_numpy_exact(self, qubo) -> Tuple[Optional[Any], str]:
        try:
            from qiskit_optimization.algorithms import MinimumEigenOptimizer
        except Exception as e:
            return None, f"NumPyExact unavailable: {e}"

        mes = None
        try:
            from qiskit_algorithms.minimum_eigensolvers import NumPyMinimumEigensolver  # type: ignore
            mes = NumPyMinimumEigensolver()
        except Exception:
            try:
                from qiskit.algorithms.minimum_eigensolvers import NumPyMinimumEigensolver  # type: ignore
                mes = NumPyMinimumEigensolver()
            except Exception as e:
                return None, f"NumPyMinimumEigensolver import failed: {e}"

        try:
            opt = MinimumEigenOptimizer(mes)
            res = opt.solve(qubo)
            return res, "MinimumEigenOptimizer(NumPyMinimumEigensolver EXACT)"
        except Exception as e:
            return None, f"NumPyExact solve failed: {e}"

    def solve_qaoa_qubo_with_fallbacks(self, model: NetworkModel, src: str, dst: str) -> List[str]:
        self.last_info = ""
        if not self.qiskit_available():
            self.last_info = "Quantum unavailable: install qiskit + qiskit-optimization"
            return []

        sg = model.operational_subgraph()
        if src not in sg or dst not in sg:
            self.last_info = "Quantum: endpoints down/not operational"
            return []

        cand = self._candidate_subgraph(model, src, dst)
        qp, var_names, arcs = self._build_flow_qp(model, cand, src, dst)
        if qp is None:
            self.last_info = "Quantum: candidate arcs too small"
            return []

        try:
            from qiskit_optimization.converters import QuadraticProgramToQubo
            qubo = QuadraticProgramToQubo(penalty=2000.0).convert(qp)
        except Exception as e:
            self.last_info = f"Quantum: QUBO conversion failed ({e})"
            return []

        # QAOA attempt
        try:
            from qiskit_optimization.algorithms import MinimumEigenOptimizer

            sampler = None
            sampler_name = "unknown"
            try:
                from qiskit_aer.primitives import AerSampler  # type: ignore
                sampler = AerSampler()
                sampler_name = "AerSampler"
            except Exception:
                from qiskit.primitives import Sampler  # type: ignore
                sampler = Sampler()
                sampler_name = "Sampler"

            try:
                from qiskit_algorithms.optimizers import COBYLA  # type: ignore
                cobyla = COBYLA(maxiter=self.maxiter)
            except Exception:
                from qiskit.algorithms.optimizers import COBYLA  # type: ignore
                cobyla = COBYLA(maxiter=self.maxiter)

            try:
                from qiskit_algorithms.minimum_eigensolvers import QAOA  # type: ignore
                qaoa = QAOA(sampler=sampler, optimizer=cobyla, reps=self.qaoa_reps)
            except Exception:
                from qiskit.algorithms.minimum_eigensolvers import QAOA  # type: ignore
                qaoa = QAOA(sampler=sampler, optimizer=cobyla, reps=self.qaoa_reps)

            solver = MinimumEigenOptimizer(qaoa)
            res = solver.solve(qubo)
            names = getattr(res, "variable_names", [v.name for v in qubo.variables])
            x = list(getattr(res, "x", []))
            chosen = {names[i]: x[i] for i in range(min(len(names), len(x)))}

            self.last_info = f"QAOA solved via {sampler_name}, vars={len(arcs)}, reps={self.qaoa_reps}, maxiter={self.maxiter}"
            return self._reconstruct_path(src, dst, var_names, chosen)

        except Exception as qaoa_err:
            # Strong fallback: exact (small vars)
            n_vars = len(getattr(qubo, "variables", []))
            if n_vars <= self.numpy_exact_max_vars:
                res, info = self._solve_qubo_numpy_exact(qubo)
                if res is not None:
                    names = getattr(res, "variable_names", [v.name for v in qubo.variables])
                    x = list(getattr(res, "x", []))
                    chosen = {names[i]: x[i] for i in range(min(len(names), len(x)))}
                    self.last_info = f"QAOA failed ({qaoa_err}); fallback -> {info}; vars={len(arcs)}"
                    return self._reconstruct_path(src, dst, var_names, chosen)

            # Fallback: MILP
            path = self.solve_milp(model, src, dst, milp_backend="highs")
            self.last_info = f"QAOA failed ({qaoa_err}); fallback -> {self.last_info}"
            return path


@dataclass
class PacketLog:
    ts_ms: int
    algo: str
    src: str
    dst: str
    delivered: bool
    dropped_reason: str
    hops: int
    latency_ms: float
    cost: float
    path: str


class SimulatorEngine:
    def __init__(
        self,
        model: NetworkModel,
        security: SecurityLayer,
        baseline: DijkstraRouter,
        ai_router: QLearningRouter,
        opt_solver: PathOptimizationSolver,
    ) -> None:
        self.model = model
        self.security = security
        self.baseline = baseline
        self.ai = ai_router
        self.opt = opt_solver

        self.logs: List[PacketLog] = []
        self.last_paths: Dict[str, List[str]] = {
            "dijkstra": [],
            "q_learning": [],
            "quantum_qubo": [],
            "milp_highs": [],
            "milp_cplex": [],
            "milp_fallback": [],
        }
        self._packet_counter = 0

        self.forward_energy_cost = {"tower": 0.6, "router": 0.8, "ap": 0.9, "device": 1.2}
        self.delivery_bonus = 100.0
        self.drop_penalty = -100.0

    def reset_logs(self) -> None:
        self.logs.clear()
        for k in self.last_paths:
            self.last_paths[k] = []

    def _next_packet_id(self) -> str:
        self._packet_counter += 1
        return f"pkt-{self._packet_counter:06d}"

    def _consume_energy(self, node: str) -> None:
        kind = str(self.model.g.nodes[node].get("kind", "device"))
        c = float(self.forward_energy_cost.get(kind, 1.0))
        e = float(self.model.g.nodes[node].get("energy", 100.0))
        self.model.set_node_energy(node, e - c)

    def _drop(self, pkt: Packet, reason: str) -> Packet:
        pkt.delivered = False
        pkt.dropped_reason = reason
        return pkt

    def _hop(self, u: str, v: str) -> Tuple[bool, float, float, str]:
        if not self.model.is_node_up(u):
            return False, 0.0, 0.0, f"node_down:{u}"
        if not self.model.is_node_up(v):
            return False, 0.0, 0.0, f"node_down:{v}"
        if not self.model.g.has_edge(u, v) or not self.model.is_edge_up(u, v):
            return False, 0.0, 0.0, f"link_down:{u}-{v}"

        e = self.model.g.edges[u, v]
        reliability = float(e.get("reliability", 0.99))
        if random.random() > reliability:
            return False, 0.0, 0.0, f"link_drop_prob:{u}-{v}"

        congestion = float(e.get("congestion", 0.0))
        base_latency = float(e.get("latency_ms", 10.0))
        hop_latency = base_latency * (1.0 + congestion)
        hop_cost = step_cost(self.model, u, v, self.baseline.weights)
        return True, hop_latency, hop_cost, ""

    def _traverse_precomputed(self, pkt: Packet, path: List[str]) -> Packet:
        if not path or path[0] != pkt.src or path[-1] != pkt.dst:
            return self._drop(pkt, "no_path")

        pkt.path_taken = [path[0]]
        for u, v in zip(path[:-1], path[1:]):
            ok, hop_lat, hop_cost, reason = self._hop(u, v)
            if not ok:
                return self._drop(pkt, reason)
            self._consume_energy(u)
            pkt.total_latency_ms += hop_lat
            pkt.total_cost += hop_cost
            pkt.hops += 1
            pkt.path_taken.append(v)

        try:
            _ = self.security.decrypt_and_verify(pkt.src, pkt.dst, pkt.ciphertext, pkt.tag)
        except Exception:
            return self._drop(pkt, "security_check_failed")

        pkt.delivered = True
        return pkt

    def _traverse_rl(self, pkt: Packet, src: str, dst: str) -> Packet:
        if src not in self.model.g or dst not in self.model.g:
            return self._drop(pkt, "invalid_endpoints")
        if not self.model.is_node_up(src) or not self.model.is_node_up(dst):
            return self._drop(pkt, "endpoint_down")

        cur = src
        pkt.path_taken = [cur]
        visited = {cur}

        for _ in range(100):
            if cur == dst:
                break

            s = (cur, dst)
            nxt = self.ai.choose_next_hop(self.model, cur, dst)
            if nxt is None:
                self.ai.decay()
                return self._drop(pkt, "rl_no_neighbor")

            ok, hop_lat, hop_cost, reason = self._hop(cur, nxt)
            if not ok:
                self.ai.update(s, nxt, self.drop_penalty / 2.0, (cur, dst), self.model)
                self.ai.decay()
                return self._drop(pkt, reason)

            self._consume_energy(cur)
            pkt.total_latency_ms += hop_lat
            pkt.total_cost += hop_cost
            pkt.hops += 1
            pkt.path_taken.append(nxt)

            self.ai.update(s, nxt, -hop_cost, (nxt, dst), self.model)
            cur = nxt

            if cur in visited:
                self.ai.decay()
                return self._drop(pkt, "rl_loop")
            visited.add(cur)

        if pkt.path_taken[-1] != dst:
            self.ai.decay()
            return self._drop(pkt, "rl_max_steps")

        try:
            _ = self.security.decrypt_and_verify(src, dst, pkt.ciphertext, pkt.tag)
        except Exception:
            self.ai.decay()
            return self._drop(pkt, "security_check_failed")

        pkt.delivered = True
        pkt.total_cost -= self.delivery_bonus
        self.ai.decay()
        self.last_paths["q_learning"] = pkt.path_taken[:]
        return pkt

    def send_packet(self, src: str, dst: str, algo: str, payload: bytes) -> Packet:
        pkt_id = self._next_packet_id()
        ciphertext_blob, tag = self.security.encrypt(src, dst, payload)
        pkt = Packet(
            packet_id=pkt_id,
            src=src,
            dst=dst,
            plaintext=payload,
            ciphertext=ciphertext_blob,
            tag=tag,
            created_ms=now_ms(),
            algo=algo,
        )

        if algo == "dijkstra":
            path = DijkstraRouter(weights=self.baseline.weights).compute_path(self.model, src, dst)
            self.last_paths["dijkstra"] = path[:]
            pkt = self._traverse_precomputed(pkt, path)

        elif algo == "q_learning":
            pkt = self._traverse_rl(pkt, src, dst)

        elif algo == "quantum_qubo":
            path = self.opt.solve_qaoa_qubo_with_fallbacks(self.model, src, dst)
            self.last_paths["quantum_qubo"] = path[:]
            pkt = self._traverse_precomputed(pkt, path)

        elif algo in ("milp_highs", "milp_cplex"):
            backend = "highs" if algo == "milp_highs" else "cplex"
            path = self.opt.solve_milp(self.model, src, dst, milp_backend=backend)
            if "Fallback" in self.opt.last_info:
                self.last_paths["milp_fallback"] = path[:]
            else:
                self.last_paths[algo] = path[:]
            pkt = self._traverse_precomputed(pkt, path)

        else:
            pkt = self._drop(pkt, "unknown_algorithm")

        self.logs.append(
            PacketLog(
                ts_ms=now_ms(),
                algo=algo,
                src=src,
                dst=dst,
                delivered=pkt.delivered,
                dropped_reason=pkt.dropped_reason,
                hops=pkt.hops,
                latency_ms=pkt.total_latency_ms,
                cost=pkt.total_cost,
                path="->".join(pkt.path_taken),
            )
        )
        return pkt

    def available_devices(self) -> List[str]:
        return [n for n, d in self.model.g.nodes(data=True) if d.get("kind") == "device"]

    def run_random_traffic(self, n_packets: int, include_compare: bool, compare_algo: str) -> None:
        devices = [d for d in self.available_devices() if self.model.is_node_up(d)]
        if len(devices) < 2:
            return
        for _ in range(n_packets):
            src, dst = random.sample(devices, 2)
            msg = f"hello {src}->{dst} @ {now_ms()}".encode()
            self.send_packet(src, dst, "dijkstra", msg)
            self.send_packet(src, dst, "q_learning", msg)
            if include_compare:
                self.send_packet(src, dst, compare_algo, msg)


class ScenarioFactory:
    def __init__(self, model: NetworkModel) -> None:
        self.model = model

    def _add_mesh_edges(self, nodes: List[str], p: float) -> None:
        for i in range(len(nodes)):
            for j in range(i + 1, len(nodes)):
                if random.random() < p:
                    self.model.add_edge(
                        nodes[i],
                        nodes[j],
                        latency_ms=random.uniform(5, 40),
                        reliability=random.uniform(0.85, 0.995),
                        congestion=random.uniform(0.0, 0.35),
                        up=True,
                    )

    def _ensure_backbone(self, nodes: List[str]) -> None:
        for i in range(len(nodes) - 1):
            if not self.model.g.has_edge(nodes[i], nodes[i + 1]):
                self.model.add_edge(
                    nodes[i],
                    nodes[i + 1],
                    latency_ms=random.uniform(8, 25),
                    reliability=random.uniform(0.90, 0.995),
                    congestion=random.uniform(0.0, 0.2),
                    up=True,
                )

    def build_operational_city_strip(self) -> None:
        self.model.clear()
        random.seed(42)

        zones = {"North": (0.0, 8.0), "Central": (10.0, 8.0), "South": (20.0, 8.0)}
        core_nodes = []
        for zone, (zx, zy) in zones.items():
            tower = f"Tower_{zone}"
            router = f"Router_{zone}"
            ap = f"AP_{zone}"
            self.model.add_node(tower, "tower", zone, (zx, zy + 3), energy=100.0, up=True)
            self.model.add_node(router, "router", zone, (zx + 1, zy), energy=100.0, up=True)
            self.model.add_node(ap, "ap", zone, (zx - 1, zy - 2), energy=100.0, up=True)
            core_nodes.extend([tower, router, ap])

        for zone, (zx, zy) in zones.items():
            for i in range(1, 7):
                dev = f"Dev_{zone}_{i}"
                dx = zx + random.uniform(-2.5, 2.5)
                dy = zy + random.uniform(-3.5, 3.5)
                self.model.add_node(dev, "device", zone, (dx, dy), energy=random.uniform(40, 100), up=True)

        for zone in zones.keys():
            zone_nodes = [n for n, d in self.model.g.nodes(data=True) if d.get("zone") == zone]
            self._add_mesh_edges(zone_nodes, p=0.32)
            self._ensure_backbone(zone_nodes)

        self.model.add_edge("Tower_North", "Tower_Central", latency_ms=30, reliability=0.92, congestion=0.15)
        self.model.add_edge("Tower_Central", "Tower_South", latency_ms=35, reliability=0.90, congestion=0.18)
        self.model.add_edge("Router_North", "Router_Central", latency_ms=22, reliability=0.95, congestion=0.10)
        self.model.add_edge("Router_Central", "Router_South", latency_ms=24, reliability=0.94, congestion=0.12)
        self.model.add_edge("AP_North", "AP_Central", latency_ms=28, reliability=0.90, congestion=0.20)
        self.model.add_edge("AP_Central", "AP_South", latency_ms=30, reliability=0.89, congestion=0.22)

        self.model.add_node("CentralHub", "router", "Central", (10.0, 12.5), energy=100.0, up=True)
        for n in core_nodes:
            self.model.add_edge(
                "CentralHub",
                n,
                latency_ms=random.uniform(8, 18),
                reliability=random.uniform(0.92, 0.99),
                congestion=random.uniform(0.05, 0.25),
            )

    def build_sparse_coverage(self) -> None:
        self.model.clear()
        random.seed(7)

        zones = {"North": (0.0, 5.0), "Central": (9.0, 5.0), "South": (18.0, 5.0)}
        for zone, (zx, zy) in zones.items():
            self.model.add_node(f"Tower_{zone}", "tower", zone, (zx, zy + 3), energy=100, up=True)
            self.model.add_node(f"Router_{zone}", "router", zone, (zx + 1, zy), energy=90, up=True)

        for zone, (zx, zy) in zones.items():
            for i in range(1, 4):
                dev = f"Dev_{zone}_{i}"
                self.model.add_node(
                    dev,
                    "device",
                    zone,
                    (zx + random.uniform(-2, 2), zy + random.uniform(-2, 2)),
                    energy=random.uniform(30, 90),
                    up=True,
                )

        for zone in zones.keys():
            self.model.add_edge(f"Tower_{zone}", f"Router_{zone}", latency_ms=10, reliability=0.95, congestion=0.1)
            for i in range(1, 4):
                self.model.add_edge(
                    f"Router_{zone}",
                    f"Dev_{zone}_{i}",
                    latency_ms=random.uniform(8, 20),
                    reliability=random.uniform(0.85, 0.98),
                    congestion=random.uniform(0.05, 0.35),
                )

    def apply_central_failure(self) -> None:
        if "CentralHub" in self.model.g:
            self.model.set_node_up("CentralHub", False)


def compute_metrics(logs: List[PacketLog], algo: str) -> Dict[str, float]:
    rows = [r for r in logs if r.algo == algo]
    if not rows:
        return {"packets": 0.0, "delivery_ratio": 0.0, "avg_latency_ms": 0.0, "avg_hops": 0.0, "avg_cost": 0.0}

    delivered = [r for r in rows if r.delivered]
    dr = safe_div(len(delivered), len(rows))
    avg_lat = safe_div(sum(r.latency_ms for r in delivered), max(1, len(delivered)))
    avg_hops = safe_div(sum(r.hops for r in delivered), max(1, len(delivered)))
    avg_cost = safe_div(sum(r.cost for r in delivered), max(1, len(delivered)))

    return {
        "packets": float(len(rows)),
        "delivery_ratio": float(dr),
        "avg_latency_ms": float(avg_lat),
        "avg_hops": float(avg_hops),
        "avg_cost": float(avg_cost),
    }


class ReportBuilder:
    def __init__(self, pkg: PackageStatus) -> None:
        self.pkg = pkg

    def build(
        self,
        scenario_name: str,
        model: NetworkModel,
        engine: SimulatorEngine,
        baseline: DijkstraRouter,
        ai: QLearningRouter,
        opt: PathOptimizationSolver,
    ) -> str:
        up_nodes = sum(1 for n in model.nodes() if model.is_node_up(n))
        up_edges = sum(1 for a, b in model.edges() if model.is_edge_up(a, b))

        energies = [float(model.g.nodes[n].get("energy", 0.0)) for n in model.nodes()]
        energy_avg = safe_div(sum(energies), len(energies))
        energy_min = min(energies) if energies else 0.0

        algos = ["dijkstra", "q_learning", "quantum_qubo", "milp_highs", "milp_cplex", "milp_fallback"]
        metrics = {a: compute_metrics(engine.logs, a) for a in algos}

        lines: List[str] = []
        lines.append("=== Mesh Outage Simulation Report ===")
        lines.append(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Scenario: {scenario_name}")
        lines.append("")
        lines.append("== Environment / Packages ==")
        lines.append(f"Python: {sys.version.split()[0]}")
        lines.append(f"qiskit: {fmt_bool(self.pkg.qiskit)}")
        lines.append(f"qiskit-aer: {fmt_bool(self.pkg.qiskit_aer)}")
        lines.append(f"qiskit-optimization: {fmt_bool(self.pkg.qiskit_optimization)}")
        lines.append(f"qiskit-algorithms: {fmt_bool(self.pkg.qiskit_algorithms)}")
        lines.append(f"scipy: {fmt_bool(self.pkg.scipy)}")
        lines.append("")
        lines.append("== Network State ==")
        lines.append(f"Nodes up: {up_nodes} / {len(model.nodes())}")
        lines.append(f"Edges up: {up_edges} / {len(model.edges())}")
        lines.append(f"Energy avg: {energy_avg:.2f} | Energy min: {energy_min:.2f}")
        lines.append("")
        lines.append("== Routing Configuration ==")
        lines.append(f"Weights: {baseline.weights}")
        lines.append(f"RL epsilon: {ai.epsilon:.4f} (alpha={ai.alpha}, gamma={ai.gamma})")
        lines.append(f"QUBO pruning: max_vars={opt.max_vars}, k_alt_paths={opt.k_alt_paths}, neighborhood_hops={opt.neighborhood_hops}")
        lines.append(f"QAOA: reps={opt.qaoa_reps}, maxiter={opt.maxiter}")
        lines.append(f"NumPy exact fallback: vars<= {opt.numpy_exact_max_vars}")
        lines.append("")
        lines.append("== Last Solver Info ==")
        lines.append(opt.last_info or "(none)")
        lines.append("")
        lines.append("== Last Paths ==")
        for k in ["dijkstra", "q_learning", "quantum_qubo", "milp_highs", "milp_cplex", "milp_fallback"]:
            p = engine.last_paths.get(k, [])
            lines.append(f"{k}: {(' -> '.join(p) if p else '(none)')}")
        lines.append("")
        lines.append("== Performance Metrics (delivered-only averages) ==")
        for a in algos:
            lines.append(f"{a}: {metrics[a]}")

        candidates = [a for a in algos if metrics[a]["packets"] > 0]
        if candidates:
            best_dr = max(candidates, key=lambda a: metrics[a]["delivery_ratio"])
            best_lat = min(
                candidates,
                key=lambda a: metrics[a]["avg_latency_ms"] if metrics[a]["delivery_ratio"] > 0 else float("inf"),
            )
            lines.append("")
            lines.append("== Summary Comparison ==")
            lines.append(f"Best delivery_ratio: {best_dr} ({metrics[best_dr]['delivery_ratio']:.3f})")
            if metrics[best_lat]["delivery_ratio"] > 0:
                lines.append(f"Best avg_latency_ms (among delivered): {best_lat} ({metrics[best_lat]['avg_latency_ms']:.2f} ms)")
            lines.append("Notes:")
            lines.append("- quantum_qubo: QAOA -> NumPyExact(small vars) -> MILP fallback.")
            lines.append("- RL improves with more traffic steps.")
        else:
            lines.append("")
            lines.append("== Summary Comparison ==")
            lines.append("No traffic logs yet. Run 'Run Step (Traffic)' then generate report again.")

        return "\n".join(lines)


class OutageSimGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Mesh Outage Simulation (Dijkstra + RL + QUBO Quantum)")

        self.pkg = PackageStatus.detect()
        self.model = NetworkModel()
        self.security = SecurityLayer()
        self.baseline = DijkstraRouter(weights=RoutingWeights())
        self.ai = QLearningRouter(weights=RoutingWeights())
        self.opt = PathOptimizationSolver(weights=self.baseline.weights, max_vars=24, qaoa_reps=1, maxiter=35, numpy_exact_max_vars=18)
        self.engine = SimulatorEngine(self.model, self.security, self.baseline, self.ai, self.opt)
        self.scenarios = ScenarioFactory(self.model)
        self.report_builder = ReportBuilder(self.pkg)

        self.current_scenario_name = "Operational + CentralHub"
        self.auto_running = False
        self.auto_interval_ms = 1000

        self._build_topbar()
        self._build_notebook()
        self._build_statusbar()

        self.load_scenario(self.current_scenario_name)
        self._autosave_startup_report()

    def _build_topbar(self) -> None:
        bar = ttk.Frame(self)
        bar.pack(side=tk.TOP, fill=tk.X, padx=8, pady=6)

        ttk.Label(bar, text="Scenario:").pack(side=tk.LEFT)
        self.scenario_var = tk.StringVar(value="Operational + CentralHub")
        ttk.Combobox(
            bar,
            textvariable=self.scenario_var,
            state="readonly",
            values=["Operational + CentralHub", "Sparse Coverage"],
            width=28,
        ).pack(side=tk.LEFT, padx=6)
        ttk.Button(bar, text="Load", command=self.on_load_scenario).pack(side=tk.LEFT, padx=4)

        ttk.Button(bar, text="Run Step (Traffic)", command=self.on_run_step).pack(side=tk.LEFT, padx=10)

        self.auto_btn = ttk.Button(bar, text="Start Auto", command=self.on_toggle_auto)
        self.auto_btn.pack(side=tk.LEFT, padx=4)
        ttk.Button(bar, text="Reset Logs", command=self.on_reset_logs).pack(side=tk.LEFT, padx=10)

        ttk.Label(bar, text="Max vars:").pack(side=tk.LEFT, padx=(12, 4))
        self.maxv_var = tk.IntVar(value=self.opt.max_vars)
        ttk.Spinbox(bar, from_=8, to=40, textvariable=self.maxv_var, width=5, command=self.on_update_opt_cfg).pack(side=tk.LEFT)

        ttk.Label(bar, text="NumPy exact <= ").pack(side=tk.LEFT, padx=(12, 4))
        self.numpy_max_var = tk.IntVar(value=self.opt.numpy_exact_max_vars)
        ttk.Spinbox(bar, from_=10, to=22, textvariable=self.numpy_max_var, width=5, command=self.on_update_opt_cfg).pack(side=tk.LEFT)

        ttk.Label(bar, text="Compare solver:").pack(side=tk.LEFT, padx=(16, 4))
        self.solver_var = tk.StringVar(value="Quantum QUBO (QAOA+Fallbacks)")
        ttk.Combobox(
            bar,
            textvariable=self.solver_var,
            state="readonly",
            values=["Quantum QUBO (QAOA+Fallbacks)", "MILP (HiGHS/SciPy)", "MILP (CPLEX if available)"],
            width=28,
        ).pack(side=tk.LEFT)

        ttk.Button(bar, text="Report", command=self.on_show_report).pack(side=tk.LEFT, padx=(12, 0))

    def _build_notebook(self) -> None:
        self.nb = ttk.Notebook(self)
        self.nb.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self.tab_network = ttk.Frame(self.nb)
        self.tab_routing = ttk.Frame(self.nb)
        self.tab_control = ttk.Frame(self.nb)
        self.tab_analytics = ttk.Frame(self.nb)

        self.nb.add(self.tab_network, text="Network")
        self.nb.add(self.tab_routing, text="Routing")
        self.nb.add(self.tab_control, text="Control")
        self.nb.add(self.tab_analytics, text="Analytics")

        self._build_network_tab()
        self._build_routing_tab()
        self._build_control_tab()
        self._build_analytics_tab()

    def _build_statusbar(self) -> None:
        self.status_var = tk.StringVar(value="Ready")
        bar = ttk.Frame(self)
        bar.pack(side=tk.BOTTOM, fill=tk.X)
        ttk.Label(bar, textvariable=self.status_var).pack(side=tk.LEFT, padx=8, pady=4)

    def _build_network_tab(self) -> None:
        left = ttk.Frame(self.tab_network)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=8, pady=8)

        right = ttk.Frame(self.tab_network)
        right.pack(side=tk.RIGHT, fill=tk.Y, padx=8, pady=8)

        self.fig_net = plt.Figure(figsize=(7.6, 5.6))
        self.ax_net = self.fig_net.add_subplot(111)
        self.canvas_net = FigureCanvasTkAgg(self.fig_net, master=left)
        self.canvas_net.get_tk_widget().pack(fill=tk.BOTH, expand=True)

        ttk.Button(right, text="Refresh View", command=self.refresh_all_views).pack(fill=tk.X, pady=4)
        ttk.Button(right, text="Snapshot PNG", command=self.on_snapshot_network).pack(fill=tk.X, pady=4)

        self.net_info = tk.Text(right, height=20, width=52)
        self.net_info.pack(fill=tk.BOTH, expand=True, pady=8)

    def _build_routing_tab(self) -> None:
        top = ttk.Frame(self.tab_routing)
        top.pack(side=tk.TOP, fill=tk.X, padx=8, pady=8)

        ttk.Label(top, text="Source:").pack(side=tk.LEFT)
        self.src_var = tk.StringVar(value="")
        self.dst_var = tk.StringVar(value="")
        self.src_combo = ttk.Combobox(top, textvariable=self.src_var, state="readonly", width=18)
        self.dst_combo = ttk.Combobox(top, textvariable=self.dst_var, state="readonly", width=18)
        self.src_combo.pack(side=tk.LEFT, padx=6)
        ttk.Label(top, text="Destination:").pack(side=tk.LEFT)
        self.dst_combo.pack(side=tk.LEFT, padx=6)

        ttk.Button(top, text="Route (Dijkstra + RL)", command=self.on_route_once).pack(side=tk.LEFT, padx=10)
        ttk.Button(top, text="Route (Compare Solver)", command=self.on_route_compare_solver).pack(side=tk.LEFT, padx=6)

        body = ttk.Frame(self.tab_routing)
        body.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=8, pady=8)

        self.fig_route = plt.Figure(figsize=(8.2, 5.6))
        self.ax_route = self.fig_route.add_subplot(111)
        self.canvas_route = FigureCanvasTkAgg(self.fig_route, master=body)
        self.canvas_route.get_tk_widget().pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        right = ttk.Frame(body)
        right.pack(side=tk.RIGHT, fill=tk.Y, padx=8)

        self.route_text = tk.Text(right, height=28, width=62)
        self.route_text.pack(fill=tk.BOTH, expand=True)

    def _build_control_tab(self) -> None:
        pane = ttk.Frame(self.tab_control)
        pane.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        col1, col2, col3 = ttk.Frame(pane), ttk.Frame(pane), ttk.Frame(pane)
        col1.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=6)
        col2.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=6)
        col3.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=6)

        ttk.Label(col1, text="Node Controls").pack(anchor="w")
        self.node_sel_var = tk.StringVar(value="")
        self.node_combo = ttk.Combobox(col1, textvariable=self.node_sel_var, state="readonly", width=26)
        self.node_combo.pack(fill=tk.X, pady=4)
        ttk.Button(col1, text="Fail Node (Down)", command=self.on_fail_node).pack(fill=tk.X, pady=2)
        ttk.Button(col1, text="Restore Node (Up)", command=self.on_restore_node).pack(fill=tk.X, pady=2)

        ttk.Label(col1, text="Set Node Energy (0..100)").pack(anchor="w", pady=(10, 0))
        self.node_energy_var = tk.DoubleVar(value=80.0)
        ttk.Scale(col1, from_=0, to=100, variable=self.node_energy_var).pack(fill=tk.X, pady=4)
        ttk.Button(col1, text="Apply Energy", command=self.on_apply_node_energy).pack(fill=tk.X, pady=2)

        ttk.Label(col2, text="Edge Controls").pack(anchor="w")
        self.edge_sel_var = tk.StringVar(value="")
        self.edge_combo = ttk.Combobox(col2, textvariable=self.edge_sel_var, state="readonly", width=26)
        self.edge_combo.pack(fill=tk.X, pady=4)
        ttk.Button(col2, text="Fail Edge (Down)", command=self.on_fail_edge).pack(fill=tk.X, pady=2)
        ttk.Button(col2, text="Restore Edge (Up)", command=self.on_restore_edge).pack(fill=tk.X, pady=2)

        ttk.Label(col2, text="Congestion (0..1)").pack(anchor="w", pady=(10, 0))
        self.edge_cong_var = tk.DoubleVar(value=0.15)
        ttk.Scale(col2, from_=0, to=1, variable=self.edge_cong_var).pack(fill=tk.X, pady=4)

        ttk.Label(col2, text="Reliability (0..1)").pack(anchor="w", pady=(6, 0))
        self.edge_rel_var = tk.DoubleVar(value=0.92)
        ttk.Scale(col2, from_=0, to=1, variable=self.edge_rel_var).pack(fill=tk.X, pady=4)

        ttk.Label(col2, text="Latency ms (1..100)").pack(anchor="w", pady=(6, 0))
        self.edge_lat_var = tk.DoubleVar(value=20.0)
        ttk.Scale(col2, from_=1, to=100, variable=self.edge_lat_var).pack(fill=tk.X, pady=4)
        ttk.Button(col2, text="Apply Edge Weights", command=self.on_apply_edge_weights).pack(fill=tk.X, pady=4)

        ttk.Label(col3, text="Outage / Recovery Actions").pack(anchor="w")
        ttk.Button(col3, text="Scenario: Fail CentralHub", command=self.on_fail_centralhub).pack(fill=tk.X, pady=3)

        ttk.Label(col3, text="Traffic Volume (per step)").pack(anchor="w", pady=(12, 0))
        self.traffic_var = tk.IntVar(value=10)
        ttk.Spinbox(col3, from_=2, to=200, textvariable=self.traffic_var, width=8).pack(anchor="w", pady=4)

        self.include_cmp_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(col3, text="Include Compare Solver in Traffic", variable=self.include_cmp_var).pack(anchor="w", pady=8)

        ttk.Button(col3, text="Refresh Views", command=self.refresh_all_views).pack(fill=tk.X, pady=(10, 3))

    def _build_analytics_tab(self) -> None:
        top = ttk.Frame(self.tab_analytics)
        top.pack(side=tk.TOP, fill=tk.X, padx=8, pady=8)
        ttk.Button(top, text="Refresh Analytics", command=self.refresh_analytics).pack(side=tk.LEFT)
        ttk.Button(top, text="Export Logs (CSV)", command=self.on_export_logs).pack(side=tk.LEFT, padx=8)

        body = ttk.Frame(self.tab_analytics)
        body.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=8, pady=8)

        self.fig_ana = plt.Figure(figsize=(8.6, 5.6))
        self.ax_ana = self.fig_ana.add_subplot(111)
        self.canvas_ana = FigureCanvasTkAgg(self.fig_ana, master=body)
        self.canvas_ana.get_tk_widget().pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        right = ttk.Frame(body)
        right.pack(side=tk.RIGHT, fill=tk.Y, padx=8)
        self.metrics_text = tk.Text(right, height=28, width=62)
        self.metrics_text.pack(fill=tk.BOTH, expand=True)

    # ---- report autosave ----

    def _autosave_report_text(self, txt: str) -> str:
        out_dir = app_base_dir()
        path = os.path.join(out_dir, "report.txt")
        safe_write_text(path, txt)
        return path

    def _autosave_startup_report(self) -> None:
        txt = self.report_builder.build(self.current_scenario_name, self.model, self.engine, self.baseline, self.ai, self.opt)
        try:
            path = os.path.join(app_base_dir(), "startup_report.txt")
            safe_write_text(path, txt)
        except Exception:
            pass

    def on_show_report(self) -> None:
        txt = self.report_builder.build(self.current_scenario_name, self.model, self.engine, self.baseline, self.ai, self.opt)

        saved_path = ""
        try:
            saved_path = self._autosave_report_text(txt)
            self.status_var.set(f"Report auto-saved: {saved_path}")
        except Exception as e:
            self.status_var.set("Report auto-save failed")
            messagebox.showwarning("Auto-save failed", str(e))

        win = tk.Toplevel(self)
        win.title("Simulation Report")
        win.geometry("1020x760")

        frame = ttk.Frame(win)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        t = tk.Text(frame, wrap="word")
        t.pack(side=tk.TOP, fill=tk.BOTH, expand=True)
        t.insert(tk.END, txt)

        info = ttk.Label(frame, text=f"Auto-saved to: {saved_path}" if saved_path else "Auto-save: (failed)")
        info.pack(side=tk.TOP, anchor="w", pady=(8, 0))

        btns = ttk.Frame(frame)
        btns.pack(side=tk.BOTTOM, fill=tk.X, pady=(10, 0))

        def copy_clipboard() -> None:
            self.clipboard_clear()
            self.clipboard_append(txt)
            messagebox.showinfo("Copied", "Report copied to clipboard.")

        def save_txt_as() -> None:
            path = filedialog.asksaveasfilename(
                defaultextension=".txt",
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
                initialfile=f"simulation_report_{now_ms()}.txt",
            )
            if not path:
                return
            safe_write_text(path, txt)
            messagebox.showinfo("Saved", f"Saved report:\n{path}")

        ttk.Button(btns, text="Copy", command=copy_clipboard).pack(side=tk.LEFT)
        ttk.Button(btns, text="Save as .txt", command=save_txt_as).pack(side=tk.LEFT, padx=8)
        ttk.Button(btns, text="Close", command=win.destroy).pack(side=tk.RIGHT)

    # ---- actions ----

    def on_update_opt_cfg(self) -> None:
        self.opt.max_vars = int(self.maxv_var.get())
        self.opt.numpy_exact_max_vars = int(self.numpy_max_var.get())

    def load_scenario(self, name: str) -> None:
        self.engine.reset_logs()
        self.current_scenario_name = name
        if name == "Operational + CentralHub":
            self.scenarios.build_operational_city_strip()
        else:
            self.scenarios.build_sparse_coverage()
        self._refresh_endpoint_combos()
        self._refresh_node_edge_combos()
        self.refresh_all_views()
        self.status_var.set(f"Loaded scenario: {name}")

    def on_load_scenario(self) -> None:
        self.load_scenario(self.scenario_var.get())

    def on_toggle_auto(self) -> None:
        self.auto_running = not self.auto_running
        self.auto_btn.configure(text=("Stop Auto" if self.auto_running else "Start Auto"))
        if self.auto_running:
            self._auto_tick()

    def _auto_tick(self) -> None:
        if not self.auto_running:
            return
        self.on_run_step()
        self.after(self.auto_interval_ms, self._auto_tick)

    def _selected_compare_algo(self) -> str:
        v = self.solver_var.get()
        if v.startswith("Quantum"):
            return "quantum_qubo"
        if "CPLEX" in v:
            return "milp_cplex"
        return "milp_highs"

    def on_run_step(self) -> None:
        n = int(self.traffic_var.get())
        compare_algo = self._selected_compare_algo()
        self.engine.run_random_traffic(n_packets=n, include_compare=bool(self.include_cmp_var.get()), compare_algo=compare_algo)
        self.refresh_all_views()
        self.status_var.set(f"Traffic step sent: {n} (compare={'on' if self.include_cmp_var.get() else 'off'})")

    def on_reset_logs(self) -> None:
        self.engine.reset_logs()
        self.refresh_all_views()
        self.status_var.set("Logs reset")

    def _validate_src_dst(self) -> Tuple[str, str]:
        src = self.src_var.get().strip()
        dst = self.dst_var.get().strip()
        if not src or not dst or src == dst:
            raise ValueError("Select distinct source and destination devices.")
        return src, dst

    def on_route_once(self) -> None:
        try:
            src, dst = self._validate_src_dst()
        except ValueError as e:
            messagebox.showwarning("Invalid", str(e))
            return

        payload = f"demo {src}->{dst}".encode()
        self.engine.send_packet(src, dst, "dijkstra", payload)
        self.engine.send_packet(src, dst, "q_learning", payload)

        highlight = self.engine.last_paths.get("q_learning") or self.engine.last_paths.get("dijkstra")
        self._draw_base_graph(self.ax_route, highlight_path=highlight if highlight else None)
        self.ax_route.set_title("Routing View (Highlighted: RL if available else Dijkstra)")
        self.canvas_route.draw_idle()

        self.draw_routing()
        self.refresh_analytics()

    def on_route_compare_solver(self) -> None:
        try:
            src, dst = self._validate_src_dst()
        except ValueError as e:
            messagebox.showwarning("Invalid", str(e))
            return

        algo = self._selected_compare_algo()
        payload = f"compare {algo} {src}->{dst}".encode()
        self.engine.send_packet(src, dst, algo, payload)

        path = self.engine.last_paths.get(algo, [])
        if not path and algo.startswith("milp"):
            path = self.engine.last_paths.get("milp_fallback", [])

        self._draw_base_graph(self.ax_route, highlight_path=path if path else None)
        self.ax_route.set_title(f"Routing View (Highlighted: {algo})")
        self.canvas_route.draw_idle()

        if not path:
            messagebox.showinfo("Solver route", f"No path found.\nInfo: {self.opt.last_info}")

        self.draw_routing()
        self.refresh_analytics()

    def on_fail_node(self) -> None:
        n = self.node_sel_var.get()
        if n:
            self.model.set_node_up(n, False)
            self.refresh_all_views()

    def on_restore_node(self) -> None:
        n = self.node_sel_var.get()
        if n:
            self.model.set_node_up(n, True)
            if float(self.model.g.nodes[n].get("energy", 0.0)) <= 0.0:
                self.model.set_node_energy(n, 40.0)
            self.refresh_all_views()

    def on_apply_node_energy(self) -> None:
        n = self.node_sel_var.get()
        if n:
            self.model.set_node_energy(n, float(self.node_energy_var.get()))
            self.refresh_all_views()

    def _parse_edge_sel(self) -> Optional[Tuple[str, str]]:
        val = self.edge_sel_var.get()
        if "<->" not in val:
            return None
        a, b = [x.strip() for x in val.split("<->")]
        if self.model.g.has_edge(a, b):
            return a, b
        if self.model.g.has_edge(b, a):
            return b, a
        return None

    def on_fail_edge(self) -> None:
        e = self._parse_edge_sel()
        if e:
            self.model.set_edge_up(e[0], e[1], False)
            self.refresh_all_views()

    def on_restore_edge(self) -> None:
        e = self._parse_edge_sel()
        if e:
            self.model.set_edge_up(e[0], e[1], True)
            self.refresh_all_views()

    def on_apply_edge_weights(self) -> None:
        e = self._parse_edge_sel()
        if e:
            self.model.modify_edge(
                e[0],
                e[1],
                latency_ms=float(self.edge_lat_var.get()),
                reliability=float(self.edge_rel_var.get()),
                congestion=float(self.edge_cong_var.get()),
            )
            self.refresh_all_views()

    def on_fail_centralhub(self) -> None:
        self.scenarios.apply_central_failure()
        self.refresh_all_views()

    # ---- views ----

    def refresh_all_views(self) -> None:
        self.draw_network()
        self.draw_routing()
        self.refresh_analytics()
        self.update_network_summary()

    def _refresh_endpoint_combos(self) -> None:
        devices = sorted([n for n, d in self.model.g.nodes(data=True) if d.get("kind") == "device"])
        self.src_combo["values"] = devices
        self.dst_combo["values"] = devices
        if devices:
            self.src_var.set(devices[0])
            self.dst_var.set(devices[-1])

    def _refresh_node_edge_combos(self) -> None:
        nodes = sorted(self.model.nodes())
        edges = sorted([f"{a} <-> {b}" for a, b in self.model.edges()])
        self.node_combo["values"] = nodes
        self.edge_combo["values"] = edges
        if nodes:
            self.node_sel_var.set(nodes[0])
        if edges:
            self.edge_sel_var.set(edges[0])

    def update_network_summary(self) -> None:
        up_nodes = sum(1 for n in self.model.nodes() if self.model.is_node_up(n))
        up_edges = sum(1 for a, b in self.model.edges() if self.model.is_edge_up(a, b))
        energies = [float(self.model.g.nodes[n].get("energy", 0.0)) for n in self.model.nodes()]

        self.net_info.delete("1.0", tk.END)
        self.net_info.insert(tk.END, f"Nodes up: {up_nodes} / {len(self.model.nodes())}\n")
        self.net_info.insert(tk.END, f"Edges up: {up_edges} / {len(self.model.edges())}\n\n")
        if energies:
            self.net_info.insert(tk.END, f"Energy avg: {sum(energies)/len(energies):.1f}\n")
            self.net_info.insert(tk.END, f"Energy min: {min(energies):.1f}\n")
        self.net_info.insert(tk.END, f"\nReport auto-saves to: {os.path.join(app_base_dir(), 'report.txt')}\n")

    def _draw_base_graph(self, ax: Any, highlight_path: Optional[List[str]] = None) -> None:
        ax.clear()
        pos = self.model.pos_dict()

        up_edges = [(a, b) for a, b in self.model.edges() if self.model.is_edge_up(a, b)]
        down_edges = [(a, b) for a, b in self.model.edges() if not self.model.is_edge_up(a, b)]
        nx.draw_networkx_edges(self.model.g, pos, ax=ax, edgelist=up_edges, style="solid", width=1.2)
        nx.draw_networkx_edges(self.model.g, pos, ax=ax, edgelist=down_edges, style="dashed", width=1.0)

        up_nodes = [n for n in self.model.nodes() if self.model.is_node_up(n)]
        down_nodes = [n for n in self.model.nodes() if not self.model.is_node_up(n)]

        def size(n: str) -> float:
            k = self.model.g.nodes[n].get("kind")
            return {"tower": 520, "router": 420, "ap": 320, "device": 220}.get(k, 260)

        nx.draw_networkx_nodes(self.model.g, pos, ax=ax, nodelist=up_nodes, node_size=[size(n) for n in up_nodes], node_shape="o")
        if down_nodes:
            nx.draw_networkx_nodes(self.model.g, pos, ax=ax, nodelist=down_nodes, node_size=[size(n) * 0.7 for n in down_nodes], node_shape="x", linewidths=2.0)

        nx.draw_networkx_labels(self.model.g, pos, ax=ax, font_size=8)

        if highlight_path and len(highlight_path) >= 2:
            path_edges = list(zip(highlight_path[:-1], highlight_path[1:]))
            nx.draw_networkx_edges(self.model.g, pos, ax=ax, edgelist=path_edges, width=3.0)

        ax.set_axis_off()

    def draw_network(self) -> None:
        self._draw_base_graph(self.ax_net, highlight_path=None)
        self.ax_net.set_title("Network View (Up: ○, Down: ×; Down edges: dashed)")
        self.canvas_net.draw_idle()

    def draw_routing(self) -> None:
        self._draw_base_graph(self.ax_route, highlight_path=None)
        self.ax_route.set_title("Routing View")
        self.canvas_route.draw_idle()

        def show_path(k: str) -> str:
            p = self.engine.last_paths.get(k, [])
            return " -> ".join(p) if p else "(none)"

        self.route_text.delete("1.0", tk.END)
        self.route_text.insert(tk.END, "Last computed paths:\n\n")
        for k in ["dijkstra", "q_learning", "quantum_qubo", "milp_highs", "milp_cplex", "milp_fallback"]:
            self.route_text.insert(tk.END, f"{k}: {show_path(k)}\n\n")
        self.route_text.insert(tk.END, f"[Solver info]\n{self.opt.last_info or '(none)'}\n")

    def refresh_analytics(self) -> None:
        algos = ["dijkstra", "q_learning", "quantum_qubo", "milp_highs"]
        metrics = {a: compute_metrics(self.engine.logs, a) for a in algos}

        self.metrics_text.delete("1.0", tk.END)
        self.metrics_text.insert(tk.END, "Metrics (delivered-only averages):\n\n")
        for a in algos:
            self.metrics_text.insert(tk.END, f"{a}:\n{metrics[a]}\n\n")
        self.metrics_text.insert(tk.END, f"RL epsilon: {self.ai.epsilon:.3f}\n")
        if self.opt.last_info:
            self.metrics_text.insert(tk.END, f"Solver info: {self.opt.last_info}\n")

        self.ax_ana.clear()
        labels = ["delivery_ratio", "avg_latency_ms", "avg_hops", "avg_cost"]
        x = list(range(len(labels)))
        width = 0.2
        offsets = [-1.5 * width, -0.5 * width, 0.5 * width, 1.5 * width]

        for algo, off in zip(algos, offsets):
            vals = [metrics[algo][k] for k in labels]
            self.ax_ana.bar([i + off for i in x], vals, width, label=algo)

        self.ax_ana.set_xticks(x)
        self.ax_ana.set_xticklabels(labels, rotation=20, ha="right")
        self.ax_ana.set_title("Algorithm Comparison (primary)")
        self.ax_ana.legend()
        self.canvas_ana.draw_idle()

    def on_snapshot_network(self) -> None:
        fname = os.path.join(app_base_dir(), f"network_snapshot_{now_ms()}.png")
        self.fig_net.savefig(fname, dpi=160)
        messagebox.showinfo("Saved", f"Saved snapshot:\n{fname}")

    def on_export_logs(self) -> None:
        if not self.engine.logs:
            messagebox.showinfo("No logs", "No packet logs to export.")
            return
        fname = os.path.join(app_base_dir(), f"packet_logs_{now_ms()}.csv")
        with open(fname, "w", encoding="utf-8") as f:
            f.write("ts_ms,algo,src,dst,delivered,dropped_reason,hops,latency_ms,cost,path\n")
            for r in self.engine.logs:
                f.write(
                    f"{r.ts_ms},{r.algo},{r.src},{r.dst},{int(r.delivered)},"
                    f"{r.dropped_reason},{r.hops},{r.latency_ms:.3f},{r.cost:.3f},\"{r.path}\"\n"
                )
        messagebox.showinfo("Exported", f"Saved:\n{fname}")


def main() -> None:
    app = OutageSimGUI()
    app.geometry("1400x860")
    app.mainloop()


if __name__ == "__main__":
    main()