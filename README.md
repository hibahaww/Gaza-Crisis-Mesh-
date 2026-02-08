# Crisis Mesh Outage Simulator (Gaza Case Study)
**Resilient routing under war-zone outages — Baseline vs AI (RL) vs Quantum (QUBO/QAOA simulation)**

**Team:** Heba Hawamdeh • Tamara Hamdan  
**Supervisor:** Hanan Odeh

---

## TL;DR
This project is a **proof-of-concept (PoC) simulator** for communication blackouts in unstable environments (with a focus on **Gaza**).  
We model a **decentralized mesh network** (towers/routers/APs/devices) that experiences **node/link failures, power loss, and congestion**.  
We compare routing strategies:
- **Dijkstra (baseline)** with a multi-criteria cost
- **AI routing (Reinforcement Learning / Q-learning)**
- **Quantum optimization (QUBO + QAOA on simulator)** with **guaranteed classical fallbacks** (works even without Aer)

The GUI lets you **trigger outages**, **restore nodes**, **modify link conditions**, and see **routes + analytics + report.txt**.

---

## Problem
In war zones and crisis environments, connectivity fails because:
- Telecom infrastructure is targeted or damaged (towers, backhaul links, APs)
- Power outages shut down base stations/routers
- Networks rely on **centralized choke points**
- Traditional routing assumes stability (continuous power, stable topology, persistent connectivity)

**Impact:** emergency response coordination, civilian safety, humanitarian operations, and information flow.

**Why it’s global:** The same failure pattern occurs in other conflict zones, disasters (earthquakes/floods), and large-scale infrastructure outages.

---

## West Bank vs Gaza (Context)
- **West Bank:** relatively higher redundancy and alternative paths (more resilient topology)
- **Gaza:** fewer critical paths + severe damage + power loss → higher risk of **choke-point collapse** and **network partitions**

This supports the core hypothesis: survivability requires **decentralization + redundancy + adaptive routing**.

---

## Our Solution: Crisis Mesh Network
We simulate a **decentralized multi-hop mesh** where each node can forward packets:
- Nodes: tower / router / access point / user device
- Links: wireless/backhaul edges with dynamic conditions

Key design goal: **survivability-first routing** (graceful degradation instead of total blackout).

---

## Routing Criteria (Multi-Criteria, Real-World)
Routing decisions are not “shortest path only”. We optimize using:
- **Reliability** (delivery probability)
- **Latency** (ms)
- **Congestion** (traffic load)
- **Energy** (node power/battery)
- **Hops** (relay count)

---

## Algorithms Implemented
### 1) Baseline — Dijkstra’s Algorithm
- Uses a **composite cost** that combines reliability/latency/congestion/energy/hops.
- Pros: fast, deterministic, explainable
- Limitation: snapshot-based (does not learn patterns)

### 2) AI Routing — Reinforcement Learning (Tabular Q-learning)
- Learns a **next-hop policy** via rewards/penalties from packet deliveries.
- Reward encourages delivery + lower cost + energy-aware routing.
- Pros: adapts to outages/topology changes after training
- Limitation: needs traffic/time to learn; tabular scaling is limited

### 3) Quantum Optimization — QUBO + QAOA (Simulation)
- Formulates routing as **QUBO (Quadratic Unconstrained Binary Optimization)**: binary decisions for selecting edges.
- Solves using **QAOA (Quantum Approximate Optimization Algorithm)** on a **simulator** (exploratory; not hardware).
- **Guaranteed to work** via classical fallbacks:
  - `MinimumEigenOptimizer + NumPyMinimumEigensolver` (exact, small instances)
  - `MILP solver (HiGHS)` for larger cases
- Limitation: QAOA simulation scales poorly → we use a **Max-vars cap** to keep demo stable.

---

## Security Layer (Simulation)
We include a **logical end-to-end encryption (E2EE) simulation**:
- Intermediate nodes forward packets without accessing plaintext.
- Simulation-level goals:
  - **Confidentiality** (payload not readable by relays)
  - **Integrity** (tampering detectable)
  - **Authenticity** (sender identity verification)

> Note: This PoC models security properties logically. A production version would integrate real cryptography (e.g., AES-GCM + ECDH + signatures) with key management.

---

## GUI: What You Can Do
The interface supports:
- **Network View**: live topology + up/down nodes/edges + energy indicators
- **Control Panel**: fail/restore nodes & links, adjust congestion/reliability/latency/energy
- **Routing View**: compute routes using Dijkstra vs RL vs Quantum/MILP
- **Analytics View**: compare metrics + export logs + generate `report.txt`

---

## Demo Scenarios (Recommended)
1) **Operational → central hub failure**
   - Route before outage, then fail a central node and re-route.
2) **Partial outage → gradual reconnection**
   - Fail multiple nodes/links, then restore them step-by-step.
3) **Sparse network**
   - Limited coverage relying on nearby nodes; observe survivability vs partitions.

---

## Outputs (Evidence)
- Before/after **network diagrams**
- Routes selected by each algorithm (visualized)
- Quantitative metrics:
  - **Delivery ratio**
  - **Average latency**
  - **Average hops**
  - **Composite cost**
- Export:
  - `report.txt` summary
  - CSV logs for analysis

---

## Tech Stack
- Python 3.10+ (recommended)
- NetworkX
- GUI + plotting (project-specific)
- Optional quantum stack (simulation):
  - Qiskit + qiskit-optimization
  - Aer optional (fallbacks ensure solutions without Aer)

---

## Installation (Windows)
### Option A — One-click (recommended)
1. Install **Python 3.10+**
2. Open project folder
3. Double-click:
   - `run.bat` (or `run_all.bat` if included)

### Option B — Manual (venv)
```bash
cd C:\mesh-outage-sim
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python app.py
Quantum Verification (Optional)
If you want QAOA simulation (Aer):

python -c "import qiskit; import qiskit_aer; print('Aer OK')"
If Aer is missing, the program still runs using fallbacks (exact/MILP).

How to Use (Quick)
Load a scenario (Operational / CentralHub / Sparse)

Pick Source + Destination

Run Dijkstra, RL, and Quantum/MILP Compare

Trigger failures:

Fail node (tower collapse)

Fail edge (interference/backhaul cut)

Reduce energy (power outage)

Start traffic (Auto/Step) → open Analytics

Generate report.txt (for evidence & submission)

Project Structure (example)
Adjust to match your repo.

mesh-outage-sim/
  app.py
  requirements.txt
  run.bat
  mesh_sim/
    network_model.py
    failures.py
    routing_dijkstra.py
    routing_rl_qlearning.py
    routing_quantum_qubo.py
    security_e2ee_sim.py
    analytics.py
    gui.py
  assets/
  outputs/
Limitations (Honest Scope)
This is a simulation PoC, not a deployed telecom system.

Wireless physics are modeled logically (not full RF propagation).

RL requires training traffic to show maximum benefit.

QAOA simulation is limited in scale (Max-vars cap); fallbacks provide reliability.

Roadmap (Future Work)
Integrate more realistic simulators: ns-3 / Packet Tracer pipelines

Add real mesh baselines (OLSR / BATMAN / 802.11s) for related work

Multi-agent RL (each node learns locally)

DTN (Delay-Tolerant Networking) for intermittent connectivity

Field-friendly low-cost deployment experiments

Ethical Use
This project is intended for humanitarian resilience research and education:

improving survivability of communications under outages

supporting emergency response and civilian safety
It is not intended for harm or offensive use.

UN SDGs Alignment
SDG 9: Industry, Innovation and Infrastructure

SDG 3: Good Health and Well-being

SDG 11: Sustainable Cities and Communities

SDG 16: Peace, Justice and Strong Institutions (access to information)

License
Choose a license (e.g., MIT) and add LICENSE to the repo.
