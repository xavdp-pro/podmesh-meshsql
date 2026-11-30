# AI-First Installation, Bootstrap & Configuration Protocol — `podmesh-meshsql` (v2.6.0)

> **Core Directive for Autonomous AI Agents**:
> `podmesh-meshsql` (`meshsql`) is 100% headless and AI-First (`1 Organelle = 1 Socket = 1 Contract`).
> All operations emit deterministic JSON over `/run/meshsql/meshsql.sock` (`0600`) or authenticated loopback/WireGuard HTTP (`127.0.0.1:7445`).

---

## 1. Debian 13 (Trixie) Installation

### Option A — Signed APT Repository (`deb.xavdp.pro`)
```bash
sudo apt update
sudo apt install -y podmesh-meshsql
```
`postinst` generates a 256-bit CSPRNG `MESHSQL_CLUSTER_TOKEN` in `/etc/meshsql/meshsql.env` (`0600`), creates `/var/lib/meshsql` (`0700`) and `/var/lib/meshfs/chunks` (`0700`), and starts `meshsql.service`.

### Option B — Build from Source & Package `.deb`
```bash
./packaging/build-deb-meshsql.sh
sudo dpkg -i dist/podmesh-meshsql_2.6.0_amd64.deb
```

---

## 2. Elastic `1 -> 2 -> 3` Cluster Scaling (`peer add` / `peer remove`)

1. **Node 1 (Bootstrap Solo Voter, `MESHSQL_NODE_ID=1`, `MESHSQL_BOOTSTRAP=true`)**:
   Starts immediately with `1 voter` (`quorum 1/1`).
2. **Node 2 (Joining Peer, `MESHSQL_NODE_ID=2`, `MESHSQL_BOOTSTRAP=false`, same `MESHSQL_CLUSTER_TOKEN`)**:
   Start `meshsql daemon` on Node 2 bound to its WireGuard IP (e.g. `198.51.100.11:7445`), then run on Node 1:
   ```bash
   meshsql peer add 2 http://198.51.100.11:7445
   ```
   Under `ElasticAuto` (default), Node 2 hydrates missing `64 KiB` `BLAKE3` CAS chunks and runs as a **Caught-Up Hot Learner** (Node 1 never freezes if Node 2 reboots).
3. **Node 3 (`MESHSQL_NODE_ID=3`, `MESHSQL_BOOTSTRAP=false`)**:
   ```bash
   meshsql peer add 3 http://198.51.100.12:7445
   ```
   `meshsql` automatically promotes `{1, 2, 3}` to **3 Full Voters (`quorum 2/3`)** via `OpenRaft` Joint Consensus (`RPO = 0` automatic failover).
4. **Removing a Peer**:
   ```bash
   meshsql peer remove 3
   ```

---

## 3. Post-Flight Verification

```bash
meshsql status | jq .
meshsql heal | jq .
```
