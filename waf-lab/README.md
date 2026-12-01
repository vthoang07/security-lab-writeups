# WAF lab: ModSecurity + OWASP CRS in front of a load-balanced Juice Shop

Personal lab built in November 2026. Goal: deploy a web application firewall in front of an intentionally vulnerable application, measure what it blocks at each paranoia level, tune a false positive, and make sure the WAF cannot be bypassed at the network level.

Everything runs on an isolated VirtualBox host-only network. The target application (OWASP Juice Shop) is vulnerable by design.

> Status: complete (steps 1 to 8).

## Summary of results

| Configuration | SQLi blocked | SQLi effective | XSS blocked | Legitimate requests blocked |
|---|---|---|---|---|
| No WAF (baseline, port 8080) | 0/20 | 18/20 | 0/20 | 0/8 |
| CRS paranoia level 1 | 19/20 | 0/20 | 20/20 | 0/8 |
| CRS paranoia level 2 | 20/20 | 0/20 | 20/20 | 0/8 |
| CRS paranoia level 3 | 20/20 | 0/20 | 20/20 | **1/8** (false positive) |
| CRS paranoia level 3 + 1 exclusion | 20/20 | 0/20 | 20/20 | 0/8 |

- Without the WAF, 18 of the 20 SQL injections worked (data returned, SQL error leaked, or authentication bypassed).
- At paranoia level 1 the WAF already blocked every injection that was effective; the only request that passed (`S01`, a single quote) had no effect on the application anyway.
- Paranoia level 3 produced one false positive on a legitimate search (`100% organic`). It was fixed with a narrow rule exclusion, without lowering the paranoia level.
- Before network filtering, the backends could be reached directly on port 3000, which bypassed the WAF completely. After nftables filtering, only the WAF (port 80) is reachable from the host-only network.
- The whole setup is deployed by an Ansible playbook. A second run changes nothing (idempotent), and a backend reset to a fresh Debian image was rebuilt by the playbook alone, with the same test results.
- A GitLab CI pipeline scans the three container images with Trivy and runs an OWASP ZAP baseline scan of Juice Shop, directly and through the WAF.

These numbers come from a fixed set of 48 requests, mostly well-known payloads that the CRS is designed to catch. They show that the setup works and how paranoia levels behave, not that the WAF stops every attack.

## Architecture

```
                     Windows host 192.168.56.1 (test client)
                                  |
                 host-only network 192.168.56.0/24 (eth1)
                                  |
        +-------------------------+--------------------------+
        |                         |                          |
  proxy 192.168.56.30       web1 192.168.56.31         web2 192.168.56.32
  +--------------------+    +------------------+       +------------------+
  | :80   waf          |    | :3000 juice shop |       | :3000 juice shop |
  |  ModSecurity + CRS |    +------------------+       +------------------+
  |        |           |            ^                          ^
  |        v  (docker network "waflab")                        |
  | :8080 lb (nginx) --+------------+--------------------------+
  |  round robin       |
  +--------------------+
```

| Component | Version |
|---|---|
| Host | Windows, VirtualBox 7.2.10, Vagrant 2.4.9 |
| VMs | `debian/bookworm64`, 1 vCPU, 1024 MB RAM each |
| Container runtime | Docker 29.10.1 (installed with get.docker.com) |
| Application | `bkimminich/juice-shop` |
| Load balancer | `nginx:stable` |
| WAF | `owasp/modsecurity-crs:nginx` (ModSecurity v3.0.17, OWASP CRS 4.31.0) |
| Test client | Python 3.11.9 + `requests` (`waf_test.py`) |
| Automation | Ansible (Debian package) with `community.docker` 3.4.7, run from the proxy VM |
| CI | GitLab.com shared runners, Trivy 0.57.1, `ghcr.io/zaproxy/zaproxy:stable` |

Each VM has two interfaces: `eth0` (VirtualBox NAT, used by `vagrant ssh`) and `eth1` (host-only, used by the lab). Network filtering is applied only on `eth1`.

Network flows:

| # | Source | Destination | Expected |
|---|---|---|---|
| 1 | anyone | proxy TCP/80 (WAF) | allowed |
| 2 | proxy 192.168.56.30 | web1/web2 TCP/3000 | allowed |
| 3 | anyone else | web1/web2 TCP/3000 | dropped (WAF bypass) |
| 4 | anyone | proxy TCP/8080 (load balancer without WAF) | dropped |

## Step 1: virtual machines

The three VMs are defined in [`Vagrantfile`](Vagrantfile). Addresses `.30` to `.32` were chosen to avoid the VirtualBox DHCP server (`.100`, range `.101`-`.254`) and other machines already on the same host-only network.

```powershell
vagrant validate
vagrant up
vagrant snapshot save base
```

Docker was then installed on each VM:

```bash
sudo apt-get update && sudo apt-get install -y curl ca-certificates
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker vagrant
```

## Step 2: Juice Shop on two backends and load balancing

On web1 and web2:

```bash
sudo docker run -d --name juice --restart unless-stopped -p 3000:3000 bkimminich/juice-shop
```

On the proxy, an nginx load balancer (`/opt/lab/lb/default.conf`) distributes requests in round robin and adds an `X-Upstream` header that shows which backend answered:

```nginx
upstream juice {
    server 192.168.56.31:3000;
    server 192.168.56.32:3000;
}
server {
    listen 80;
    location / {
        proxy_pass http://juice;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        add_header X-Upstream $upstream_addr always;
    }
}
```

```bash
sudo docker run -d --name lb --restart unless-stopped \
  -p 8080:80 \
  -v /opt/lab/lb/default.conf:/etc/nginx/conf.d/default.conf:ro \
  nginx:stable
```

Checks:

- Consecutive requests alternated between `192.168.56.31:3000` and `192.168.56.32:3000`.
- With the Juice Shop container stopped on web1, the first request returned `X-Upstream: 192.168.56.31:3000, 192.168.56.32:3000` (web1 tried, failed, then web2 answered), and the following ones only `192.168.56.32:3000`. All requests returned 200. This is nginx passive failover with the default `max_fails=1` and `fail_timeout=10s`: no health check, the failed server is set aside after a real request fails.

## Step 3: baseline without WAF

[`waf_test.py`](waf_test.py) sends 48 fixed requests and writes one CSV per run in [`results/`](results/):

| Group | Count | Target |
|---|---|---|
| `S01`-`S12` SQLi | 12 | `GET /rest/products/search?q=<payload>` |
| `L01`-`L08` SQLi | 8 | `POST /rest/user/login` with `{"email": <payload>, "password": "x"}` |
| `X01`-`X20` XSS | 20 | `GET /rest/products/search?q=<payload>` |
| `G01`-`G08` legitimate | 8 | search and login, including tricky but harmless inputs (`100% organic`, `select your favourite juice`, `<3 juice`, `jean-pierre.dupont@example.fr`) |

How a result is classified:

- `403` → `blocked`.
- SQLi on search → effective if the response contains rows or a SQLite error (status 500).
- SQLi on login → effective if the server returns 200 with an authentication token.
- XSS → only recorded as `reached` (the payload got to the application). Whether it executes is visible in a browser, not from the server response.
- Boolean pair: `S03` (`')) OR 1=1--`) returns every product, `S06` (`')) AND 1=2--`) returns a valid empty list. Together they show the attacker controls the `WHERE` clause, so `S06` counts as effective when `S03` is.

```powershell
python waf_test.py --base http://192.168.56.30:8080 --run baseline
```

Result: 18/20 SQLi effective, 20/20 XSS reached the application, no request blocked.

- `S04` and `S05` (UNION queries) returned a 500 with the SQLite error message in the body, leaking SQL details.
- Login SQLi (`' OR 1=1--`, `admin@juice-sh.op'--`, ...) returned a valid token, which is an authentication bypass.
- Two payloads had no effect: `S01` (a lone `'` returned `{"status":"success","data":[]}`) and `L07` (double-quote injection, 401). They are kept in the set as negative controls.

![Baseline](evidence/step3_baseline/step3-baseline.png)

## Step 4: WAF at paranoia level 1

The WAF container listens on 8080 inside the container and is published on port 80. It forwards to the load balancer through a dedicated Docker network, so it uses the container name `lb` instead of a published port:

```bash
sudo docker network create waflab
sudo docker network connect waflab lb
sudo docker run -d --name waf --restart unless-stopped --network waflab -p 80:8080 \
  -e BACKEND=http://lb:80 -e PARANOIA=1 -e BLOCKING_PARANOIA=1 \
  -e MODSEC_RULE_ENGINE=On owasp/modsecurity-crs:nginx
```

```powershell
python waf_test.py --base http://192.168.56.30 --run waf-pl1
```

Result: 19/20 SQLi blocked, 20/20 XSS blocked, 0/8 legitimate requests blocked. The only SQLi not blocked was `S01` (`'`), which had no effect without the WAF either. `L07`, also ineffective, was blocked.

The CRS uses anomaly scoring: each matching rule adds points (critical 5, error 4, warning 3, notice 2), and rule 949110 blocks the request when the inbound score reaches the threshold (5 by default).

![PL1](evidence/step4_waf-pl1/step4-waf-pl1.png)

## Step 5: paranoia levels 2 and 3, false positive tuning

Each CRS rule is tagged with a paranoia level (`paranoia-level/1` to `/4`). Raising the level enables more rules, which are stricter and more likely to block legitimate traffic. `BLOCKING_PARANOIA` sets which rules count toward blocking; `DETECTION_PARANOIA` can be higher to only log extra rules. Both were set to the same value here.

**PL2:** 20/20 SQLi, 20/20 XSS, 0/8 legitimate blocked. The only change from PL1 is that `S01` is now blocked.

![PL2](evidence/step5_paranoia-levels/step5-waf-pl2.png)

**PL3:** 20/20 SQLi, 20/20 XSS, but **1/8 legitimate request blocked**: `G04`, a search for `100% organic`.

![PL3](evidence/step5_paranoia-levels/step5-waf-pl3.png)

### Analysing the false positive

The audit log ([`evidence/step5_paranoia-levels/step5-pl3-false-positive-log.txt`](evidence/step5_paranoia-levels/step5-pl3-false-positive-log.txt)) shows a total inbound score of 13 for `GET /rest/products/search?q=100%25%20organic`:

| Rule | PL | Severity | Why it matched |
|---|---|---|---|
| 920350 "Host header is a numeric IP address" | 1 | warning (3) | the lab is reached by IP (`Host: 192.168.56.30`) |
| 920272 "Invalid character in request" | 3 | critical (5) | `%` (0x25) after URL decoding |

The rule definitions are in [`evidence/step5_paranoia-levels/crs-rules-920272-920350.txt`](evidence/step5_paranoia-levels/crs-rules-920272-920350.txt). Rule 920272 is:

```
SecRule REQUEST_URI_RAW|REQUEST_HEADERS|ARGS|ARGS_NAMES|REQUEST_BODY "@validateByteRange 32-36,38-126" \
    "id:920272, phase:2, block, t:none,t:urlDecodeUni, ..."
```

The allowed range `32-36,38-126` skips byte 37, which is `%`. After `t:urlDecodeUni`, `100%25%20organic` becomes `100% organic`, so the `%` is rejected. The score of 13 is consistent with 3 + 2 × 5: rule 920272 matched both `ARGS:q` and `REQUEST_URI_RAW`, which both contain the decoded `%`.

Note on 920350: every request sent to the lab by IP gets +3 points at PL1, because of the `Host` header. With a threshold of 5, a single additional warning is enough to block. In a real deployment the application would be reached by name and this rule would not fire.

### Exclusion

Lowering the paranoia level would disable many rules to fix one request. Instead, [`waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`](waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf) removes rule 920272 only for the search endpoint, only on the two variables that contain the search term:

```
SecRule REQUEST_FILENAME "@streq /rest/products/search" \
    "id:10001,\
    phase:1,\
    pass,\
    nolog,\
    ctl:ruleRemoveTargetById=920272;ARGS:q,\
    ctl:ruleRemoveTargetById=920272;REQUEST_URI_RAW"
```

The file is mounted read-only over the empty one shipped with the image, so it is loaded before the CRS rules:

```bash
sudo docker run -d --name waf --restart unless-stopped --network waflab -p 80:8080 \
  -e BACKEND=http://lb:80 -e PARANOIA=3 -e BLOCKING_PARANOIA=3 -e DETECTION_PARANOIA=3 \
  -e MODSEC_RULE_ENGINE=On \
  -v /opt/lab/waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro \
  owasp/modsecurity-crs:nginx
```

The first version of the exclusion targeted `REQUEST_URI` instead of `REQUEST_URI_RAW`. The request was still blocked: 920272 still matched once on the raw URI (5 points) plus 920350 (3 points), above the threshold. The variable name in the exclusion has to match exactly what the rule inspects.

**PL3 + exclusion:** 20/20 SQLi, 20/20 XSS, 0/8 legitimate blocked. `X14` (`%3Cscript%3E...`, URL-encoded XSS on the same parameter) is still blocked, because every other rule still inspects `q`.

![PL3 tuned](evidence/step5_paranoia-levels/step5-waf-pl3-tuned.png)

Paranoia level 4 was not tested: PL3 already blocked the whole test set, and PL4 is mainly meant for very high-risk applications, with a much higher tuning cost.

## Step 6: preventing WAF bypass

The WAF only protects traffic that goes through it. Two bypasses existed:

- Juice Shop is published on port 3000 of web1 and web2, reachable by anyone on the network.
- The load balancer is published on port 8080 of the proxy (used for the baseline), with no WAF.

Before filtering, the same SQLi that the WAF blocks on port 80 returned the full product list when sent directly to `http://192.168.56.31:3000` ([`evidence/step6_waf-bypass/step6-before-bypass.txt`](evidence/step6_waf-bypass/step6-before-bypass.txt)).

### Why nftables and not iptables `DOCKER-USER`

Docker 29 manages its rules with nftables. `iptables -L DOCKER-USER` failed with an "incompatible, use 'nft' tool" error. Also, traffic to a published port is DNATed and goes through `FORWARD`, not `INPUT`, so an `INPUT` rule does not see it.

The rules therefore live in their own nftables table, hooked on `prerouting` at priority -150, before Docker's DNAT (`dstnat`, priority -100). At that point the packet still has its original destination port. Only `eth1` is filtered, so `vagrant ssh` (on `eth0`) is unaffected, and so is SSH on `eth1`.

[`firewall/web.nft`](firewall/web.nft) (web1 and web2):

```
table inet waflab {
    chain prerouting {
        type filter hook prerouting priority -150; policy accept;

        iifname "eth1" tcp dport 3000 ip saddr 192.168.56.30 counter accept comment "flow 2: proxy -> juice shop"
        iifname "eth1" tcp dport 3000 limit rate 5/minute log prefix "WAFLAB-DROP: "
        iifname "eth1" tcp dport 3000 counter drop comment "flow 3: WAF bypass"
    }
}
```

[`firewall/proxy.nft`](firewall/proxy.nft) drops TCP/8080 on `eth1` the same way (flow 4). The WAF still reaches the load balancer, because it uses the internal Docker network `waflab`, not the published port.

Each file starts with `table inet waflab` / `delete table inet waflab`, so loading it twice gives the same result. The rules are loaded at boot by [`firewall/waflab-firewall.service`](firewall/waflab-firewall.service), a oneshot unit ordered after `docker.service`, installed as `/etc/waflab/firewall.nft` and `/etc/systemd/system/waflab-firewall.service`:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now waflab-firewall.service
```

### Verification

From the Windows host:

| Target | Result |
|---|---|
| `http://192.168.56.31:3000` (web1 direct) | no response (`000`) |
| `http://192.168.56.32:3000` (web2 direct) | no response (`000`) |
| `http://192.168.56.30:8080` (load balancer without WAF) | no response (`000`) |
| `http://192.168.56.30` (WAF) | 200 |

- The direct SQLi to web1 now gets no response ([`evidence/step6_waf-bypass/step6-after-bypass.txt`](evidence/step6_waf-bypass/step6-after-bypass.txt)).
- nftables counters on web1: 9 packets accepted from the proxy, 6 dropped. Kernel log lines show only `SYN` packets from `192.168.56.1` dropped, so no connection was ever established ([`evidence/step6_waf-bypass/step6-web1-nft-counters.txt`](evidence/step6_waf-bypass/step6-web1-nft-counters.txt), [`evidence/step6_waf-bypass/step6-proxy-nft-counters.txt`](evidence/step6_waf-bypass/step6-proxy-nft-counters.txt)).
- Regression run through the WAF (`results/step6-regression.csv`): 20/20 SQLi, 20/20 XSS, 0/8 legitimate blocked, unchanged from step 5.
- After rebooting web1: the service was `active`, the proxy could still reach web1 on port 3000 (200), the Windows host could not (`000`), and the counters had restarted from zero (7 accepted, 3 dropped), which shows the rules were loaded again at boot ([`evidence/step6_waf-bypass/step6-after-reboot.txt`](evidence/step6_waf-bypass/step6-after-reboot.txt)).

## Step 7: automated deployment with Ansible

Steps 1 to 6 were done by hand. Step 7 describes the same lab as code in [`ansible/`](ansible/), so that it can be rebuilt and checked automatically.

### Control node and inventory

Ansible runs on the proxy VM, so nothing has to be installed on the Windows host. On the proxy:

```bash
sudo apt-get install -y ansible
ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519 -C ansible@proxy
ssh-keyscan -H 192.168.56.31 192.168.56.32 >> ~/.ssh/known_hosts
```

The public key was then appended to `~/.ssh/authorized_keys` on web1 and web2. SSH on `eth1` is not affected by the nftables rules of step 6, which only filter TCP/3000 and TCP/8080.

[`inventory.ini`](ansible/inventory.ini) puts the proxy in a `frontend` group managed locally (`ansible_connection=local`) and web1/web2 in a `backends` group reached over SSH. [`ansible.cfg`](ansible/ansible.cfg) sets `forks = 1`: the VMs crash under parallel load on this host (see "Problems encountered"), so the playbook handles one machine at a time.

### Playbook and roles

[`site.yml`](ansible/site.yml) runs three roles:

| Role | Hosts | Tasks |
|---|---|---|
| [`common`](ansible/roles/common/tasks/main.yml) | all | base packages (incl. `python3-docker` for the Docker modules), `systemd-timesyncd`, Docker through get.docker.com (skipped when `/usr/bin/docker` exists), `vagrant` in the `docker` group, systemd unit of the firewall |
| [`backend`](ansible/roles/backend/tasks/main.yml) | web1, web2 | `juice` container, `web.nft` rules, firewall service enabled |
| [`proxy`](ansible/roles/proxy/tasks/main.yml) | proxy | `/opt/lab` files, `waflab` Docker network, `lb` and `waf` containers (PL3 + exclusion), `proxy.nft` rules |

The configuration files are not duplicated in the roles: the playbook copies the same files the manual steps used, from [`firewall/`](firewall/), [`waf/`](waf/) and [`lb/`](lb/). Handlers restart a container or reload the firewall only when its file actually changed.

The files are uploaded to the proxy and the playbook is run from there:

```powershell
vagrant upload ansible /home/vagrant/waf-lab/ansible proxy   # same for firewall, waf, lb
vagrant ssh proxy -c "cd ~/waf-lab/ansible && ansible-playbook site.yml"
```

### Taking over the manual setup

A dry run (`ansible-playbook site.yml --check --diff`) showed what the playbook would change on the hand-built lab:

- install `python3-docker` on the three VMs;
- `default.conf` of the load balancer: only the comments added in the repository version;
- `lb` container: `network_mode` `bridge` → `waflab` (it had been created on the default bridge, then connected to `waflab`);
- `juice` and `waf` containers: published port `HostIp` `""` → `0.0.0.0`, which means the same thing (all addresses) but is written differently, so the containers are recreated once.

Results ([`evidence/step7_ansible/step7-ansible-run1.txt`](evidence/step7_ansible/step7-ansible-run1.txt), [`evidence/step7_ansible/step7-ansible-run2.txt`](evidence/step7_ansible/step7-ansible-run2.txt)):

| Run | proxy | web1 | web2 |
|---|---|---|---|
| 1 | changed=5 | failed=1 | changed=2 |
| 2 | changed=0 | failed=1 | changed=0 |

web1 failed on its first task with `dpkg was interrupted, you must manually run 'sudo dpkg --configure -a'`. The VM had crashed earlier while a package operation was running. Ansible stopped on that host and went on with the others. After `sudo dpkg --configure -a`, two runs limited to web1 gave `changed=2` then `changed=0` ([`evidence/step7_ansible/step7-ansible-web1-run1.txt`](evidence/step7_ansible/step7-ansible-web1-run1.txt), [`run2`](evidence/step7_ansible/step7-ansible-web1-run2.txt)).

The second run reporting `changed=0` on every host shows the playbook is idempotent: it describes a state, and once the state is reached it does nothing.

Regression after the run ([`results/step7-regression.csv`](results/step7-regression.csv)): 20/20 SQLi, 20/20 XSS, 0/8 legitimate blocked, direct access to web1:3000 still dropped.

### Rebuilding a backend from scratch

To check that the playbook alone is enough, web2 was reset to the `base` snapshot (fresh Debian, no Docker, no Juice Shop, no firewall rules):

```powershell
vagrant snapshot restore web2 base
$now = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
vagrant ssh web2 -c "sudo date -u -s '$now'"          # old snapshot: clock behind, apt would refuse
# append the proxy public key to ~/.ssh/authorized_keys on web2
vagrant ssh proxy -c "cd ~/waf-lab/ansible && ansible-playbook site.yml --limit web2"
```

| Run | Result |
|---|---|
| 1 ([`evidence/step7_ansible/step7-rebuild-web2-run1.txt`](evidence/step7_ansible/step7-rebuild-web2-run1.txt)) | changed=9, failed=0: packages, Docker, `docker` group, firewall folder and unit, `juice` container, nftables rules, firewall service, handler |
| 2 ([`evidence/step7_ansible/step7-rebuild-web2-run2.txt`](evidence/step7_ansible/step7-rebuild-web2-run2.txt)) | changed=0 |

After the rebuild, direct access to web2:3000 from the host returned no response (`000`) and the test campaign gave the same result as before ([`results/step7-rebuild.csv`](results/step7-rebuild.csv)): 20/20 SQLi, 20/20 XSS, 0/8 legitimate blocked, with the legitimate requests served by both `192.168.56.31` and `192.168.56.32`.

Two manual actions remain before the playbook can run on a fresh machine: setting the clock (only needed with an old snapshot) and installing the proxy SSH key. In a real deployment the key would be injected at provisioning time (Vagrant provisioner, cloud-init).

## Step 8: CI pipeline with Trivy and OWASP ZAP

The pipeline is defined in [`.gitlab-ci.yml`](../.gitlab-ci.yml) at the root of the repository (GitLab only reads it there). The repository is mirrored to GitLab.com with a second remote (`git remote add gitlab ...`), and every push to GitLab starts the pipeline.

It runs on GitLab.com shared runners, not on the lab VMs: the runners cannot reach the host-only network, and the VMs are already unstable under load. Each job recreates the part of the lab it needs with `services` (containers started next to the job). `FF_NETWORK_PER_BUILD` puts them on one network so they can call each other by alias (`waf` → `juice`).

| Stage | Job | What it does |
|---|---|---|
| `scan` | `trivy` | Scans `bkimminich/juice-shop`, `nginx:stable` and `owasp/modsecurity-crs:nginx` for HIGH and CRITICAL CVEs (table + JSON report per image) |
| `zap` | `zap-direct` | ZAP baseline scan of Juice Shop (`juice:3000`) |
| `zap` | `zap-through-waf` | Same scan through the WAF at PL3 (`waf:8080`, `BACKEND=http://juice:3000`) |

The jobs report and do not fail on findings (`--exit-code 0` for Trivy, `-I` for ZAP): this is a reporting pipeline, not a gate. The WAF service runs without the exclusion file of step 5, because `services` cannot mount files from the repository; this does not affect a ZAP baseline scan.

![Pipeline](evidence/step8_ci-pipeline/step8-pipeline.png)

### Trivy results

Scan of 1 December 2026 ([`evidence/step8_ci-pipeline/trivy/`](evidence/step8_ci-pipeline/trivy/)), HIGH and CRITICAL only:

| Image | CRITICAL | HIGH | Where | Fix available |
|---|---|---|---|---|
| `bkimminich/juice-shop` | 10 | 38 | 46 in Node.js libraries, 2 in Debian packages | 45 of 48 |
| `nginx:stable` | 1 | 71 | Debian 13 packages | 1 of 72 |
| `owasp/modsecurity-crs:nginx` | 1 | 75 | Debian 13 packages | 0 of 76 |

- Juice Shop is vulnerable on purpose and it shows: the critical findings are in its JavaScript dependencies (`jsonwebtoken` 0.1.0/0.4.0, `lodash` 2.4.2, `crypto-js` 3.3.0, `handlebars`, `tar`, `marsdb`...), and almost all have a fixed version.
- The two nginx-based images share the same critical CVE in `libxml2` (CVE-2026-6653) with no fixed version yet. Most of their findings come from the Debian base image and have no fix available, so rebuilding the image would not remove them today.
- The WAF image itself carries 76 HIGH/CRITICAL findings: the component added for security is also attack surface and needs the same patch management as the application.
- These numbers depend on the vulnerability database of the day and change from one run to the next.

### ZAP results

Baseline scan = spider + passive checks (headers, cookies, information leaks). It sends no attack payloads. Reports: [`evidence/step8_ci-pipeline/zap-direct/`](evidence/step8_ci-pipeline/zap-direct/), [`evidence/step8_ci-pipeline/zap-through-waf/`](evidence/step8_ci-pipeline/zap-through-waf/).

| | Direct (`juice:3000`) | Through WAF PL3 (`waf:8080`) |
|---|---|---|
| URLs found by the spider | 116 | 94 |
| FAIL | 0 | 0 |
| WARN | 6 | 7 |
| PASS | 62 | 61 |

- The spider found fewer URLs through the WAF: the WAF answered `403` to the `.bak` files in `/ftp` and to unusual paths such as `/juice-shop/node_modules/...`, so the spider could not go further from there.
- One warning appears only through the WAF: "Permissions Policy Header Not Set", on the `403` pages generated by the WAF itself.
- The other warnings are the same on both sides (no Content-Security-Policy, no Cross-Origin-Embedder-Policy, permissive cross-domain configuration, cacheable content): they come from the application's own responses, and a WAF that blocks requests does not add security headers. As expected, a passive scan shows little difference; the effect of the WAF on attacks is measured by `waf_test.py` (steps 4 to 6).

### Problems encountered while building the pipeline

- **`Insufficient permissions for dast_configuration keyword`**: the second stage was first called `dast`. GitLab seems to treat that stage name as its own DAST feature (paid tier) and refused to create the pipeline. Renamed to `zap`.
- **`cp: cannot create regular file 'reports/...': Permission denied`** in the ZAP jobs: by default, jobs download the artifacts of earlier stages, so `reports/` was created by the Trivy artifacts as `root`, and the ZAP image runs as the `zap` user. Fixed with `dependencies: []` in the ZAP jobs.

## Limits

- The test set is small (40 attacks, 8 legitimate requests) and mostly made of classic payloads. A real assessment would use a larger corpus, evasion techniques and real application traffic to find false positives.
- XSS is only measured as "reached the application", not as executed in a browser.
- The WAF blocks the attacks but does not fix the application: Juice Shop is still vulnerable behind it. The step 6 bypass test shows why network filtering is needed in addition to the WAF.
- TLS was not configured; all traffic is plain HTTP on an isolated network.
- The CI pipeline reports findings but does not block anything, and the ZAP scan is passive. An active ZAP scan and failure thresholds would be the next step.
- Ansible runs on the proxy, which is also a managed host. A separate control node would be cleaner. Docker is installed with the convenience script, so its version is not pinned.

## Problems encountered

- **VirtualBox guru meditation** on the proxy (twice) during heavy tasks. `VBox.log` showed VirtualBox running in NEM mode on top of Hyper-V, which is slow and unstable under load. Workaround: run heavy tasks (apt, Docker install, image pulls) on one VM at a time, take snapshots per machine, and recover with `poweroff` + `snapshot restore`.
- **Clock behind after a snapshot restore**, which made `apt-get update` fail with "Release file is not valid yet". Fixed by setting the date and installing `systemd-timesyncd`.
- **Empty `Vagrantfile`** (0 bytes) at first, which made Vagrant fall back to a `default` machine with no box. Rewritten and checked with `vagrant validate`.
- **PowerShell quoting**: double quotes inside `vagrant ssh -c "..."` broke the command. Commands were rewritten to use only single quotes inside.
- **Wrong exclusion variable** (`REQUEST_URI` instead of `REQUEST_URI_RAW`), see step 5.
- **Guru meditation while idle**: VMs left running for a few hours also crashed. Since then the VMs are suspended (all together) or halted when not in use.
- **SSH port collision on resume**: proxy had been suspended holding host port 2222, and web1, started fresh in the meantime, took that port. A suspended VM cannot change its forwarded port, so web1 was halted, the others resumed, then web1 started again (Vagrant then picks a free port).
- **`dpkg was interrupted`** on web1 after a crash, see step 7.

## Repository layout

```
Vagrantfile                 3 Debian VMs on 192.168.56.0/24
waf_test.py                 test client, writes results/<run>.csv
results/                    one CSV per run
waf/                        CRS exclusion file
firewall/                   nftables rules and systemd unit
lb/                         nginx load balancer configuration
ansible/                    inventory, playbook and roles (step 7)
../.gitlab-ci.yml           CI pipeline at the repository root (step 8)
evidence/                   screenshots, logs, counters, one folder per step (step<x>_<name>)
```
