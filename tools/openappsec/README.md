# open-appsec test stack

A local open-appsec WAF (NGINX integration, basic "Simple model", no cloud account) for
`scripts/compare_openappsec.py`. The results are in
[docs/openappsec-comparison.md](../../docs/openappsec-comparison.md).

## Files

| File | What it is |
|---|---|
| `docker-compose.yaml` | Adapted from the official NGINX compose file. Port `127.0.0.1:8088` only. A small `nginx:alpine` backend answers 200 to every request |
| `lorica.env` | Settings for compose (the repository ignores files named `.env`). `COMPOSE_PROFILES=standalone`, no token |
| `appsec-localconfig/local_policy.yaml` | The open-appsec policy: detect-learn, web attacks only, `X-Lorica-Id` is the source of a request, events to the agent log files |
| `nginx-config/default.conf` | The WAF NGINX: sends every request to the backend |
| `backend-config/default.conf` | The backend: `return 200` |
| `upstream/` | The official files that these files come from, not changed (openappsec/openappsec, `main`, December 2026) |

The runtime folders (`appsec-config/`, `appsec-data/`, `appsec-logs/`,
`appsec-smartsync-storage/`, `appsec-postgres-data/`) are made by the containers and git ignores
them. They belong to root.

## Commands

Run from this folder. You need Docker with the compose plugin (Fedora:
`sudo dnf install moby-engine docker-compose`, then `sudo systemctl enable --now docker`).

```bash
sudo docker compose --env-file lorica.env up -d          # start (7 containers)
sudo docker exec appsec-agent open-appsec-ctl -s          # status: "AI model version: Simple model V1.0"
curl -s -H 'X-Lorica-Id: 1' 'http://127.0.0.1:8088/?q=<script>alert(1)</script>'
sudo grep -h '"Web Request"' appsec-logs/cp-nano-http-transaction-handler.log* | tail -1
sudo docker compose --env-file lorica.env down           # stop (the images stay)
```

To start with no learned state, stop the stack and delete the runtime folders
(`sudo rm -rf appsec-config appsec-data appsec-logs appsec-smartsync-storage appsec-postgres-data`).

## Things to know

- **Events:** each of the four HTTP transaction handler instances writes its events to its own
  file, `appsec-logs/cp-nano-http-transaction-handler.log1` to `.log4`. The container stdout
  (`docker logs appsec-agent`) does not get all of them.
- **`logToAgent: true`** is necessary in the policy. With `false` (the upstream example), no
  security event is written when there is no cloud connection.
- **Warm-up:** an NGINX worker lets its first requests pass without inspection while it
  registers to the agent (fail-open). Send some requests before a test.
- **Source:** the policy makes the `X-Lorica-Id` header the source of a request. Without it, all
  test requests come from one IP address, and open-appsec's per-source reputation changes the
  scores of later requests.
