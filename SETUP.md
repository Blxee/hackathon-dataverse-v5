# HK 2026: setup steps

## Before you start

- Install Docker and Python 3.11+.
- Extract the kit zip and start Docker.
- Open a terminal in the `Phase 1 HK_2026` folder.
- On Linux/Mac, use `python3` if `python` isn't found.

## 1. Check your machine

```bash
python KIT/scripts/doctor.py
```

## 2. Get the images

If the organizers give you an image folder, run only this, then go to step 3:

```bash
python KIT/offline-images/bundle_tool.py load --bundle <folder>
```

Otherwise run all of these (needs internet, several GB). MinIO's official image is no longer public, so we use Silo, a community fork.

```bash
docker pull --platform linux/amd64 python@sha256:47ae396f09c1303b8653019811a8498470603d7ffefc29cb07c88f1f8cb3d19f
docker tag python@sha256:47ae396f09c1303b8653019811a8498470603d7ffefc29cb07c88f1f8cb3d19f hk2026/python:3.12.11-slim

docker pull --platform linux/amd64 timescale/timescaledb@sha256:83bf45d0384a17644c49fdc68bde3e1f19e190fc259fe4f81fd41459d4e0f8be
docker tag timescale/timescaledb@sha256:83bf45d0384a17644c49fdc68bde3e1f19e190fc259fe4f81fd41459d4e0f8be hk2026/timescaledb:2.18.2-pg16

docker pull --platform linux/amd64 pgsty/silo:RELEASE.2026-10-26T00-00-00Z
docker tag pgsty/silo:RELEASE.2026-10-26T00-00-00Z hk2026/minio:2025-04-22

docker pull --platform linux/amd64 prom/prometheus@sha256:63805ebb8d2b3920190daf1cb14a60871b16fd38bed42b857a3182bc621f4996
docker tag prom/prometheus@sha256:63805ebb8d2b3920190daf1cb14a60871b16fd38bed42b857a3182bc621f4996 hk2026/prometheus:v3.5.0

docker pull --platform linux/amd64 grafana/grafana@sha256:6ac590e7cabc2fbe8d7b8fc1ce9c9f0582177b334e0df9c927ebd9670469440f
docker tag grafana/grafana@sha256:6ac590e7cabc2fbe8d7b8fc1ce9c9f0582177b334e0df9c927ebd9670469440f hk2026/grafana:12.1.0

docker pull --platform linux/amd64 gcr.io/cadvisor/cadvisor@sha256:3cde6faf0791ebf7b41d6f8ae7145466fed712ea6f252c935294d2608b1af388
docker tag gcr.io/cadvisor/cadvisor@sha256:3cde6faf0791ebf7b41d6f8ae7145466fed712ea6f252c935294d2608b1af388 hk2026/cadvisor:v0.49.1

docker pull --platform linux/amd64 prom/node-exporter@sha256:4032c6d5bfd752342c3e631c2f1de93ba6b86c41db6b167b9a35372c139e7706
docker tag prom/node-exporter@sha256:4032c6d5bfd752342c3e631c2f1de93ba6b86c41db6b167b9a35372c139e7706 hk2026/node-exporter:v1.8.2

docker pull --platform linux/amd64 quay.io/prometheuscommunity/postgres-exporter@sha256:386b12d19eab2a37d7cd8ca8b4c7491cc7a830d9581f49af6c98a393da9605e6
docker tag quay.io/prometheuscommunity/postgres-exporter@sha256:386b12d19eab2a37d7cd8ca8b4c7491cc7a830d9581f49af6c98a393da9605e6 hk2026/postgres-exporter:v0.15.0

docker pull --platform linux/amd64 prom/blackbox-exporter@sha256:b04a9fef4fa086a02fc7fcd8dcdbc4b7b35cc30cdee860fdc6a19dd8b208d63e
docker tag prom/blackbox-exporter@sha256:b04a9fef4fa086a02fc7fcd8dcdbc4b7b35cc30cdee860fdc6a19dd8b208d63e hk2026/blackbox-exporter:v0.25.0

```

## 3. Create the team folder

```bash
python KIT/scripts/creer-equipe.py --team mon-equipe
cd ../HK2026_mon-equipe
```

## 4. Build and start

```bash
docker compose build --pull=false
docker compose up -d --pull never
```

## 5. Check (after about 1 minute)

- API: http://localhost:19443/health (should say `healthy`)
- Grafana: http://localhost:19300

To stop: `docker compose down`

## Only if you get the "NanoCPUs" error

Make a copy of the compose file without CPU limits.

Linux/Mac:

```bash
sed 's/cpus: "[0-9.]*", //' docker-compose.yml > docker-compose.local.yml
```

Windows PowerShell:

```powershell
(Get-Content docker-compose.yml -Encoding UTF8) -replace 'cpus: "[0-9.]+", ', '' | Set-Content docker-compose.local.yml -Encoding UTF8
```

Then start with:

```bash
docker compose -f docker-compose.local.yml up -d --pull never
```

Keep `-f docker-compose.local.yml` in your other `docker compose` commands, and delete that file before submitting.
