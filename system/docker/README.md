# Local Docker deployment

The browser connects to a proxy published on `127.0.0.1:8501`. Streamlit
runs on an internal Docker bridge and shares its network namespace with
Ollama. Ollama listens on that namespace’s loopback. The proxy forwards
HTTP and WebSocket requests to Streamlit.

The classifier bundle and Ollama model store are mounted read-only.
Application containers have read-only root filesystems, temporary in-memory
storage and no persistent container logging. The interface holds input in
its browser session and server memory during analysis.

## Prepare the local files

Run from the repository root with Docker Engine and Compose available.
On Windows 11, use Docker Desktop with Linux containers and the WSL 2
backend. Prepare the same local files in PowerShell, using the environment
commands below.

In the project Python environment, copy the approved manifest and its
verified artefacts to a new deployment directory.

```bash
export FYP_CLASSIFIER_DIR="$PWD/system/data/deployment/classifier"
export FYP_OLLAMA_MODELS="$PWD/system/data/deployment/ollama"
python system/docker/prepare_classifier.py \
  system/data/training/t7-pooled-2026-11-23/freeze_manifest.json \
  "$FYP_CLASSIFIER_DIR"
mkdir -p "$FYP_OLLAMA_MODELS"
```

```powershell
$env:FYP_CLASSIFIER_DIR = Join-Path (Get-Location) 'system/data/deployment/classifier'
$env:FYP_OLLAMA_MODELS = Join-Path (Get-Location) 'system/data/deployment/ollama'
python system/docker/prepare_classifier.py system/data/training/t7-pooled-2026-11-23/freeze_manifest.json $env:FYP_CLASSIFIER_DIR
New-Item -ItemType Directory -Path $env:FYP_OLLAMA_MODELS -Force
```

The Compose deployment defaults to `llama3.1:8b-instruct-q2_K` for CPU
hosts with limited available memory. Use a readable Ollama store with this
tag or prepare the store while connected. To use another installed local
tag, set `PHISHING_OLLAMA_MODEL` before starting Compose and ensure the
store contains that tag. The example uses Bash. In PowerShell, substitute
`$env:FYP_OLLAMA_MODELS` in the quoted mount argument.

```bash
docker compose -f system/docker/compose.yaml build app
docker compose -f system/docker/compose.yaml pull ollama web
docker run --rm -d --name fyp-ollama-prepare \
  --mount "type=bind,source=$FYP_OLLAMA_MODELS,target=/models" \
  -e OLLAMA_MODELS=/models ollama/ollama:0.32.5
docker exec fyp-ollama-prepare ollama list
docker exec fyp-ollama-prepare ollama pull llama3.1:8b-instruct-q2_K
docker stop fyp-ollama-prepare
```

If using a prepared store, build the app and pull the two service images
before disconnecting. The mounted classifier and Ollama files must be
readable by the container users. If the preparation container is still
starting, repeat `ollama list` until it responds before pulling the model.

## Start offline

The same Compose commands work in Bash and PowerShell.

```text
docker compose -f system/docker/compose.yaml up -d --no-build --pull never
docker compose -f system/docker/compose.yaml ps
docker compose -f system/docker/compose.yaml exec ollama ollama list
```

Open [the local interface](http://127.0.0.1:8501). Set `FYP_PORT` before
startup if port 8501 is in use. CPU commentary can take longer on the
first request because Ollama must load the model. The classifier result
appears separately and remains available if commentary times out.

Stop the project containers with the following command.

```text
docker compose -f system/docker/compose.yaml down
```

The app image and external model files remain available for later runs.

## Verification and licences

Offline Docker deployment was verified on Linux ARM64 and Windows 11 Pro x64.
On Windows hosts, Docker Desktop cannot reliably bind-mount network or virtual
file-system drives; staging the deployment files and model directories on a
local NTFS drive allows the Compose configuration to run cleanly offline.

The development workflow uses the [VS Code product licence](https://code.visualstudio.com/license).
Review the [Llama 3.1 Community License](https://ollama.com/library/llama3.1%3A8b)
for the separately obtained model and the
[Docker subscription terms](https://www.docker.com/legal/docker-subscription-service-agreement/)
before using Docker Desktop. The deployment uses
[Docker internal networking](https://docs.docker.com/reference/compose-file/networks/#internal)
for analysis and
[loopback port publishing](https://docs.docker.com/engine/network/port-publishing/)
for browser access.
