# Run DEADFALL locally with Docker

From this directory:

```sh
docker compose up -d --build --wait
```

Open **http://localhost:9999/setup/**. The frontend and API share port 9999.
PostgreSQL runs in the Compose network.

For the first login, find the setup token in the application log:

```sh
docker compose logs deadfall | grep 'Setup token'
```

Enter that token on the setup page and choose a password of at least 12
characters. Subsequent logins use **http://localhost:9999/login/**.

## Run a test

1. Add your model provider, API key, and model in the frontend's LLM settings.
2. Create a task with your test website URL, allowed scope, and goal.
3. Select the configured model and start the task. Watch the task's activity,
   traffic, findings, and reports in the frontend.

For a website running on this computer, use
`http://host.docker.internal:PORT` as the target URL. `localhost` inside the
DEADFALL container refers to the container. For a publicly reachable test website,
use its normal URL.

The lean image includes the built-in HTTP tools, Bash, curl, git, jq, and DEADFALL's bundled
skill library. Skills that depend on additional scanners or remote MCP servers require
those tools or connections to be configured.

The optional tools image supplies Nmap, Dalfox, BBOT and Playwright/Chromium
alongside DEADFALL's existing extra tools. See the [README](README.md#tool-deployment-and-packaging)
for its build command, offline capability checks, runtime options, source
installation, backup/restore, migration and release procedures.

## Ollama on another computer

Select the `ollama` format and enter the server's base URL, for example
`http://192.168.3.8:11434/v1`. Leave the API key empty for a keyless local Ollama
server. Use the model refresh button to select an identifier that this server
actually lists, then test and save the profile.

If the URL works on your computer but DEADFALL times out, check from the container:

```sh
docker compose exec deadfall curl --noproxy '*' --connect-timeout 5 --max-time 10 \
  http://192.168.3.8:11434/v1/models
```

An existing Docker network can reserve a subnet that overlaps your physical
LAN. For example, `192.168.0.0/20` includes `192.168.3.8`, causing Docker to send
the request to its own bridge. Inspect Docker network subnets and attached
containers before removing or reconfiguring a conflicting network. Changing the
LLM format or extending its timeout does not correct that routing conflict.

## Manage the stack

```sh
docker compose ps
docker compose logs -f deadfall
docker compose stop
docker compose start --wait
```

Database contents, model settings, authentication keys, workspace files,
traffic/evidence, and editable skills persist in Docker volumes. Rebuilding or
recreating the containers keeps these volumes.

The default binding is local to this computer. To allow access from other
computers, set `DEADFALL_BIND_ADDRESS=0.0.0.0` in a local `.env` file and recreate
the app with `docker compose up -d`. `DEADFALL_PORT` overrides the default host
port of 9999.
