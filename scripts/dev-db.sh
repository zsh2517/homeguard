#!/usr/bin/env bash
# Run as the Docker-capable development user on ainode1.
set -euo pipefail
umask 077

config="$HOME/.config/homelab-gateway"
container=homelab-gateway-dev-db
db=homelab_gateway_dev
mkdir -p "$config"

# Install the complete file atomically. Concurrent calls reuse the winning file.
secret_file() {
    local path=$1 contents=$2 tmp
    tmp=$(mktemp "$config/.secret.XXXXXX")
    printf '%s\n' "$contents" > "$tmp"
    ln "$tmp" "$path" 2>/dev/null || test -f "$path"
    rm -f "$tmp"
}

if ! docker container inspect "$container" >/dev/null 2>&1; then
    if [[ ! -f "$config/postgres.env" ]]; then
        if docker volume inspect homelab-gateway-dev-pgdata >/dev/null 2>&1; then
            echo "Restore the existing postgres.env before reattaching this volume." >&2
            exit 1
        fi
        secret_file "$config/postgres.env" "$(printf 'POSTGRES_USER=gateway_owner\nPOSTGRES_DB=%s\nPOSTGRES_PASSWORD=%s' "$db" "$(openssl rand -hex 32)")"
    fi
    docker run -d --name "$container" --restart unless-stopped \
        --env-file "$config/postgres.env" \
        -v homelab-gateway-dev-pgdata:/var/lib/postgresql \
        -p 127.0.0.1::5432 mirror.gcr.io/library/postgres:18.7-alpine >/dev/null
fi
docker start "$container" >/dev/null
for _ in {1..30}; do
    docker exec "$container" pg_isready -h localhost -U gateway_owner -d "$db" >/dev/null && break
    sleep 1
done
for name in migrator runtime; do
    if [[ ! -f "$config/$name.password" ]]; then
        secret_file "$config/$name.password" "$(openssl rand -hex 32)"
    fi
done
export GW_MIGRATOR_PASSWORD GW_RUNTIME_PASSWORD
GW_MIGRATOR_PASSWORD=$(cat "$config/migrator.password")
GW_RUNTIME_PASSWORD=$(cat "$config/runtime.password")
docker exec -i -e GW_MIGRATOR_PASSWORD -e GW_RUNTIME_PASSWORD "$container" \
    psql -X -q -v ON_ERROR_STOP=1 -U gateway_owner -d "$db" <<'SQL'
\getenv migrator_pw GW_MIGRATOR_PASSWORD
\getenv runtime_pw GW_RUNTIME_PASSWORD
BEGIN;
SELECT 'CREATE ROLE gateway_migrator LOGIN' WHERE NOT EXISTS
    (SELECT FROM pg_roles WHERE rolname = 'gateway_migrator') \gexec
SELECT 'CREATE ROLE gateway_runtime LOGIN' WHERE NOT EXISTS
    (SELECT FROM pg_roles WHERE rolname = 'gateway_runtime') \gexec
ALTER ROLE gateway_migrator NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD :'migrator_pw';
ALTER ROLE gateway_runtime NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD :'runtime_pw';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO gateway_migrator;
GRANT USAGE ON SCHEMA public TO gateway_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE gateway_migrator IN SCHEMA public
    GRANT SELECT ON TABLES TO gateway_runtime;
SELECT 'ALTER TABLE public.schema_migrations OWNER TO gateway_migrator'
    WHERE to_regclass('public.schema_migrations') IS NOT NULL \gexec
SELECT 'GRANT SELECT ON public.schema_migrations TO gateway_runtime'
    WHERE to_regclass('public.schema_migrations') IS NOT NULL \gexec
COMMIT;
SQL
