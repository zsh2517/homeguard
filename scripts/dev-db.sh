#!/usr/bin/env bash
# Run as the development user who manages the Docker container.
set -euo pipefail
export LC_ALL=C
umask 077

config="$HOME/.config/homelab-gateway"
container=homelab-gateway-dev-db
db=${1-homelab_gateway_dev}
admin=${2-gateway_owner}
migrator=${3-gateway_migrator}
runtime=${4-gateway_runtime}
for name in "$db" "$admin" "$migrator" "$runtime"; do
    if [[ -z $name || ${#name} -gt 63 || $name == *$'\r'* || $name == *$'\n'* ]]; then
        echo 'Database and role names must contain 1 to 63 UTF-8 bytes and fit on one line.' >&2
        exit 1
    fi
done
for role in "$admin" "$migrator" "$runtime"; do
    if [[ $role == pg_* || $role == public || $role == none ]]; then
        echo 'Choose application roles outside PostgreSQL reserved names.' >&2
        exit 1
    fi
done
if [[ $admin == "$migrator" || $admin == "$runtime" || $migrator == "$runtime" ]]; then
    echo 'The administrative, migration and runtime roles must be distinct.' >&2
    exit 1
fi
mkdir -p "$config"

# Install the complete file atomically. Concurrent calls reuse the winning file.
secret_file() {
    local path=$1 contents=$2 tmp
    tmp=$(mktemp "$config/.secret.XXXXXX")
    printf '%s\n' "$contents" > "$tmp"
    ln "$tmp" "$path" 2>/dev/null || test -f "$path"
    rm -f "$tmp"
}

if [[ ! -f "$config/postgres.env" ]]; then
    if docker volume inspect homelab-gateway-dev-pgdata >/dev/null 2>&1 ||
        docker container inspect "$container" >/dev/null 2>&1; then
        echo "Restore the existing postgres.env before reusing the development database." >&2
        exit 1
    fi
    secret_file "$config/postgres.env" "$(printf 'POSTGRES_USER=%s\nPOSTGRES_DB=%s\nPOSTGRES_PASSWORD=%s\nHOMEGUARD_MIGRATION_ROLE=%s\nHOMEGUARD_RUNTIME_ROLE=%s' \
        "$admin" "$db" "$(openssl rand -hex 32)" "$migrator" "$runtime")"
fi

# Older development installations stored only POSTGRES_USER/DB/PASSWORD.
saved_setting() {
    local key=$1 fallback=$2 value
    value=$(sed -n "s/^$key=//p" "$config/postgres.env")
    printf '%s' "${value:-$fallback}"
}
if [[ $(saved_setting POSTGRES_DB '') != "$db" || $(saved_setting POSTGRES_USER '') != "$admin" ||
      $(saved_setting HOMEGUARD_MIGRATION_ROLE gateway_migrator) != "$migrator" ||
      $(saved_setting HOMEGUARD_RUNTIME_ROLE gateway_runtime) != "$runtime" ]]; then
    echo 'The requested database or roles differ from the existing development setup. Use its original names.' >&2
    exit 1
fi

if ! docker container inspect "$container" >/dev/null 2>&1; then
    docker run -d --name "$container" --restart unless-stopped \
        --env-file "$config/postgres.env" \
        -v homelab-gateway-dev-pgdata:/var/lib/postgresql \
        -p 127.0.0.1::5432 mirror.gcr.io/library/postgres:18.7-alpine >/dev/null
fi
docker start "$container" >/dev/null
export PGDATABASE="$db"
for _ in {1..30}; do
    docker exec -e PGDATABASE "$container" pg_isready -h localhost -U "$admin" >/dev/null && break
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
docker exec -i -e PGDATABASE -e GW_MIGRATOR_PASSWORD -e GW_RUNTIME_PASSWORD "$container" \
    psql -X -q -v ON_ERROR_STOP=1 -U "$admin" -v migrator="$migrator" -v runtime="$runtime" <<'SQL'
\getenv migrator_pw GW_MIGRATOR_PASSWORD
\getenv runtime_pw GW_RUNTIME_PASSWORD
BEGIN;
SELECT format('CREATE ROLE %I LOGIN', :'migrator') WHERE NOT EXISTS
    (SELECT FROM pg_roles WHERE rolname = :'migrator') \gexec
SELECT format('CREATE ROLE %I LOGIN', :'runtime') WHERE NOT EXISTS
    (SELECT FROM pg_roles WHERE rolname = :'runtime') \gexec
ALTER ROLE :"migrator" NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD :'migrator_pw';
ALTER ROLE :"runtime" NOSUPERUSER NOCREATEROLE NOCREATEDB PASSWORD :'runtime_pw';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO :"migrator";
GRANT USAGE ON SCHEMA public TO :"runtime";
SELECT format('ALTER TABLE public.schema_migrations OWNER TO %I', :'migrator')
    WHERE to_regclass('public.schema_migrations') IS NOT NULL \gexec
SELECT format('GRANT SELECT ON public.schema_migrations TO %I', :'runtime')
    WHERE to_regclass('public.schema_migrations') IS NOT NULL \gexec
COMMIT;
SQL
