#!/usr/bin/env bash
# HomeGuard Linux node installer. This file is also served as the download script.
set +x
set -euo pipefail
export LC_ALL=C
umask 077

fail() {
    printf 'HomeGuard: %s\n' "$1" >&2
    exit 1
}

need() {
    command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

# The generator also validates these options. Validate again for callers of
# the standalone script, before touching the filesystem or sending credentials.
parse_options() {
    [[ $# == 8 || $# == 9 ]] || fail 'use a command generated in HomeGuard node management'
    action=$1 runner=$2 init=$3 install_dir=$4 listen=$5 control=$6 allow_upgrade=$7 account=$8
    # Commands copied before the restart option existed must still produce
    # the original configuration, including for an existing installation.
    allow_restart=
    if [[ $# == 9 ]]; then
        allow_restart=$9
        [[ "$allow_restart" == true || "$allow_restart" == false ]] || fail 'invalid restart setting'
    fi
    node_token=${HOMEGUARD_NODE_TOKEN:-}
    unset HOMEGUARD_NODE_TOKEN
    case "$action" in download|run|service|service-only) ;; *) fail 'invalid install stage' ;; esac
    case "$runner" in foreground|tmux|screen) ;; *) fail 'invalid run method' ;; esac
    case "$init" in systemd|openrc) ;; *) fail 'invalid service manager' ;; esac
    [[ "$install_dir" =~ ^/[a-zA-Z0-9_./+@-]+$ && "$install_dir" != */../* && "$install_dir" != */.. &&
        "$install_dir" != */./* && "$install_dir" != */. && "$install_dir" != *//* ]] ||
        fail 'invalid installation directory'
    install_dir=${install_dir%/}
    case "$install_dir" in
        ''|/bin|/boot|/boot/*|/dev|/dev/*|/etc|/etc/*|/home|/lib|/lib64|/opt|/proc|/proc/*|/root|/run|/sbin|/srv|/sys|/sys/*|/tmp|/usr|/usr/bin|/usr/lib|/usr/local|/usr/local/bin|/var|/var/bin|/var/lib|/var/log|/var/tmp)
            fail 'select a dedicated HomeGuard installation directory'
            ;;
    esac
    local listener_pattern='^([a-zA-Z0-9_.%-]*|\[[a-zA-Z0-9:%_.-]+\]):([0-9]{1,5})$'
    [[ "$listen" =~ $listener_pattern ]] || fail 'invalid gateway listener'
    local port=${BASH_REMATCH[2]}
    (( 10#$port > 0 && 10#$port <= 65535 )) || fail 'invalid gateway listener port'
    [[ "$allow_upgrade" == true || "$allow_upgrade" == false ]] || fail 'invalid upgrade setting'
    [[ "$account" =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$ ]] || fail 'invalid service account'
    [[ "$node_token" =~ ^[a-zA-Z0-9_-]{1,512}$ ]] || fail 'missing or invalid node token'
    curl_transport=()
    local https_pattern='^https://([a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(:[0-9]{1,5})?$'
    local loopback_pattern='^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$'
    if [[ "$control" =~ $https_pattern ]]; then
        curl_transport=(--proto '=https')
    elif [[ "$control" =~ $loopback_pattern ]]; then
        curl_transport=(--proto '=http' --noproxy '*')
    else
        fail 'control URL must use HTTPS or a local HTTP loopback address'
    fi
    [[ "$(uname -s)" == Linux ]] || fail 'this installer requires Linux'
    bin_dir="$install_dir/bin"
    binary="$bin_dir/homeguard"
    config="$install_dir/homeguard.toml"
}

ensure_directory() {
    local directory=$1 permitted_owner=$2
    local ancestor="$directory"
    local owner mode
    while [[ -n "$ancestor" ]]; do
        [[ ! -L "$ancestor" ]] || fail "installation path is a symbolic link: $ancestor"
        if [[ -e "$ancestor" ]]; then
            [[ -d "$ancestor" ]] || fail "installation path is not a directory: $ancestor"
            owner=$(stat -c '%u' -- "$ancestor")
            mode=$(stat -c '%a' -- "$ancestor")
            if [[ "$ancestor" == "$directory" ]]; then
                [[ "$owner" == "$EUID" || "$owner" == "$permitted_owner" ]] ||
                    fail "installation directory is owned by another account: $ancestor"
                (( (8#$mode & 0022) == 0 )) || fail "installation directory is writable by another account: $ancestor"
            else
                [[ "$owner" == 0 || "$owner" == "$EUID" ]] ||
                    fail "installation directory has an untrusted parent: $ancestor"
                if (( (8#$mode & 0022) != 0 && (8#$mode & 01000) == 0 )); then
                    fail "installation directory has a writable parent: $ancestor"
                fi
            fi
        fi
        ancestor=${ancestor%/*}
    done
    if [[ ! -e "$directory" ]]; then
        mkdir -p -- "$directory"
    fi
    [[ -d "$directory" && -w "$directory" ]] || fail "installation directory is not writable: $directory"
}

ensure_account() {
    if ! id -u "$account" >/dev/null 2>&1; then
        [[ "$account" == homeguard && $EUID == 0 ]] || fail "Linux account does not exist: $account"
        local nologin
        nologin=$(command -v nologin || printf /bin/false)
        if command -v useradd >/dev/null 2>&1; then
            useradd --system --no-create-home --home-dir "$install_dir" --shell "$nologin" homeguard
        elif command -v adduser >/dev/null 2>&1; then
            adduser -S -D -H -h "$install_dir" -s "$nologin" homeguard
        else
            fail 'create the homeguard account with your Linux account manager first'
        fi
    fi
    account_uid=$(id -u "$account")
    account_gid=$(id -g "$account")
    [[ $EUID == 0 || "$account_uid" == "$EUID" ]] || fail "run as $account or use sudo"
}

check_or_install() {
    local source=$1 target=$2 mode=$3
    if [[ -L "$target" || -e "$target" && ! -f "$target" ]]; then
        fail "expected a regular configuration file: $target"
    fi
    if [[ -f "$target" ]]; then
        cmp -s -- "$source" "$target" || fail "existing configuration differs: $target"
        return
    fi
    chmod "$mode" "$source"
    mv -T -n -- "$source" "$target"
    [[ ! -e "$source" ]] || fail "configuration changed during setup: $target"
}

prepare_config() {
    config_tmp=$(mktemp "$install_dir/.homeguard-config.XXXXXXXX")
    {
        printf '[app]\nallowUpgrade = %s\n' "$allow_upgrade"
        if [[ -n "$allow_restart" ]]; then
            printf 'allowRestart = %s\n' "$allow_restart"
        fi
        printf '\n[gateway]\nlisten = "%s"\ncontrol_url = "%s"\ncontrol_token = "%s"\n' "$listen" "$control" "$node_token"
    } >"$config_tmp"
    if [[ $EUID == 0 ]]; then
        chown "$account_uid:$account_gid" "$config_tmp"
    fi
    # Detect an existing, different installation before replacing its binary.
    if [[ -e "$config" || -L "$config" ]]; then
        check_or_install "$config_tmp" "$config" 0400
    fi
}

download_binary() {
    need curl
    need sha256sum
    local arch status digest actual
    case "$(uname -m)" in
        x86_64|amd64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) fail 'unsupported Linux CPU architecture' ;;
    esac
    binary_tmp=$(mktemp "$install_dir/.homeguard-download.XXXXXXXX")
    header_tmp=$(mktemp "$install_dir/.homeguard-headers.XXXXXXXX")
    # Read Authorization from stdin rather than exposing the token in curl's arguments.
    status=$(printf 'Authorization: Bearer %s\n' "$node_token" |
        curl -q --fail --silent --show-error --globoff --connect-timeout 10 --max-time 300 \
            --max-filesize 134217728 "${curl_transport[@]}" --header @- \
            --header "X-HomeGuard-Platform: linux/$arch" --dump-header "$header_tmp" \
            --output "$binary_tmp" --write-out '%{http_code}' -- "$control/node-install/binary")
    [[ "$status" == 200 ]] || fail 'program download did not return HTTP 200'
    digest=$(awk 'tolower($1) == "x-homeguard-sha256:" { sub(/\r$/, "", $2); print $2 }' "$header_tmp")
    [[ "$digest" =~ ^[a-fA-F0-9]{64}$ ]] || fail 'download lacks a valid SHA-256 header'
    actual=$(sha256sum -- "$binary_tmp")
    actual=${actual%% *}
    [[ -s "$binary_tmp" && "$actual" == "${digest,,}" ]] || fail 'download SHA-256 did not match'
    chmod 0755 "$binary_tmp"
    if [[ $EUID == 0 && "$action" != download ]]; then
        chown "$account_uid:$account_gid" "$binary_tmp"
    fi
    [[ ! -L "$binary" && ( ! -e "$binary" || -f "$binary" ) ]] || fail "unexpected binary destination: $binary"
    mv -T -- "$binary_tmp" "$binary"
    printf 'HomeGuard program installed at %s\n' "$binary"
}

prepare_runtime() {
    if [[ $EUID == 0 ]]; then
        chgrp "$account_gid" "$install_dir" "$bin_dir"
        chmod g+rx "$install_dir" "$bin_dir"
        if [[ "$allow_upgrade" == true ]]; then
            if [[ "$action" == service-only && "$(stat -c '%u' -- "$binary")" != "$account_uid" ]]; then
                binary_tmp=$(mktemp "$install_dir/.homeguard-copy.XXXXXXXX")
                cp -P -- "$binary" "$binary_tmp"
                [[ -f "$binary_tmp" && ! -L "$binary_tmp" ]] || fail 'existing program must be a regular file'
                chmod 0755 "$binary_tmp"
                chown "$account_uid:$account_gid" "$binary_tmp"
                mv -T -- "$binary_tmp" "$binary"
            fi
            chown "$account_uid:$account_gid" "$bin_dir"
        fi
    fi
}

prepare_service() {
    if [[ "$init" == systemd ]]; then
        service_file=/etc/systemd/system/homeguard.service
        service_tmp=$(mktemp /etc/systemd/system/.homeguard-service.XXXXXXXX)
        {
            printf '%s\n' '[Unit]' 'Description=HomeGuard Gateway' 'Wants=network-online.target' 'After=network-online.target' '' '[Service]'
            printf 'Type=simple\nUser=%s\nWorkingDirectory=%s\nEnvironment=GATEWAY_CONFIG=%s\nExecStart=%s serve\n' \
                "$account" "$install_dir" "$config" "$binary"
            printf '%s\n' 'Restart=on-failure' 'RestartSec=3s' 'NoNewPrivileges=yes' 'ProtectSystem=strict' 'ProtectHome=read-only' 'PrivateTmp=yes'
            if [[ "$allow_upgrade" == true ]]; then
                printf 'ReadWritePaths=%s\n' "$bin_dir"
            fi
            printf '\n%s\n' '[Install]' 'WantedBy=multi-user.target'
        } >"$service_tmp"
        service_mode=0644
    else
        service_file=/etc/init.d/homeguard
        service_tmp=$(mktemp /etc/init.d/.homeguard-service.XXXXXXXX)
        {
            printf '%s\n' '#!/sbin/openrc-run' 'description="HomeGuard Gateway"' 'supervisor=supervise-daemon'
            printf "command='%s'\ncommand_args='serve'\ncommand_user='%s'\ndirectory='%s'\nexport GATEWAY_CONFIG='%s'\n" \
                "$binary" "$account" "$install_dir" "$config"
            printf '%s\n' 'respawn_delay=3' 'respawn_max=0' 'depend() { need net; }'
        } >"$service_tmp"
        service_mode=0755
    fi
    if [[ -e "$service_file" || -L "$service_file" ]]; then
        check_or_install "$service_tmp" "$service_file" "$service_mode"
    fi
}

install_service() {
    check_or_install "$service_tmp" "$service_file" "$service_mode"
    if [[ "$init" == systemd ]]; then
        systemctl daemon-reload
        systemctl enable homeguard.service
        systemctl restart homeguard.service
    else
        rc-update add homeguard default
        if rc-service homeguard status >/dev/null 2>&1; then
            rc-service homeguard restart
        else
            rc-service homeguard start
        fi
    fi
}

run_gateway() {
    local -a args
    local script='while :; do code=0; "$@" || code=$?; [[ $code == 75 ]] || exit "$code"; done'
    args=(env "GATEWAY_CONFIG=$config" bash -c "$script" homeguard "$binary" serve)
    case "$runner" in
        tmux) args=(tmux new-session -d -s homeguard "${args[@]}") ;;
        screen) args=(screen -dmS homeguard "${args[@]}") ;;
    esac
    if [[ "$account_uid" == "$EUID" ]]; then
        "${args[@]}"
    elif command -v runuser >/dev/null 2>&1; then
        runuser -u "$account" -- "${args[@]}"
    else
        # BusyBox systems normally provide su instead of runuser.
        local command_line
        printf -v command_line '%q ' "${args[@]}"
        su -s "$(command -v bash)" -c "exec $command_line" "$account"
    fi
    if [[ "$runner" != foreground ]]; then
        printf 'HomeGuard is running in the %s session homeguard as %s.\n' "$runner" "$account"
    fi
}

cleanup() {
    local file
    for file in "${config_tmp:-}" "${header_tmp:-}" "${binary_tmp:-}" "${service_tmp:-}"; do
        if [[ -n "$file" ]]; then
            rm -f -- "$file"
        fi
    done
}

main() {
    parse_options "$@"
    trap cleanup EXIT
    case "$action" in
        service|service-only)
            [[ $EUID == 0 ]] || fail 'service setup requires root or sudo'
            if [[ "$init" == systemd ]]; then
                need systemctl
            else
                need rc-service
                need rc-update
                need supervise-daemon
            fi
            prepare_service
            ;;
    esac
    if [[ "$action" != download ]]; then
        ensure_account
    fi
    if [[ "$action" == run ]]; then
        if [[ "$runner" != foreground ]]; then
            need "$runner"
        fi
        if [[ "$account_uid" != "$EUID" ]] && ! command -v runuser >/dev/null 2>&1; then
            need su
        fi
    fi
    ensure_directory "$install_dir" "$EUID"
    ensure_directory "$bin_dir" "${account_uid:-$EUID}"
    [[ "$(stat -c '%d' -- "$install_dir")" == "$(stat -c '%d' -- "$bin_dir")" ]] ||
        fail 'installation directory and binary directory must be on the same filesystem'
    if [[ "$action" != download ]]; then
        prepare_config
    fi
    if [[ "$action" == service-only ]]; then
        [[ -f "$binary" && ! -L "$binary" && -x "$binary" && ! -u "$binary" && ! -g "$binary" ]] ||
            fail "install the executable at $binary first"
    else
        download_binary
    fi
    if [[ "$action" != download ]]; then
        check_or_install "$config_tmp" "$config" 0400
        prepare_runtime
    fi
    unset node_token
    case "$action" in
        download) ;;
        run) run_gateway ;;
        service|service-only) install_service ;;
    esac
}

main "$@"
