#!/usr/bin/env bash
# The base-sepolia mode of kind-gate (gate.sh --chain base-sepolia; README "Gate on Base Sepolia"). Sourced by gate.sh after lib.sh, with $G, $C, $S,
# $OUT, fwd/fwd_stop and log set. Gate's hot shard 1 pays real Circle USDC on Base Sepolia through a SECOND EVM chain `base-sepolia` in the zone and a
# second qv-business release (one release serves one chain), while the lane's own anvil chain `evm-kind` goes back to its plain config: no shard 1, no
# x402, no gate section. Nothing is deployed, minted or funded on that chain; the human funds the wallet from Circle's faucet.
#
# Two RPC forms, told apart by the URL (RPC_URL_FILE, default https://sepolia.base.org):
#   https://...             the real chain. The release's core and worker get egress to the host's addresses on 443 (resolved now), nothing else
#                            gets internet egress. Keep mode is implied: hot-1 survives kind-down (the funded address stays).
#   http://<svc>.<ns>.svc:P a node in the cluster that stands in for it (the smoke case's anvil, CI). Egress to that namespace's port only. No keep mode,
#                            and the cluster's hot-1 must not be the key of a real-mode keep dir (the stand-in has the real token's domain).
SEP_CHAIN=base-sepolia SEP_USDC=0x036CbD53842c5426634e7929541eC2318f3dCF7e SEP_DEFAULT_RPC=https://sepolia.base.org
SEP_REL=qv-business-base-sepolia          # the second release of chart qv-business (its pods: $SEP_REL-core, -worker, -relay)
SEP_SECRET=qv-custody-config-base-sepolia # its custody config (holds the RPC URL, which may carry an API key: a Secret, never a ConfigMap)
SEP_TITLE="Base Sepolia" SEP_KEEP_MARK=$SEP_CHAIN SEP_SHARD0=sep-0 SEP_CONFIRMATIONS=300 SEP_START=sep-start-height
GATE_KEYSET=hot-1                         # the keyset of Gate's shard; these names are this mode's (and GATE_KEYSET anvil's), gate-base.sh base_profile sets Base mainnet's
SEP_MARK_FILE=chain                       # in a keep dir: "base-sepolia" marks the key a real-mode run kept (funded on the real chain)
SEP_REAL_MARK=real-chain                  # in the cluster's gate work dir ($G): the address of the real-mode key the parties hold. kind-gate-forget cannot
                                          # clear it (only kind-down does, together with the parties), so the guard holds while the cluster lives

# sep_init RPC_URL_FILE|"" : sets SEP_URL_FILE (the URL the pods use, 0600 in $G), SEP_SIM (1 = in-cluster stand-in), SEP_HOST, SEP_PORT, SEP_CHAIN_ID
# (Base Sepolia's, or the stand-in's private id: lib.sh; kindgate decides it from the same URL, cfg-sepolia, or from -stand-in, chaininfo). The URL is
# parsed by `kindgate urlinfo` (it reads the file: the URL, which may carry a key, is never an argument): https = the real chain, http to
# <svc>.<ns>.svc[.cluster.local] = the stand-in; user:password@ refused
sep_init() {
  local src="$1" info
  ( umask 077; if [ -n "$src" ]; then tr -d '\r' < "$src" | sed -n '/./{p;q;}' | tr -d ' \t' > "$G/rpc_url"; else echo "$SEP_DEFAULT_RPC" > "$G/rpc_url"; fi )
  SEP_URL_FILE="$G/rpc_url"
  info="$("$G/kindgate" urlinfo -chain "$SEP_CHAIN" -file "$SEP_URL_FILE")" || return 2
  SEP_HOST="$(jq -r .host <<< "$info")"; SEP_PORT="$(jq -r .port <<< "$info")"; SEP_SIM=""
  [ "$(jq -r .stand_in <<< "$info")" != true ] || SEP_SIM=1
  if [ "$SEP_CHAIN" = base ]; then
    if [ -n "$SEP_SIM" ]; then SEP_CHAIN_ID="$QV_KIND_BASE_SIM_CHAIN_ID"; else SEP_CHAIN_ID="$QV_KIND_BASE_CHAIN_ID"; fi
  elif [ -n "$SEP_SIM" ]; then SEP_CHAIN_ID="$QV_KIND_SEPOLIA_SIM_CHAIN_ID"; else SEP_CHAIN_ID="$QV_KIND_SEPOLIA_CHAIN_ID"; fi
}

# sep_host_url FILE: writes the URL this machine reaches the chain at (the real URL, or a port-forward to the stand-in) into FILE (0600)
sep_host_url() {
  if [ -z "$SEP_SIM" ]; then cp "$SEP_URL_FILE" "$1"; chmod 600 "$1"; return; fi
  local svc ns; svc="${SEP_HOST%%.*}"; ns="$(cut -d. -f2 <<< "$SEP_HOST")"
  fwd P_SEP "$ns" "svc/$svc" "$SEP_PORT"
  ( umask 077; echo "http://127.0.0.1:$P_SEP" > "$1" )
}

# sep_real_keep_addr: the address of hot-1 that a real-mode run made or kept for this cluster (empty if none): the work dir's mark first (it outlives
# kind-gate-forget), then every keep dir this cluster may use.
sep_real_keep_addr() {
  local d
  if [ -s "$G/$SEP_REAL_MARK" ]; then cat "$G/$SEP_REAL_MARK"; return 0; fi
  for d in "$(keep_dir 2>/dev/null || true)" "${QV_KIND_KEEP_DIR:-}" "$HOME/.qv-kind-keep/$QV_KIND_NAME"; do
    [ -n "$d" ] && [ -s "$d/$SEP_MARK_FILE" ] && [ "$(cat "$d/$SEP_MARK_FILE")" = "$SEP_CHAIN" ] && [ -s "$d/hot-1.json" ] || continue
    jq -r .address "$d/hot-1.json"; return 0
  done
}

# sep_guard_real_key HOT1_JSON WHAT: refuses when the cluster's hot-1 is the key a real-mode run funded on Base Sepolia. The lane's anvil and the
# stand-in have private chain ids (lib.sh), so what the zone signs there is not valid on the real chain; this guard is the second line behind that: the
# funded key signs only in real mode.
sep_guard_real_key() {
  local real got
  real="$(sep_real_keep_addr)"; [ -n "$real" ] || return 0
  got="$(jq -r .address "$1")"
  if [ "$(tr A-Z a-z <<< "$got")" = "$(tr A-Z a-z <<< "$real")" ]; then
    echo "gate.sh: refusing $2: this cluster's hot-1 ($got) is the key kept for the real Base Sepolia (a funded address), and it signs only in real mode. Use another cluster (QV_KIND_NAME), or kind-down and kind-up without restoring it" >&2
    sep_mark_work "$got"   # the work dir remembers it too: a later kind-gate-forget of the keep dir does not disarm the guard on this cluster
    return 1
  fi
}

# sep_mark_work ADDR: a real-mode run marks the cluster's work dir as soon as the parties hold its hot-1 (before the backup), and sep_mark_keep its keep
# dir: the kept hot-1 is the funded key (sep_guard_real_key, forget.sh)
sep_mark_work() { ( umask 077; echo "$1" > "$G/$SEP_REAL_MARK" ); }
sep_mark_keep() { [ "$(cat "$KEEP/$SEP_MARK_FILE" 2>/dev/null || true)" = "$SEP_KEEP_MARK" ] || ( umask 077; echo "$SEP_KEEP_MARK" > "$KEEP/$SEP_MARK_FILE" ); }   # an existing mark is left as it is
USED_KEY_MSG="was made by another mode (anvil or the stand-in) and has signed there; it never becomes the funded key. Run make kind-down and make kind-up first"

# sep_refuse_used_key: real mode on a cluster whose hot-1 was made by another mode (anvil, the stand-in) and is not kept: that key has signed there
# already (on anvil, and for the stand-in's token, which has the real token's address and domain; both at private chain ids, lib.sh), so it never
# becomes the funded key. A real-mode key is born in real mode (the work dir's mark) or restored from a keep dir a real-mode run marked.
sep_refuse_used_key() {
  local kd; kd="$(keep_dir 2>/dev/null || true)"
  # a keep dir's hot-1 counts only when a real-mode run marked the dir; an unmarked one was kept by anvil mode (KEEP=1): that key has signed there
  if [ -n "$kd" ] && [ -s "$kd/hot-1.json" ]; then
    [ "$(cat "$kd/$SEP_MARK_FILE" 2>/dev/null)" = "$SEP_CHAIN" ] && return 0
    echo "gate.sh: refusing base-sepolia mode: the keep dir $kd holds a hot-1 ($(jq -r .address "$kd/hot-1.json")) that anvil mode kept (no $SEP_CHAIN mark); it has signed on anvil and never becomes the funded key. Run make kind-gate-forget for it, or use another QV_KIND_NAME" >&2
    return 1
  fi
  [ -s "$G/hot-1.json" ] || return 0
  if [ -s "$G/$SEP_REAL_MARK" ] && [ "$(tr A-Z a-z < "$G/$SEP_REAL_MARK")" = "$(jq -r .address "$G/hot-1.json" | tr A-Z a-z)" ]; then return 0; fi
  echo "gate.sh: refusing base-sepolia mode: this cluster's hot-1 ($(jq -r .address "$G/hot-1.json")) $USED_KEY_MSG" >&2
  return 1
}

# sep_egress_values FILE: the second release's chain egress (the chart's network.chain: core and worker), as a values overlay
sep_egress_values() {
  local ips ns
  if [ -n "$SEP_SIM" ]; then
    ns="$(cut -d. -f2 <<< "$SEP_HOST")"
    jq -n --arg ns "$ns" --argjson p "$SEP_PORT" '{network:{chain:{peers:[{namespaceSelector:{matchLabels:{"kubernetes.io/metadata.name":$ns}}}], ports:[$p]}}}' > "$1"
    return
  fi
  # NetworkPolicy matches addresses, not names: the RPC host's addresses now (a CDN may move them: kind-gate again refreshes the rule)
  ips="$(dig +short A "$SEP_HOST" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u || true)"
  [ -n "$ips" ] || { echo "gate.sh: cannot resolve the RPC host (dig +short A)" >&2; return 1; }
  jq -n --arg ips "$ips" --argjson p "$SEP_PORT" '{network:{chain:{peers:[$ips | split("\n")[] | select(. != "") | {ipBlock:{cidr:(. + "/32")}}], ports:[$p]}}}' > "$1"
}

# sep_values FILE: the second release's values overlay (after values-kind.yaml): its own custody Secret, AgentGate on, no archiver (one per audit
# topic), no migration Jobs (release qv-business migrates the shared database), no public ingress (Gate dials the Service qv-core), no IdP adapter (its delivery
# Secret is owned by qv-business: Helm refuses a second release that renders the same Secret)
sep_values() {
  cat > "$1" <<EOF
custody: { existingSecret: $SEP_SECRET }
agentgate: { enabled: true }
oidc: { serviceClients: "$CLIENT" }
archiver: { enabled: false }
migration: { enabled: false }
ingress: { public: { enabled: false } }
idp: { keycloak: { enabled: false }, delivery: { k8sSecret: { enabled: false } } }   # the IdP adapter and its delivery Secret belong to release qv-business alone (one owner per Secret)
EOF
}

# sep_idp_policy: the lane admits only release qv-business to Keycloak (install.sh, kind-chain-idp-archive-in); the second release's core verifies
# tokens too, so it gets Keycloak's port, and nothing else of the lane's stubs (not anvil, not the archive store)
sep_idp_policy() {
  jq -n --arg ns "$NS_BIZ" --arg rel "$SEP_REL" --arg n "kind-idp-in-$SEP_CHAIN" '{apiVersion:"networking.k8s.io/v1",kind:"NetworkPolicy",metadata:{name:$n,namespace:$ns},
    spec:{podSelector:{matchLabels:{app:"keycloak"}},policyTypes:["Ingress"],ingress:[{from:[{podSelector:{matchLabels:{"app.kubernetes.io/instance":$rel}}}],ports:[{port:8443,protocol:"TCP"}]}]}}' \
    | k apply -f - > /dev/null
}

# sep_apply_custody RELEASE SECRET FILE RECORD: puts FILE into SECRET and restarts RELEASE's core, worker and relay unless the last restart that
# finished ran this file (gate.sh's restart gating, KG1: the record goes before the Secret changes, and is written only after the rollout)
sep_apply_custody() {
  local rel="$1" sec="$2" file="$3" rec="$4" want old d
  want="$(shasum < "$file" | cut -c1-40)"
  old="$( { kn "$NS_BIZ" get secret "$sec" -o jsonpath='{.data.config\.json}' 2>/dev/null || true; } | base64 -d | shasum | cut -c1-40)"   # no Secret yet: the hash of nothing
  [ "$old" = "$want" ] || rm -f "$rec"
  kn "$NS_BIZ" create secret generic "$sec" --from-file=config.json="$file" --dry-run=client -o yaml | k apply -f - > /dev/null
  SEP_RESTART_NEEDED=""; [ -s "$rec" ] && [ "$(cat "$rec")" = "$want" ] || SEP_RESTART_NEEDED="$want"
}
sep_restart() { # RELEASE RECORD: after the release exists (helm), the restart sep_apply_custody found needed
  local rel="$1" rec="$2" d
  if [ -n "$SEP_RESTART_NEEDED" ]; then
    kn "$NS_BIZ" rollout restart "deploy/$rel-core" "deploy/$rel-worker" "deploy/$rel-relay" > /dev/null
    for d in core worker relay; do kn "$NS_BIZ" rollout status "deploy/$rel-$d" --timeout=180s > /dev/null; done
    echo "$SEP_RESTART_NEEDED" > "$rec"
  fi
  for d in core worker relay; do kn "$NS_BIZ" rollout status "deploy/$rel-$d" --timeout=180s > /dev/null; done
}

# sep_remove_release CHAIN: a cluster that ran another chain's mode (base-sepolia, or base's stand-in): that second release goes (it would keep polling the
# chain), with its Secret
sep_remove_release() {
  hm uninstall "qv-business-$1" -n "$NS_BIZ" --ignore-not-found --wait --timeout 3m > /dev/null
  kn "$NS_BIZ" delete secret "qv-custody-config-$1" --ignore-not-found > /dev/null
  kn "$NS_BIZ" delete networkpolicy "kind-idp-in-$1" --ignore-not-found > /dev/null
  rm -f "$G/custody-$1.restarted-hash"
}
