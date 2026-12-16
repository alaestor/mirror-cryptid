# Independent expectations for migration-pq-schema.nix, not plugin applicability.
BEGIN {
    required["Alaestor/pgp-primary-sig/yubikey-primary"] = 1
    required["Alaestor/pgp-primary-enc/yubikey-primary"] = 1
    required["Alaestor/age-resident/yubikey-primary"] = 1
    required["Alaestor/ssh-resident/yubikey-primary"] = 1
    required["Alaestor/ssh-agent-ca/yubikey-primary"] = 1
    required["age-recipients"] = 1
    required["ssh-authorized-keys"] = 1
}
$1 ~ /^(proved|failed|not-applicable)$/ {
    target = $2
    sub(/:$/, "", target)
    seen[target]++
    outcome[target] = $1
}
END {
    for (name in required) {
        if (seen[name] != 1 || outcome[name] != "proved") {
            print "expected exactly one successful proof for " name > "/dev/stderr"
            failed = 1
        }
    }
    exit failed
}
