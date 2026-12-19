# Read-only Vault policy for the grc-evidence `vault` collector.
# Reading sys/audit and sys/auth needs sudo on those paths in Vault.
path "sys/audit" {
  capabilities = ["read", "sudo"]
}

path "sys/auth" {
  capabilities = ["read"]
}

path "transit/keys" {
  capabilities = ["list"]
}

path "transit/keys/*" {
  capabilities = ["read"]
}
